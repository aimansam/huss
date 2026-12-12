mod client;
mod crawl;
mod fuzz;
mod output;
mod recon;
mod report;
mod scan;

use std::io::{self, BufRead};
use std::sync::Arc;
use std::time::Duration;

use anyhow::Result;
use clap::{Parser, Subcommand};
use colored::Colorize;
use serde::{Deserialize, Serialize};

use client::{HttpClient, HttpOptions};
use output::OutputWriter;

const BANNER: &str = r#"
   __ __
  / // /__ _____ ___
 / _  / _ `(_-<_-<
/_//_/\_,_/___/___/
  web pentest toolkit
"#;

#[derive(Parser)]
#[command(name = "huss", version, about = "Web penetration testing toolkit for bug bounty")]
struct Cli {
    #[command(subcommand)]
    command: Commands,

    /// Number of concurrent threads
    #[arg(short = 't', long, default_value = "10", global = true)]
    threads: usize,

    /// Request timeout in seconds
    #[arg(long, default_value = "10", global = true)]
    timeout: u64,

    /// Per-host request rate limit in requests/second (0 disables)
    #[arg(long, default_value = "5", global = true)]
    rate_limit: f64,

    /// HTTP proxy (e.g. http://127.0.0.1:8080)
    #[arg(long, global = true)]
    proxy: Option<String>,

    /// Custom User-Agent
    #[arg(long, global = true)]
    user_agent: Option<String>,

    /// Custom headers (key:value)
    #[arg(short = 'H', long = "header", global = true)]
    headers: Vec<String>,

    /// Follow redirects
    #[arg(short = 'L', long, global = true)]
    follow_redirects: bool,

    /// Output file
    #[arg(short = 'o', long, global = true)]
    output: Option<String>,

    /// Output format (text, json, jsonl)
    #[arg(long, default_value = "text", global = true)]
    format: String,

    /// Silent mode
    #[arg(short = 's', long, global = true)]
    silent: bool,

    /// No color output
    #[arg(long, global = true)]
    no_color: bool,

    /// AI mode: compact structured output optimized for LLM context windows
    #[arg(long, global = true)]
    ai: bool,

    /// Minimum severity to report: critical, high, medium, low, info
    #[arg(long, global = true)]
    min_severity: Option<String>,

    /// Bounty mode: only show high+ severity findings (shortcut for --min-severity high)
    #[arg(short = 'b', long, global = true)]
    bounty: bool,
}

#[derive(Subcommand)]
enum Commands {
    /// Enumerate subdomains for a domain
    Subs {
        /// Target domain
        #[arg(short, long)]
        domain: String,
    },

    /// Probe hosts for live HTTP services
    Probe {
        /// File with hosts (one per line), or - for stdin
        #[arg(short, long)]
        list: Option<String>,

        /// Single target
        #[arg(long)]
        target: Option<String>,
    },

    /// Crawl a target URL
    Crawl {
        /// Target URL
        #[arg(short, long)]
        url: String,

        /// Maximum crawl depth
        #[arg(short, long, default_value = "3")]
        depth: usize,
    },

    /// Scan URLs for vulnerabilities
    Scan {
        /// Target URL(s), or - for stdin
        #[arg(short, long)]
        url: Option<String>,

        /// File with URLs (one per line)
        #[arg(short, long)]
        list: Option<String>,
    },

    /// Fuzz directories and files
    Fuzz {
        /// Target base URL
        #[arg(short, long)]
        url: String,

        /// Custom wordlist file
        #[arg(short, long)]
        wordlist: Option<String>,

        /// File extensions to append (comma-separated)
        #[arg(short, long, default_value = "php,html,js,txt,bak")]
        extensions: String,

        /// Status codes to filter out (comma-separated)
        #[arg(long)]
        filter_status: Option<String>,
    },

    /// Check subdomains for takeover vulnerabilities
    Takeover {
        /// File with domains (one per line), or - for stdin
        #[arg(short, long)]
        list: Option<String>,

        /// Single domain
        #[arg(short, long)]
        domain: Option<String>,
    },

    /// Full pipeline: subs -> probe -> takeover -> crawl -> scan
    Auto {
        /// Target domain
        #[arg(short, long)]
        domain: String,

        /// Crawl depth
        #[arg(long, default_value = "2")]
        depth: usize,
    },

    /// Bug bounty pipeline: pull HackerOne scopes -> subs -> probe -> crawl -> scan
    Bounty {
        /// HackerOne program handle (e.g. "shopify"), or "all" for all bounty programs
        #[arg(short, long)]
        program: String,

        /// Crawl depth
        #[arg(long, default_value = "2")]
        depth: usize,

        /// Output directory for per-program JSONL findings (resumable)
        #[arg(long)]
        out: Option<String>,

        /// Skip subdomain enumeration, scan scope domains directly
        #[arg(long)]
        no_subs: bool,
    },

    /// Generate bug bounty report from scan results
    Report {
        /// Input file with scan findings (JSON from --ai or --format json)
        #[arg(short, long)]
        input: String,

        /// Target name for the report header
        #[arg(short, long)]
        target: String,

        /// Output format: markdown, json
        #[arg(long, default_value = "markdown")]
        report_format: String,
    },
}

#[tokio::main]
async fn main() -> Result<()> {
    let cli = Cli::parse();

    if !cli.silent && !cli.ai {
        eprintln!("{}", BANNER.cyan());
    }

    let custom_headers: Vec<(String, String)> = cli
        .headers
        .iter()
        .filter_map(|h| {
            let parts: Vec<&str> = h.splitn(2, ':').collect();
            if parts.len() == 2 {
                Some((parts[0].trim().to_string(), parts[1].trim().to_string()))
            } else {
                None
            }
        })
        .collect();

    let http_opts = HttpOptions {
        timeout: Duration::from_secs(cli.timeout),
        follow_redirects: cli.follow_redirects,
        max_redirects: 5,
        proxy: cli.proxy.clone(),
        user_agent: cli.user_agent.clone().unwrap_or_else(|| {
            "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/120.0.0.0 Safari/537.36".to_string()
        }),
        headers: custom_headers,
        rate_limit_rps: Some(cli.rate_limit).filter(|r| *r > 0.0),
    };

    let client = HttpClient::new(http_opts)?;
    let effective_silent = cli.silent || cli.ai;

    let min_severity = if cli.bounty {
        Some(output::Severity::High)
    } else {
        cli.min_severity.as_deref().and_then(output::Severity::from_str)
    };

    let min_severity_template = min_severity.clone();
    let writer = Arc::new(OutputWriter::new(
        cli.output.as_deref(),
        &cli.format,
        cli.no_color,
        cli.ai,
        min_severity,
    )?);

    match cli.command {
        Commands::Subs { domain } => {
            writer.info(&format!("Enumerating subdomains for {domain}"));
            let enumerator = recon::SubdomainEnumerator::new(client, effective_silent);
            let results = enumerator.enumerate(&domain).await?;
            writer.success(&format!("Found {} subdomains", results.len()));

            if cli.ai {
                #[derive(Serialize)]
                struct AiSubs { total: usize, domains: Vec<String> }
                let out = AiSubs {
                    total: results.len(),
                    domains: results.iter().map(|r| r.domain.clone()).collect(),
                };
                println!("{}", serde_json::to_string(&out)?);
            } else if cli.format == "json" || cli.format == "jsonl" {
                for r in &results {
                    println!("{}", serde_json::to_string(r)?);
                }
            } else if cli.silent {
                for r in &results {
                    println!("{}", r.domain);
                }
            }
        }

        Commands::Probe { list, target } => {
            let hosts = read_targets(list.as_deref(), target.as_deref())?;
            writer.info(&format!("Probing {} hosts", hosts.len()));
            let prober = recon::HttpProber::new(client, cli.threads, effective_silent);
            let results = prober.probe(hosts).await;
            writer.success(&format!("{} live hosts found", results.len()));

            if cli.ai {
                #[derive(Serialize)]
                struct AiProbe { total: usize, hosts: Vec<AiHost> }
                #[derive(Serialize)]
                struct AiHost { url: String, status: u16, title: Option<String>, tech: Vec<String> }
                let out = AiProbe {
                    total: results.len(),
                    hosts: results.iter().map(|r| AiHost {
                        url: r.url.clone(),
                        status: r.status,
                        title: r.title.clone(),
                        tech: r.technologies.clone(),
                    }).collect(),
                };
                println!("{}", serde_json::to_string(&out)?);
            } else if cli.format == "json" || cli.format == "jsonl" {
                for r in &results {
                    println!("{}", serde_json::to_string(r)?);
                }
            } else if cli.silent {
                for r in &results {
                    println!("{}", r.url);
                }
            }
        }

        Commands::Crawl { url, depth } => {
            writer.info(&format!("Crawling {url} (depth: {depth})"));
            let crawler = crawl::Crawler::new(client, cli.threads, depth, effective_silent);
            let result = crawler.crawl(&url).await?;
            writer.success(&format!(
                "Found {} URLs, {} forms, {} JS files, {} endpoints",
                result.urls.len(), result.forms.len(), result.js_files.len(), result.endpoints.len(),
            ));

            if cli.ai {
                #[derive(Serialize)]
                struct AiCrawl {
                    urls: usize,
                    forms: usize,
                    js_files: usize,
                    endpoints: usize,
                    parameterized_urls: Vec<String>,
                    form_targets: Vec<AiForm>,
                    api_endpoints: Vec<String>,
                }
                #[derive(Serialize)]
                struct AiForm { action: String, method: String, params: Vec<String> }
                let param_urls: Vec<String> = result.urls.iter()
                    .filter(|u| u.contains('?'))
                    .cloned()
                    .collect();
                let forms: Vec<AiForm> = result.forms.iter().map(|f| AiForm {
                    action: f.action.clone(),
                    method: f.method.clone(),
                    params: f.inputs.iter().map(|i| i.name.clone()).collect(),
                }).collect();
                let out = AiCrawl {
                    urls: result.urls.len(),
                    forms: result.forms.len(),
                    js_files: result.js_files.len(),
                    endpoints: result.endpoints.len(),
                    parameterized_urls: param_urls,
                    form_targets: forms,
                    api_endpoints: result.endpoints.clone(),
                };
                println!("{}", serde_json::to_string(&out)?);
            } else if cli.format == "json" || cli.format == "jsonl" {
                println!("{}", serde_json::to_string_pretty(&result)?);
            }
        }

        Commands::Scan { url, list } => {
            let urls = if let Some(url) = url {
                if url == "-" {
                    read_stdin()?
                } else {
                    vec![url]
                }
            } else if let Some(list) = list {
                read_lines(&list)?
            } else {
                anyhow::bail!("Provide --url or --list");
            };

            writer.info(&format!("Scanning {} URLs", urls.len()));
            let engine = scan::ScanEngine::new(client, writer.clone(), cli.threads);
            engine.scan_urls(urls).await;
        }

        Commands::Fuzz {
            url,
            wordlist,
            extensions,
            filter_status,
        } => {
            let words = if let Some(path) = wordlist {
                read_lines(&path)?
            } else {
                fuzz::BUILTIN_WORDLIST.iter().map(|s| s.to_string()).collect()
            };

            let exts: Vec<String> = extensions.split(',').map(|s| s.trim().to_string()).collect();
            let filter: Vec<u16> = filter_status
                .map(|s| {
                    s.split(',')
                        .filter_map(|c| c.trim().parse().ok())
                        .collect()
                })
                .unwrap_or_default();

            writer.info(&format!(
                "Fuzzing {url} ({} words, extensions: {})",
                words.len(), extensions
            ));

            let fuzzer = fuzz::DirFuzzer::new(
                client,
                writer.clone(),
                cli.threads,
                words,
                exts,
                filter,
                effective_silent,
            );
            let results = fuzzer.fuzz(&url).await?;
            writer.success(&format!("Found {} paths", results.len()));
        }

        Commands::Takeover { list, domain } => {
            let domains = read_targets(list.as_deref(), domain.as_deref())?;
            writer.info(&format!("Checking {} domains for takeover", domains.len()));
            let checker = recon::TakeoverChecker::new(client, effective_silent);
            let findings = checker.check(&domains).await;
            for f in &findings {
                writer.write(f.clone());
            }
            writer.success(&format!("{} takeover findings", findings.len()));
        }

        Commands::Auto { domain, depth } => {
            writer.info(&format!("Starting full auto scan on {domain}"));
            writer.info("Phase 1: Subdomain enumeration");

            let enumerator = recon::SubdomainEnumerator::new(client.clone(), effective_silent);
            let subs = enumerator.enumerate(&domain).await?;
            writer.success(&format!("Found {} subdomains", subs.len()));
            writer.info("Phase 2: Subdomain takeover check");

            let sub_domains: Vec<String> = subs.iter().map(|s| s.domain.clone()).collect();
            let checker = recon::TakeoverChecker::new(client.clone(), effective_silent);
            let takeover_findings = checker.check(&sub_domains).await;
            for f in &takeover_findings {
                writer.write(f.clone());
            }
            writer.success(&format!("{} takeover findings", takeover_findings.len()));
            writer.info("Phase 3: HTTP probing");

            let prober = recon::HttpProber::new(client.clone(), cli.threads, effective_silent);
            let live = prober.probe(sub_domains).await;
            writer.success(&format!("{} live hosts", live.len()));
            writer.info("Phase 4: Crawling");

            let mut all_urls = Vec::new();
            let mut scan_targets = Vec::new();
            for host in &live {
                let crawler =
                    crawl::Crawler::new(client.clone(), cli.threads, depth, effective_silent);
                if let Ok(result) = crawler.crawl(&host.url).await {
                    for url in &result.urls {
                        if url.contains('?') {
                            scan_targets.push(url.clone());
                        }
                    }
                    for form in &result.forms {
                        if form.method == "GET" && !form.inputs.is_empty() {
                            let params: String = form.inputs.iter()
                                .map(|i| format!("{}=test", i.name))
                                .collect::<Vec<_>>()
                                .join("&");
                            scan_targets.push(format!("{}?{}", form.action, params));
                        }
                    }
                    all_urls.extend(result.urls);
                }
            }
            all_urls.sort();
            all_urls.dedup();
            scan_targets.sort();
            scan_targets.dedup();

            // Also scan base URLs for secrets/headers
            for host in &live {
                scan_targets.push(host.url.clone());
            }

            writer.success(&format!("Collected {} URLs ({} scan targets)", all_urls.len(), scan_targets.len()));
            writer.info("Phase 5: Vulnerability scanning");

            let engine = scan::ScanEngine::new(client.clone(), writer.clone(), cli.threads);
            engine.scan_urls(scan_targets).await;

            writer.success("Auto scan complete");
        }

        Commands::Bounty { program, depth, out, no_subs } => {
            let out_dir = out.as_deref();

            // Iterate per program so every finding keeps its program handle.
            if program == "all" {
                writer.info("Deep scan: fetching all program handles");
                let handles = fetch_h1_handles(&client).await?;
                writer.success(&format!("{} bounty programs to scan", handles.len()));

                if let Some(dir) = out_dir {
                    std::fs::create_dir_all(dir)?;
                }

                for (i, handle) in handles.iter().enumerate() {
                    writer.info(&format!("[{}/{}] Program: {handle}", i + 1, handles.len()));
                    let scopes = match fetch_h1_scopes(&client, handle).await {
                        Ok(s) if !s.is_empty() => s,
                        _ => {
                            writer.info(&format!("  {handle}: no URL scopes, skipping"));
                            continue;
                        }
                    };

                    // Resume: a completed program leaves a .done marker next to
                    // its JSONL file, so re-runs skip it entirely.
                    let program_writer = if let Some(dir) = out_dir {
                        let path = format!("{dir}/{handle}.jsonl");
                        if std::path::Path::new(&format!("{path}.done")).exists() {
                            writer.info(&format!("  {handle}: already complete, skipping"));
                            continue;
                        }
                        let w = Arc::new(OutputWriter::resume(
                            Some(&path),
                            "jsonl",
                            cli.no_color,
                            cli.ai,
                            min_severity_template.clone(),
                        )?);
                        w.set_program(Some((*handle).to_string()));
                        w
                    } else {
                        writer.clone()
                    };

                    let result = tokio::time::timeout(
                        std::time::Duration::from_secs(600),
                        run_bounty_pipeline(
                            &client, &program_writer, &scopes, cli.threads, depth, no_subs,
                        ),
                    ).await;
                    match result {
                        Ok(Ok(())) => {
                            if let Some(dir) = out_dir {
                                let _ = std::fs::write(
                                    format!("{dir}/{handle}.jsonl.done"),
                                    format!("{}\n", scopes.len()),
                                );
                            }
                        }
                        Ok(Err(e)) => writer.info(&format!("  {handle}: error: {e}")),
                        Err(_) => writer.info(&format!("  {handle}: timed out after 10m, moving on")),
                    }
                }
                writer.success("Deep scan complete");
            } else {
                writer.info(&format!("Bug bounty pipeline: program={program}"));
                let scopes = fetch_h1_scopes(&client, &program).await?;
                if scopes.is_empty() {
                    anyhow::bail!("No in-scope URLs found for program '{program}'");
                }
                writer.success(&format!("Got {} scope URLs", scopes.len()));

                let program_writer = if let Some(dir) = out_dir {
                    std::fs::create_dir_all(dir)?;
                    let path = format!("{dir}/{program}.jsonl");
                    let w = Arc::new(OutputWriter::resume(
                        Some(&path),
                        "jsonl",
                        cli.no_color,
                        cli.ai,
                        min_severity_template.clone(),
                    )?);
                    w.set_program(Some(program.clone()));
                    w
                } else {
                    writer.clone()
                };

                run_bounty_pipeline(
                    &client, &program_writer, &scopes, cli.threads, depth, no_subs,
                ).await?;
                writer.success("Bounty pipeline complete");
            }
        }

        Commands::Report {
            input,
            target,
            report_format,
        } => {
            let content = std::fs::read_to_string(&input)?;
            let findings = parse_findings_input(&content)?;

            let generator = report::ReportGenerator::new(&target);
            let report = generator.generate(&findings);

            match report_format.as_str() {
                "json" => {
                    let json = serde_json::to_string_pretty(&report)?;
                    println!("{json}");
                    if let Some(ref path) = cli.output {
                        std::fs::write(path, &json)?;
                    }
                }
                _ => {
                    let md = generator.to_markdown(&report);
                    println!("{md}");
                    if let Some(ref path) = cli.output {
                        std::fs::write(path, &md)?;
                    }
                }
            }
        }
    }

    writer.close()?;
    Ok(())
}

fn read_targets(list: Option<&str>, target: Option<&str>) -> Result<Vec<String>> {
    if let Some(t) = target {
        return Ok(vec![t.to_string()]);
    }
    if let Some(path) = list {
        if path == "-" {
            return read_stdin();
        }
        return read_lines(path);
    }
    read_stdin()
}

fn read_lines(path: &str) -> Result<Vec<String>> {
    let content = std::fs::read_to_string(path)?;
    Ok(content
        .lines()
        .map(|l| l.trim().to_string())
        .filter(|l| !l.is_empty())
        .collect())
}

fn read_stdin() -> Result<Vec<String>> {
    let stdin = io::stdin();
    let lines: Vec<String> = stdin
        .lock()
        .lines()
        .filter_map(|l| l.ok())
        .map(|l| l.trim().to_string())
        .filter(|l| !l.is_empty())
        .collect();
    Ok(lines)
}

fn parse_findings_input(content: &str) -> Result<Vec<output::Finding>> {
    // Try parsing as array of findings (--format json output)
    if let Ok(findings) = serde_json::from_str::<Vec<output::Finding>>(content) {
        return Ok(findings);
    }

    // Try parsing as AI report format
    #[derive(Deserialize)]
    struct AiReport {
        findings: Vec<AiFinding>,
    }
    #[derive(Deserialize)]
    struct AiFinding {
        s: String,
        t: String,
        u: String,
        p: Option<String>,
        v: Option<String>,
        e: Option<String>,
    }

    let try_ai_parse = |text: &str| -> Option<Vec<output::Finding>> {
        let report: AiReport = serde_json::from_str(text).ok()?;
        Some(report.findings.into_iter().map(|f| output::Finding {
            finding_type: f.t,
            severity: match f.s.as_str() {
                "C" => output::Severity::Critical,
                "H" => output::Severity::High,
                "M" => output::Severity::Medium,
                "L" => output::Severity::Low,
                _ => output::Severity::Info,
            },
            url: f.u,
            method: Some("GET".to_string()),
            parameter: f.p,
            payload: f.v,
            evidence: f.e,
            status_code: None,
            extra: None,
        }).collect())
    };

    if let Some(findings) = try_ai_parse(content) {
        return Ok(findings);
    }

    // Try extracting JSON block from mixed content (text lines + JSON)
    if let Some(start) = content.find('{') {
        if let Some(findings) = try_ai_parse(&content[start..]) {
            return Ok(findings);
        }
    }

    // Try parsing as JSONL (one finding per line)
    let mut findings = Vec::new();
    for line in content.lines() {
        let line = line.trim();
        if line.is_empty() {
            continue;
        }
        if let Ok(f) = serde_json::from_str::<output::Finding>(line) {
            findings.push(f);
        }
    }
    if !findings.is_empty() {
        return Ok(findings);
    }

    anyhow::bail!("Could not parse input as JSON findings, AI report, or JSONL")
}

#[derive(Debug, Clone)]
struct H1Scope {
    url: String,
    #[allow(dead_code)]
    program: String,
}

async fn fetch_h1_scopes(client: &HttpClient, program: &str) -> Result<Vec<H1Scope>> {
    if program == "all" {
        let handles = fetch_h1_handles(client).await?;
        let mut all = Vec::new();
        for handle in handles {
            if let Ok(mut scopes) = fetch_h1_program_scopes(client, &handle).await {
                all.append(&mut scopes);
            }
        }
        return Ok(all);
    }

    fetch_h1_program_scopes(client, program).await
}

/// GraphQL documents. Placeholders are substituted with `str::replace`
/// rather than `format!` so the JSON payload can be produced by
/// `serde_json` without hand-escaping quotes or braces.
const H1_SCOPES_QUERY: &str = r#"query { team(handle:"__PROGRAM__") { structured_scopes(first:100__AFTER__, archived:false) { pageInfo { hasNextPage endCursor } edges { node { asset_identifier asset_type eligible_for_bounty } } } } }"#;
const H1_TEAMS_QUERY: &str = r#"query { teams(first:100__AFTER__, secure_order_by:{started_accepting_at:{_direction:DESC}}, where:{offers_bounties:{_eq:true}}) { pageInfo { hasNextPage endCursor } edges { node { handle } } } }"#;

/// Fetches every in-scope URL for one program, following the
/// `structured_scopes` pagination cursor instead of silently capping at the
/// first page.
async fn fetch_h1_program_scopes(client: &HttpClient, program: &str) -> Result<Vec<H1Scope>> {
    let mut scopes: Vec<H1Scope> = Vec::new();
    let mut cursor: Option<String> = None;

    loop {
        let after = cursor
            .as_ref()
            .map(|c| format!(r#", after:"{c}""#))
            .unwrap_or_default();
        let gql = H1_SCOPES_QUERY
            .replace("__PROGRAM__", program)
            .replace("__AFTER__", &after);
        let body = serde_json::json!({ "query": gql }).to_string();
        let resp = client
            .post("https://hackerone.com/graphql", &body, "application/json")
            .await?;
        let text = resp.text().await?;
        let v: serde_json::Value = serde_json::from_str(&text)?;

        if v.pointer("/data/team").map_or(true, |t| t.is_null()) {
            let detail = v
                .get("errors")
                .map(|e| e.to_string())
                .unwrap_or_else(|| text.chars().take(300).collect());
            anyhow::bail!("HackerOne returned no team data for '{program}': {detail}");
        }

        let conn = v
            .pointer("/data/team/structured_scopes")
            .unwrap_or(&serde_json::Value::Null);
        if let Some(edges) = conn.pointer("/edges").and_then(|e| e.as_array()) {
            for edge in edges {
                let node = &edge["node"];
                let asset_type = node["asset_type"].as_str().unwrap_or("");
                let eligible = node["eligible_for_bounty"].as_bool().unwrap_or(false);
                let identifier = node["asset_identifier"]
                    .as_str()
                    .unwrap_or("")
                    .trim()
                    .to_string();

                if (asset_type == "URL" || asset_type == "API") && eligible {
                    if let Some(url) = normalize_scope_url(&identifier) {
                        if !scopes.iter().any(|s| s.url == url) {
                            scopes.push(H1Scope {
                                url,
                                program: program.to_string(),
                            });
                        }
                    }
                }
            }
        }

        let has_next = conn
            .pointer("/pageInfo/hasNextPage")
            .and_then(|v| v.as_bool())
            .unwrap_or(false);
        let next_cursor = conn
            .pointer("/pageInfo/endCursor")
            .and_then(|v| v.as_str())
            .map(|s| s.to_string());
        if !has_next || next_cursor.is_none() {
            break;
        }
        cursor = next_cursor;
    }

    Ok(scopes)
}

/// True when `host` equals a scope host or is a subdomain of one.
fn host_in_scope(host: &str, scope_hosts: &[String]) -> bool {
    let host = host.trim_end_matches('.').to_ascii_lowercase();
    scope_hosts.iter().any(|scope| {
        host == *scope || host.ends_with(&format!(".{scope}"))
    })
}

fn normalize_scope_url(identifier: &str) -> Option<String> {
    if identifier.starts_with("http") {
        if let Ok(parsed) = url::Url::parse(identifier) {
            if let Some(host) = parsed.host_str() {
                return Some(format!("{}://{}", parsed.scheme(), host));
            }
        }
    } else if identifier.starts_with("*.") {
        let base = &identifier[2..];
        if base.contains('.') {
            return Some(format!("https://{base}"));
        }
    } else if identifier.contains('.') && !identifier.contains(' ') {
        return Some(format!("https://{identifier}"));
    }
    None
}

async fn fetch_h1_handles(client: &HttpClient) -> Result<Vec<String>> {
    let mut handles = Vec::new();
    let mut cursor: Option<String> = None;

    loop {
        let after = cursor
            .as_ref()
            .map(|c| format!(r#", after:"{c}""#))
            .unwrap_or_default();
        let gql = H1_TEAMS_QUERY.replace("__AFTER__", &after);
        let body = serde_json::json!({ "query": gql }).to_string();
        let resp = client
            .post("https://hackerone.com/graphql", &body, "application/json")
            .await?;
        let text = resp.text().await?;
        let v: serde_json::Value = serde_json::from_str(&text)?;

        if v.pointer("/data/teams").map_or(true, |t| t.is_null()) {
            let detail = v
                .get("errors")
                .map(|e| e.to_string())
                .unwrap_or_else(|| text.chars().take(300).collect());
            anyhow::bail!("HackerOne returned no teams: {detail}");
        }

        let teams = v.pointer("/data/teams").unwrap_or(&serde_json::Value::Null);
        if let Some(edges) = teams.pointer("/edges").and_then(|e| e.as_array()) {
            for edge in edges {
                if let Some(handle) = edge.pointer("/node/handle").and_then(|h| h.as_str()) {
                    handles.push(handle.to_string());
                }
            }
        }

        let has_next = teams
            .pointer("/pageInfo/hasNextPage")
            .and_then(|v| v.as_bool())
            .unwrap_or(false);
        if !has_next {
            break;
        }
        cursor = teams
            .pointer("/pageInfo/endCursor")
            .and_then(|v| v.as_str())
            .map(|s| s.to_string());
    }

    Ok(handles)
}

async fn run_bounty_pipeline(
    client: &HttpClient,
    writer: &Arc<OutputWriter>,
    scopes: &[H1Scope],
    threads: usize,
    depth: usize,
    no_subs: bool,
) -> Result<()> {
    let skip_enum: &[&str] = &[
        "amazonaws.com", "cloudfront.net", "azurewebsites.net",
        "cloudapp.net", "azure-api.net", "blob.core.windows.net",
        "herokuapp.com", "netlify.app", "netlify.com", "vercel.app",
        "firebaseapp.com", "web.app", "appspot.com", "run.app",
        "cloudfunctions.net", "github.io", "gitlab.io", "bitbucket.io",
        "shopify.com", "myshopify.com", "squarespace.com",
        "wpengine.com", "pantheonsite.io", "fly.dev",
        "fastly.net", "edgekey.net", "akamaized.net",
        "s3.amazonaws.com", "elasticbeanstalk.com",
    ];
    let cc_slds: &[&str] = &[
        "co", "com", "org", "net", "gov", "edu", "ac", "or", "ne", "go",
    ];

    let mut domains = Vec::new();
    let mut direct_urls = Vec::new();
    for scope in scopes {
        if let Ok(parsed) = url::Url::parse(&scope.url) {
            if let Some(host) = parsed.host_str() {
                direct_urls.push(scope.url.clone());
                let host = host.to_string();
                let parts: Vec<&str> = host.split('.').collect();
                let root = if parts.len() >= 3
                    && parts[parts.len() - 1].len() <= 2
                    && cc_slds.contains(&parts[parts.len() - 2])
                {
                    format!("{}.{}.{}", parts[parts.len() - 3], parts[parts.len() - 2], parts[parts.len() - 1])
                } else if parts.len() >= 2 {
                    format!("{}.{}", parts[parts.len() - 2], parts[parts.len() - 1])
                } else {
                    host.clone()
                };
                if !skip_enum.iter().any(|s| root == *s || host.ends_with(s)) {
                    if !domains.contains(&root) {
                        domains.push(root);
                    }
                }
            }
        }
    }

    let mut all_hosts: Vec<String> = direct_urls.clone();
    // Strict allowlist: enumerated subdomains must belong to a scope host.
    let scope_hosts: Vec<String> = scopes
        .iter()
        .filter_map(|s| {
            url::Url::parse(&s.url)
                .ok()
                .and_then(|u| u.host_str().map(|h| h.to_ascii_lowercase()))
        })
        .collect();
    if !no_subs {
        let enumerator = recon::SubdomainEnumerator::new(client.clone(), true);
        for domain in &domains {
            match enumerator.enumerate(domain).await {
                Ok(subs) => {
                    writer.info(&format!("  {domain}: {} subs", subs.len()));
                    for s in subs {
                        if !host_in_scope(&s.domain, &scope_hosts) {
                            continue;
                        }
                        if !all_hosts.contains(&s.domain) {
                            all_hosts.push(s.domain);
                        }
                    }
                }
                Err(_) => {}
            }
        }
    }

    let prober = recon::HttpProber::new(client.clone(), threads, true);
    let live = prober.probe(all_hosts).await;
    if live.is_empty() {
        return Ok(());
    }
    writer.info(&format!("  {} live hosts", live.len()));

    // Takeover check
    let live_domains: Vec<String> = live.iter().filter_map(|h| {
        url::Url::parse(&h.url).ok()
            .and_then(|u| u.host_str().map(|s| s.to_string()))
    }).collect();
    let checker = recon::TakeoverChecker::new(client.clone(), true);
    let takeover_findings = checker.check(&live_domains).await;
    for f in &takeover_findings {
        writer.write(f.clone());
    }

    // Crawl + Scan
    let mut scan_targets = Vec::new();
    for host in &live {
        let crawler = crawl::Crawler::new(client.clone(), threads, depth, true);
        if let Ok(result) = crawler.crawl(&host.url).await {
            for url in &result.urls {
                if url.contains('?') {
                    scan_targets.push(url.clone());
                }
            }
            for form in &result.forms {
                if form.method == "GET" && !form.inputs.is_empty() {
                    let params: String = form.inputs.iter()
                        .map(|i| format!("{}=test", i.name))
                        .collect::<Vec<_>>()
                        .join("&");
                    scan_targets.push(format!("{}?{}", form.action, params));
                }
            }
        }
        scan_targets.push(host.url.clone());
    }
    scan_targets.sort();
    scan_targets.dedup();

    writer.info(&format!("  {} scan targets", scan_targets.len()));
    let engine = scan::ScanEngine::new(client.clone(), writer.clone(), threads);
    engine.scan_urls(scan_targets).await;

    Ok(())
}

#[cfg(test)]
mod h1_graphql_tests {
    use super::*;

    fn body_for(gql: &str) -> serde_json::Value {
        let body = serde_json::json!({ "query": gql }).to_string();
        serde_json::from_str(&body).expect("GraphQL body must be valid JSON")
    }

    #[test]
    fn scope_query_serializes_handle_without_breaking_json() {
        let gql = H1_SCOPES_QUERY
            .replace("__PROGRAM__", "airtable")
            .replace("__AFTER__", "");
        let v = body_for(&gql);
        let q = v["query"].as_str().unwrap();
        assert!(q.contains(r#"team(handle:"airtable")"#));
        assert!(q.contains("structured_scopes(first:100, archived:false)"));
        assert_eq!(q.matches('{').count(), q.matches('}').count());
    }

    #[test]
    fn teams_query_includes_pagination_cursor() {
        let gql = H1_TEAMS_QUERY.replace("__AFTER__", r#", after:"MTAw""#);
        let v = body_for(&gql);
        let q = v["query"].as_str().unwrap();
        assert!(q.contains(r#"after:"MTAw""#));
        assert!(q.contains("offers_bounties:{_eq:true}"));
        assert_eq!(q.matches('{').count(), q.matches('}').count());
    }
}
