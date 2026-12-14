mod client;
mod crawl;
mod fuzz;
mod output;
mod recon;
mod report;
mod scan;
mod scope;

use std::collections::HashSet;
use std::io::{self, BufRead};
use std::sync::Arc;
use std::time::Duration;

use anyhow::Result;
use clap::{Parser, Subcommand};
use colored::Colorize;
use serde::{Deserialize, Serialize};

use client::{HttpClient, HttpOptions, RequestBudget};
use output::OutputWriter;
use scope::{ScopeEntry, ScopeSet};

const BANNER: &str = r#"
   __ __
  / // /__ _____ ___
 / _  / _ `(_-<_-<
/_//_/\_,_/___/___/
  web pentest toolkit
"#;

#[derive(Parser)]
#[command(
    name = "huss",
    version,
    about = "Web penetration testing toolkit for bug bounty"
)]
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

    /// Disable TLS certificate verification (target scans should leave this off)
    #[arg(long, global = true)]
    insecure: bool,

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

    /// Scanner policy: safe, standard, intrusive (bounty defaults to safe)
    #[arg(long, value_enum, global = true)]
    profile: Option<scan::ScanProfile>,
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

        /// Only fetch and classify scopes; never sends traffic to program targets
        #[arg(long)]
        plan_only: bool,

        /// Path for the JSON scope plan (used with --plan-only)
        #[arg(long, default_value = "plan.json")]
        plan_out: String,

        /// Hard cap on target HTTP requests for this program (0 = unlimited)
        #[arg(long, default_value = "2000")]
        max_requests: usize,

        /// Hard cap on requests to any single target host (0 = unlimited)
        #[arg(long, default_value = "500")]
        max_requests_per_host: usize,

        /// Abort the live pipeline after this many seconds (0 = no limit)
        #[arg(long, default_value = "900")]
        max_runtime: u64,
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
        accept_invalid_certs: cli.insecure,
        cookie_store: true,
    };

    let client = HttpClient::new(http_opts.clone())?;
    let effective_silent = cli.silent || cli.ai;

    let min_severity = if cli.bounty {
        Some(output::Severity::High)
    } else {
        cli.min_severity
            .as_deref()
            .and_then(output::Severity::from_str)
    };

    let min_severity_template = min_severity.clone();
    let scan_profile = cli.profile;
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
                struct AiSubs {
                    total: usize,
                    domains: Vec<String>,
                }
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
                struct AiProbe {
                    total: usize,
                    hosts: Vec<AiHost>,
                }
                #[derive(Serialize)]
                struct AiHost {
                    url: String,
                    status: u16,
                    title: Option<String>,
                    tech: Vec<String>,
                }
                let out = AiProbe {
                    total: results.len(),
                    hosts: results
                        .iter()
                        .map(|r| AiHost {
                            url: r.url.clone(),
                            status: r.status,
                            title: r.title.clone(),
                            tech: r.technologies.clone(),
                        })
                        .collect(),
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
                result.urls.len(),
                result.forms.len(),
                result.js_files.len(),
                result.endpoints.len(),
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
                struct AiForm {
                    action: String,
                    method: String,
                    params: Vec<String>,
                }
                let param_urls: Vec<String> = result
                    .urls
                    .iter()
                    .filter(|u| u.contains('?'))
                    .cloned()
                    .collect();
                let forms: Vec<AiForm> = result
                    .forms
                    .iter()
                    .map(|f| AiForm {
                        action: f.action.clone(),
                        method: f.method.clone(),
                        params: f.inputs.iter().map(|i| i.name.clone()).collect(),
                    })
                    .collect();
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
            let engine = scan::ScanEngine::new(
                client,
                writer.clone(),
                cli.threads,
                scan_profile.unwrap_or(scan::ScanProfile::Intrusive),
            );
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
                fuzz::BUILTIN_WORDLIST
                    .iter()
                    .map(|s| s.to_string())
                    .collect()
            };

            let exts: Vec<String> = extensions
                .split(',')
                .map(|s| s.trim().to_string())
                .collect();
            let filter: Vec<u16> = filter_status
                .map(|s| s.split(',').filter_map(|c| c.trim().parse().ok()).collect())
                .unwrap_or_default();

            writer.info(&format!(
                "Fuzzing {url} ({} words, extensions: {})",
                words.len(),
                extensions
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
                            let params: String = form
                                .inputs
                                .iter()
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

            writer.success(&format!(
                "Collected {} URLs ({} scan targets)",
                all_urls.len(),
                scan_targets.len()
            ));
            writer.info("Phase 5: Vulnerability scanning");

            let engine = scan::ScanEngine::new(
                client.clone(),
                writer.clone(),
                cli.threads,
                scan_profile.unwrap_or(scan::ScanProfile::Intrusive),
            );
            engine.scan_urls(scan_targets).await;

            writer.success("Auto scan complete");
        }

        Commands::Bounty {
            program,
            depth,
            out,
            no_subs,
            plan_only,
            plan_out,
            max_requests,
            max_requests_per_host,
            max_runtime,
        } => {
            if plan_only {
                // Plan mode only talks to hackerone.com. It never creates a
                // prober/crawler/scanner or sends a request to a target.
                return run_bounty_plan(&client, &program, &plan_out, cli.ai).await;
            }

            // Live `-p all` remains disabled: each individual program now has
            // scope, request-budget, and scanner-policy enforcement, but bulk
            // mode still lacks one aggregate budget across all programs.
            if program == "all" {
                anyhow::bail!(concat!(
                    "Refusing to live-scan -p all: bulk mode needs an aggregate budget across ",
                    "programs; run `huss bounty -p all --plan-only` first"
                ));
            }

            let out_dir = out.as_deref();
            let profile = scan_profile.unwrap_or(scan::ScanProfile::Safe);
            writer.info(&format!("Bug bounty pipeline: program={program}"));
            writer.info(&format!("Scanner policy: {}", profile.label()));
            let entries = fetch_h1_program_entries(&client, &program).await?;
            let scope_set = Arc::new(ScopeSet::from_entries(&entries));
            let stats = scope_set.stats();
            if stats.seeds == 0 && stats.enumeration_roots == 0 {
                anyhow::bail!(
                    "No scannable web scope found for program '{program}' \
                     ({} entries, {} web assets, {} unsupported, {} excluded from bounty)",
                    stats.total_entries,
                    stats.allow_web,
                    stats.unsupported,
                    stats.skipped_no_bounty
                );
            }
            writer.success(&format!(
                "Scope: {} web assets, {} seeds, {} enumeration roots, {} denied",
                stats.allow_web, stats.seeds, stats.enumeration_roots, stats.deny
            ));

            // Target traffic uses a separate, scoped client. HackerOne and
            // subdomain-enumeration source requests deliberately stay on the
            // unscoped client above.
            let target_opts = HttpOptions {
                cookie_store: false,
                ..http_opts.clone()
            };
            let budget = Arc::new(RequestBudget::new(
                (max_requests > 0).then_some(max_requests),
                (max_requests_per_host > 0).then_some(max_requests_per_host),
            ));
            let target_client =
                HttpClient::scoped_with_budget(target_opts, scope_set.clone(), budget)?;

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

            let pipeline = run_bounty_pipeline(
                &client,
                &target_client,
                &program_writer,
                &scope_set,
                cli.threads,
                depth,
                no_subs,
                profile,
            );
            if max_runtime == 0 {
                pipeline.await?;
            } else {
                match tokio::time::timeout(Duration::from_secs(max_runtime), pipeline).await {
                    Ok(result) => result?,
                    Err(_) => anyhow::bail!(
                        "bounty pipeline exceeded --max-runtime ({max_runtime}s); stopping"
                    ),
                }
            }
            writer.info(&format!(
                "Target requests used: {} (limit {})",
                target_client.budget_used().unwrap_or(0),
                if max_requests == 0 {
                    "unlimited".to_string()
                } else {
                    max_requests.to_string()
                }
            ));
            writer.success("Bounty pipeline complete");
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
        Some(
            report
                .findings
                .into_iter()
                .map(|f| output::Finding {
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
                })
                .collect(),
        )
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

/// GraphQL documents. Placeholders are substituted with `str::replace`
/// rather than `format!` so the JSON payload can be produced by
/// `serde_json` without hand-escaping quotes or braces.
const H1_SCOPES_QUERY: &str = r#"query { team(handle:"__PROGRAM__") { structured_scopes(first:100__AFTER__, archived:false) { pageInfo { hasNextPage endCursor } edges { node { asset_identifier asset_type eligible_for_bounty eligible_for_submission } } } } }"#;
const H1_TEAMS_QUERY: &str = r#"query { teams(first:100__AFTER__, secure_order_by:{started_accepting_at:{_direction:DESC}}, where:{offers_bounties:{_eq:true}}) { pageInfo { hasNextPage endCursor } edges { node { handle } } } }"#;

/// Fetches every raw structured-scope entry for one program, following the
/// pagination cursor instead of silently capping at the first page.
async fn fetch_h1_program_entries(client: &HttpClient, program: &str) -> Result<Vec<ScopeEntry>> {
    let mut entries = Vec::new();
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
                let asset_type = node["asset_type"].as_str().unwrap_or("").to_string();
                let asset_identifier = node["asset_identifier"]
                    .as_str()
                    .unwrap_or("")
                    .trim()
                    .to_string();
                if asset_type.is_empty() || asset_identifier.is_empty() {
                    continue;
                }
                entries.push(ScopeEntry {
                    handle: program.to_string(),
                    asset_type,
                    asset_identifier,
                    eligible_for_bounty: node["eligible_for_bounty"].as_bool().unwrap_or(false),
                    // Fail closed when the field is missing: an entry we
                    // cannot prove is submission-eligible stays denied.
                    eligible_for_submission: node["eligible_for_submission"]
                        .as_bool()
                        .unwrap_or(false),
                });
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

    Ok(entries)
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

    let mut seen = HashSet::new();
    handles.retain(|handle| seen.insert(handle.clone()));
    if handles.is_empty() {
        anyhow::bail!("HackerOne returned no bounty programs");
    }
    Ok(handles)
}

#[derive(Debug, Serialize)]
struct ProgramPlan {
    handle: String,
    error: Option<String>,
    scopes: Vec<scope::ScopeView>,
    stats: scope::ScopeStats,
    seeds: Vec<String>,
    enumeration_roots: Vec<scope::EnumerationRoot>,
}

impl ProgramPlan {
    fn failed(handle: &str, error: impl Into<String>) -> Self {
        Self {
            handle: handle.to_string(),
            error: Some(error.into()),
            scopes: Vec::new(),
            stats: scope::ScopeStats::default(),
            seeds: Vec::new(),
            enumeration_roots: Vec::new(),
        }
    }
}

#[derive(Debug, Serialize, Default)]
struct PlanTotals {
    programs: usize,
    with_seeds: usize,
    wildcard_only: usize,
    zero_seeds: usize,
    errors: usize,
    allow_web: usize,
    deny_entries: usize,
    skipped_no_bounty: usize,
    unsupported_assets: usize,
    seeds: usize,
    enumeration_roots: usize,
    path_scoped_scopes: usize,
}

#[derive(Debug, Serialize)]
struct BountyPlan {
    generated_at_unix: u64,
    programs_total: usize,
    programs: Vec<ProgramPlan>,
    totals: PlanTotals,
}

fn build_program_plan(handle: &str, entries: &[ScopeEntry]) -> ProgramPlan {
    let scope_set = ScopeSet::from_entries(entries);
    ProgramPlan {
        handle: handle.to_string(),
        error: None,
        scopes: entries.iter().map(scope::describe_entry).collect(),
        stats: scope_set.stats(),
        seeds: scope_set.seeds(),
        enumeration_roots: scope_set.enumeration_roots(),
    }
}

fn summarize_plans(programs: &[ProgramPlan]) -> PlanTotals {
    let mut totals = PlanTotals {
        programs: programs.len(),
        ..PlanTotals::default()
    };
    for program in programs {
        totals.allow_web += program.stats.allow_web;
        totals.deny_entries += program.stats.deny;
        totals.skipped_no_bounty += program.stats.skipped_no_bounty;
        totals.unsupported_assets += program.stats.unsupported;
        totals.path_scoped_scopes += program.stats.path_scoped;
        if program.error.is_some() {
            totals.errors += 1;
            continue;
        }
        totals.seeds += program.seeds.len();
        totals.enumeration_roots += program.enumeration_roots.len();
        if !program.seeds.is_empty() {
            totals.with_seeds += 1;
        } else if program.stats.wildcard_only {
            totals.wildcard_only += 1;
        } else {
            totals.zero_seeds += 1;
        }
    }
    totals
}

async fn run_bounty_plan(
    client: &HttpClient,
    program: &str,
    plan_out: &str,
    ai: bool,
) -> Result<()> {
    let handles = if program == "all" {
        fetch_h1_handles(client).await?
    } else {
        vec![program.to_string()]
    };
    if handles.is_empty() {
        anyhow::bail!("No bounty programs to plan");
    }

    let mut programs = Vec::with_capacity(handles.len());
    for (index, handle) in handles.iter().enumerate() {
        match fetch_h1_program_entries(client, handle).await {
            Ok(entries) => programs.push(build_program_plan(handle, &entries)),
            Err(error) => programs.push(ProgramPlan::failed(handle, format!("{error:#}"))),
        }
        if (index + 1) % 25 == 0 || index + 1 == handles.len() {
            eprintln!("[plan] {}/{} programs", index + 1, handles.len());
        }
    }

    let totals = summarize_plans(&programs);
    let plan = BountyPlan {
        generated_at_unix: std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|duration| duration.as_secs())
            .unwrap_or(0),
        programs_total: handles.len(),
        programs,
        totals,
    };

    if let Some(parent) = std::path::Path::new(plan_out).parent() {
        if !parent.as_os_str().is_empty() {
            std::fs::create_dir_all(parent)?;
        }
    }
    std::fs::write(plan_out, serde_json::to_string_pretty(&plan)?)?;

    if ai {
        println!("{}", serde_json::to_string(&plan.totals)?);
    } else {
        eprintln!(
            "[+] Plan written to {plan_out}: {} programs, {} seeds, {} wildcard-only, {} zero-seed, {} errors",
            plan.totals.programs,
            plan.totals.seeds,
            plan.totals.wildcard_only,
            plan.totals.zero_seeds,
            plan.totals.errors
        );
    }
    Ok(())
}

async fn run_bounty_pipeline(
    source_client: &HttpClient,
    target_client: &HttpClient,
    writer: &Arc<OutputWriter>,
    scope_set: &Arc<ScopeSet>,
    threads: usize,
    depth: usize,
    no_subs: bool,
    profile: scan::ScanProfile,
) -> Result<()> {
    let mut targets = Vec::new();
    let mut seen_targets = HashSet::new();

    // Exact URL/domain assets become concrete seeds. Path-scoped assets keep
    // their path; the scoped client refuses to widen them to the root.
    for seed in scope_set.seeds() {
        if scope_set.allows(&seed) && seen_targets.insert(seed.clone()) {
            targets.push(seed);
        }
    }

    // Wildcard-only programs are scanned through enumeration roots. Exact
    // hosts never enumerate subdomains because ScopeSet treats exact host
    // assets as exactly one host.
    if !no_subs {
        let enumerator = recon::SubdomainEnumerator::new(source_client.clone(), true);
        for root in scope_set.enumeration_roots() {
            match enumerator.enumerate(&root.suffix).await {
                Ok(subs) => {
                    writer.info(&format!("  {}: {} subs", root.suffix, subs.len()));
                    for sub in subs {
                        if !scope_set.allows_host(&sub.domain) {
                            continue;
                        }
                        for url in enumeration_urls(&root, &sub.domain) {
                            if scope_set.allows(&url) && seen_targets.insert(url.clone()) {
                                targets.push(url);
                            }
                        }
                    }
                }
                Err(error) => {
                    writer.info(&format!("  {}: enumeration failed: {error}", root.suffix))
                }
            }
        }
    }

    targets.retain(|url| scope_set.allows(url));
    if targets.is_empty() {
        writer.info("  no scoped targets to probe");
        return Ok(());
    }
    if target_client.budget_exhausted() {
        writer.info("  request budget exhausted before probing");
        return Ok(());
    }

    let prober = recon::HttpProber::new(target_client.clone(), threads, true);
    let live = prober.probe(targets).await;
    if live.is_empty() {
        writer.info("  no live scoped hosts");
        return Ok(());
    }
    writer.info(&format!("  {} live hosts", live.len()));
    if target_client.budget_exhausted() {
        writer.info("  request budget exhausted during probing");
        return Ok(());
    }

    // Crawl + scan with both the scoped crawler and the scoped HTTP client.
    let mut scan_targets = Vec::new();
    for host in &live {
        if target_client.budget_exhausted() {
            writer.info("  request budget exhausted during crawl");
            break;
        }
        let crawler = crawl::Crawler::new(target_client.clone(), threads, depth, true)
            .with_scope(scope_set.clone());
        match crawler.crawl(&host.url).await {
            Ok(result) => {
                for url in &result.urls {
                    if url.contains('?') && scope_set.allows(url) {
                        scan_targets.push(url.clone());
                    }
                }
                for form in &result.forms {
                    if form.method == "GET" && !form.inputs.is_empty() {
                        let params: String = form
                            .inputs
                            .iter()
                            .map(|i| format!("{}=test", i.name))
                            .collect::<Vec<_>>()
                            .join("&");
                        let separator = if form.action.contains('?') { '&' } else { '?' };
                        let target = format!("{}{separator}{params}", form.action);
                        if scope_set.allows(&target) {
                            scan_targets.push(target);
                        }
                    }
                }
            }
            Err(error) => writer.info(&format!("  crawl {} failed: {error}", host.url)),
        }
        if scope_set.allows(&host.url) {
            scan_targets.push(host.url.clone());
        }
    }
    scan_targets.sort();
    scan_targets.dedup();
    scan_targets.retain(|url| scope_set.allows(url));

    writer.info(&format!("  {} scan targets", scan_targets.len()));
    if target_client.budget_exhausted() {
        writer.info("  request budget exhausted before scanning");
        return Ok(());
    }
    let engine = scan::ScanEngine::new(target_client.clone(), writer.clone(), threads, profile);
    engine.scan_urls(scan_targets).await;

    Ok(())
}

/// Builds concrete URLs for one enumerated wildcard host. When HackerOne did
/// not name a scheme we probe both HTTPS and HTTP; the scope guard still
/// rejects either URL if its host/path is not in scope.
fn enumeration_urls(root: &scope::EnumerationRoot, host: &str) -> Vec<String> {
    let schemes: Vec<&str> = match root.scheme.as_deref() {
        Some(scheme) => vec![scheme],
        None => vec!["https", "http"],
    };
    schemes
        .into_iter()
        .map(|scheme| {
            let mut url = format!("{scheme}://{host}");
            if let Some(port) = root.port {
                let default_port =
                    (scheme == "http" && port == 80) || (scheme == "https" && port == 443);
                if !default_port {
                    url.push_str(&format!(":{port}"));
                }
            }
            if let Some(path) = &root.path {
                url.push_str(path);
            }
            url
        })
        .collect()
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
        assert!(q.contains("eligible_for_submission"));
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

    fn scope_entry(asset_type: &str, identifier: &str) -> ScopeEntry {
        ScopeEntry {
            handle: "test".to_string(),
            asset_type: asset_type.to_string(),
            asset_identifier: identifier.to_string(),
            eligible_for_bounty: true,
            eligible_for_submission: true,
        }
    }

    #[test]
    fn build_program_plan_classifies_entries_and_counts() {
        let mut denied = scope_entry("URL", "https://example.com/admin/*");
        denied.eligible_for_bounty = false;
        denied.eligible_for_submission = false;
        let entries = vec![
            scope_entry("URL", "https://example.com/api/*"),
            scope_entry("WILDCARD", "*.example.net"),
            denied,
            scope_entry("IP_ADDRESS", "203.0.113.10"),
        ];

        let plan = build_program_plan("demo", &entries);
        assert_eq!(plan.handle, "demo");
        assert!(plan.error.is_none());
        assert_eq!(plan.scopes.len(), 4);
        assert_eq!(plan.stats.total_entries, 4);
        assert_eq!(plan.stats.allow_web, 2);
        assert_eq!(plan.stats.allow_wildcard, 1);
        assert_eq!(plan.stats.deny, 1);
        assert_eq!(plan.stats.unsupported, 1);
        assert_eq!(plan.stats.path_scoped, 1);
        assert_eq!(plan.seeds, vec!["https://example.com/api"]);
        assert_eq!(plan.enumeration_roots.len(), 1);
    }

    #[test]
    fn empty_program_plan_has_zero_seeds() {
        let plan = build_program_plan("empty", &[]);
        assert!(plan.stats.zero_seeds);
        assert!(plan.seeds.is_empty());
        assert!(plan.enumeration_roots.is_empty());
    }

    #[test]
    fn plan_totals_separate_seeded_wildcard_and_empty_programs() {
        let seeded = build_program_plan(
            "seeded",
            &[scope_entry("URL", "https://seeded.example/api/*")],
        );
        let wildcard =
            build_program_plan("wildcard", &[scope_entry("WILDCARD", "*.wildcard.example")]);
        let empty = build_program_plan("empty", &[]);
        let failed = ProgramPlan::failed("failed", "boom");

        let totals = summarize_plans(&[seeded, wildcard, empty, failed]);
        assert_eq!(totals.programs, 4);
        assert_eq!(totals.with_seeds, 1);
        assert_eq!(totals.wildcard_only, 1);
        assert_eq!(totals.zero_seeds, 1);
        assert_eq!(totals.errors, 1);
        assert_eq!(totals.seeds, 1);
        assert_eq!(totals.enumeration_roots, 1);
        assert_eq!(totals.path_scoped_scopes, 1);
    }
}
