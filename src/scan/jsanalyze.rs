use std::collections::HashSet;

use anyhow::Result;
use base64::{engine::general_purpose, Engine as _};
use regex::Regex;
use url::Url;

use crate::client::HttpClient;
use crate::output::{Finding, Severity};
use super::Scanner;

pub struct JsAnalyzeScanner;

impl JsAnalyzeScanner {
    pub fn new() -> Self {
        Self
    }
}

struct SecretPattern {
    name: &'static str,
    regex: &'static str,
    severity: Severity,
    // Validation: if set, the match must also satisfy this check
    must_contain: Option<&'static str>,
}

const SECRET_PATTERNS: &[SecretPattern] = &[
    SecretPattern {
        name: "AWS Access Key",
        regex: r"AKIA[0-9A-Z]{16}",
        severity: Severity::Critical,
        must_contain: None,
    },
    SecretPattern {
        name: "AWS Secret Key",
        regex: r#"(?i)aws.{0,20}secret.{0,20}['"][0-9a-zA-Z/+]{40}['"]"#,
        severity: Severity::Critical,
        must_contain: None,
    },
    SecretPattern {
        name: "GitHub Token",
        regex: r"ghp_[0-9a-zA-Z]{36}",
        severity: Severity::Critical,
        must_contain: None,
    },
    SecretPattern {
        name: "GitHub OAuth",
        regex: r"gho_[0-9a-zA-Z]{36}",
        severity: Severity::Critical,
        must_contain: None,
    },
    SecretPattern {
        name: "Slack Token",
        regex: r"xox[bpors]-[0-9a-zA-Z\-]{10,250}",
        severity: Severity::Critical,
        must_contain: None,
    },
    SecretPattern {
        name: "Slack Webhook",
        regex: r"https://hooks\.slack\.com/services/T[0-9A-Z]{8,}/B[0-9A-Z]{8,}/[0-9a-zA-Z]{24}",
        severity: Severity::High,
        must_contain: None,
    },
    SecretPattern {
        name: "Stripe Secret Key",
        regex: r"sk_live_[0-9a-zA-Z]{24,}",
        severity: Severity::Critical,
        must_contain: None,
    },
    SecretPattern {
        name: "Stripe Publishable Key",
        regex: r"pk_live_[0-9a-zA-Z]{24,}",
        severity: Severity::Low,
        must_contain: None,
    },
    SecretPattern {
        name: "Twilio API Key",
        regex: r"SK[0-9a-fA-F]{32}",
        severity: Severity::High,
        must_contain: Some("twilio"),
    },
    SecretPattern {
        name: "Mailgun API Key",
        regex: r"key-[0-9a-zA-Z]{32}",
        severity: Severity::High,
        must_contain: Some("mailgun"),
    },
    SecretPattern {
        name: "Firebase Config",
        regex: r#"apiKey.{0,5}['"]AIza[0-9A-Za-z\-_]{35}['"]"#,
        severity: Severity::Medium,
        must_contain: Some("firebase"),
    },
    SecretPattern {
        name: "Private Key",
        regex: r"-----BEGIN (RSA |EC |DSA |OPENSSH )?PRIVATE KEY-----",
        severity: Severity::Critical,
        must_contain: None,
    },
    SecretPattern {
        name: "JWT Token",
        regex: r"eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}",
        severity: Severity::High,
        must_contain: None,
    },
    SecretPattern {
        name: "Heroku API Key",
        regex: r#"(?i)heroku.{0,20}['"][0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}['"]"#,
        severity: Severity::High,
        must_contain: None,
    },
    SecretPattern {
        name: "SendGrid API Key",
        regex: r"SG\.[0-9a-zA-Z\-_]{22}\.[0-9a-zA-Z\-_]{43}",
        severity: Severity::High,
        must_contain: None,
    },
    SecretPattern {
        name: "Square Access Token",
        regex: r"sq0atp-[0-9A-Za-z\-_]{22}",
        severity: Severity::Critical,
        must_contain: None,
    },
    SecretPattern {
        name: "Square OAuth Secret",
        regex: r"sq0csp-[0-9A-Za-z\-_]{43}",
        severity: Severity::Critical,
        must_contain: None,
    },
    SecretPattern {
        name: "Shopify Access Token",
        regex: r"shpat_[0-9a-fA-F]{32}",
        severity: Severity::Critical,
        must_contain: None,
    },
    SecretPattern {
        name: "Shopify Shared Secret",
        regex: r"shpss_[0-9a-fA-F]{32}",
        severity: Severity::Critical,
        must_contain: None,
    },
    SecretPattern {
        name: "Telegram Bot Token",
        regex: r"[0-9]{8,10}:[0-9A-Za-z_-]{35}",
        severity: Severity::High,
        must_contain: Some("telegram"),
    },
    SecretPattern {
        name: "Discord Bot Token",
        regex: r"[MN][A-Za-z0-9]{23,}\.[A-Za-z0-9_-]{6}\.[A-Za-z0-9_-]{27,}",
        severity: Severity::High,
        must_contain: Some("discord"),
    },
];

// Patterns to extract API endpoints from JS
const ENDPOINT_PATTERNS: &[&str] = &[
    // Quoted path patterns
    r#"["'](\/[a-zA-Z0-9_\-./]+\/[a-zA-Z0-9_\-./]+)["']"#,
    // fetch/axios/xhr calls
    r#"(?:fetch|axios|\.get|\.post|\.put|\.delete|\.patch|XMLHttpRequest)\s*\(\s*["'`]([^"'`\s]{5,})["'`]"#,
    // URL construction
    r#"(?:baseURL|base_url|apiUrl|api_url|endpoint|API_BASE|API_HOST)\s*[:=]\s*["'`]([^"'`\s]+)["'`]"#,
    // GraphQL endpoints
    r#"(?:graphql|gql).{0,30}["'`](https?://[^"'`\s]+)["'`]"#,
];

// Patterns for interesting config/debug values
const CONFIG_PATTERNS: &[(&str, &str, Severity)] = &[
    (r#"(?i)(?:debug|DEBUG)\s*[:=]\s*(?:true|1|['"]true['"])"#, "Debug mode enabled", Severity::Medium),
    (r#"(?i)(?:admin_?url|admin_?path|admin_?panel)\s*[:=]\s*["'`]([^"'`]+)["'`]"#, "Admin URL leaked", Severity::High),
    (r#"(?i)(?:internal_?url|internal_?api|internal_?host)\s*[:=]\s*["'`](https?://[^"'`]+)["'`]"#, "Internal URL leaked", Severity::High),
    (r#"(?i)(?:staging|stage)_?(?:url|api|host)\s*[:=]\s*["'`](https?://[^"'`]+)["'`]"#, "Staging URL leaked", Severity::Medium),
];

#[async_trait::async_trait]
impl Scanner for JsAnalyzeScanner {
    fn name(&self) -> &str {
        "jsanalyze"
    }

    async fn scan(&self, client: &HttpClient, url: &str) -> Result<Vec<Finding>> {
        let mut findings = Vec::new();

        // Fetch the page to extract JS file URLs
        let resp = match client.get(url).await {
            Ok(r) => r,
            Err(_) => return Ok(findings),
        };

        let body = resp.text().await.unwrap_or_default();
        let js_urls = extract_js_urls(url, &body);

        if js_urls.is_empty() {
            return Ok(findings);
        }

        // Also analyze inline scripts
        analyze_js_content(url, &body, "inline", &mut findings);

        // Download and analyze each JS file (limit to 30 to avoid abuse)
        let mut seen_secrets = HashSet::new();
        let mut all_endpoints = HashSet::new();

        for js_url in js_urls.iter().take(30) {
            let js_body = match client.get(js_url).await {
                Ok(r) => match r.text().await {
                    Ok(t) => t,
                    Err(_) => continue,
                },
                Err(_) => continue,
            };

            // Skip minified libraries (react, angular, jquery, etc.)
            if is_known_library(&js_body) {
                continue;
            }

            // Extract secrets
            for finding in find_secrets(url, js_url, &js_body) {
                let key = format!("{}:{}", finding.finding_type, finding.evidence.as_deref().unwrap_or(""));
                if seen_secrets.insert(key) {
                    findings.push(finding);
                }
            }

            // Extract API endpoints
            for ep in extract_api_endpoints(&js_body) {
                all_endpoints.insert(ep);
            }

            // Check config patterns
            analyze_js_content(url, &js_body, js_url, &mut findings);
        }

        // Probe discovered endpoints for interesting responses
        let base = match Url::parse(url) {
            Ok(u) => format!("{}://{}", u.scheme(), u.host_str().unwrap_or("")),
            Err(_) => return Ok(findings),
        };

        for endpoint in all_endpoints.iter().take(50) {
            let full_url = if endpoint.starts_with("http") {
                endpoint.clone()
            } else {
                format!("{}{}", base, endpoint)
            };

            // Only probe paths that look like API/admin endpoints
            if !is_interesting_endpoint(endpoint) {
                continue;
            }

            if let Ok(resp) = client.get(&full_url).await {
                let status = resp.status().as_u16();
                if status == 200 {
                    let resp_body = resp.text().await.unwrap_or_default();

                    // Check if the endpoint returns sensitive data without auth
                    if looks_like_sensitive_data(&resp_body) {
                        findings.push(Finding {
                            finding_type: "js-hidden-endpoint".to_string(),
                            severity: Severity::High,
                            url: full_url.clone(),
                            method: Some("GET".to_string()),
                            parameter: None,
                            payload: None,
                            evidence: Some(format!(
                                "Hidden API endpoint found in JS, returns sensitive data ({}B)",
                                resp_body.len()
                            )),
                            status_code: Some(status),
                            extra: None,
                        });
                    }
                }
            }
        }

        Ok(findings)
    }
}

fn extract_js_urls(base_url: &str, html: &str) -> Vec<String> {
    let mut urls = HashSet::new();

    // <script src="...">
    let re = Regex::new(r#"<script[^>]+src\s*=\s*["']([^"']+)["']"#).unwrap();
    for cap in re.captures_iter(html) {
        if let Some(src) = cap.get(1) {
            let src_str = src.as_str();
            if src_str.ends_with(".js") || src_str.contains(".js?") || src_str.contains("/js/") || src_str.contains("/chunk") {
                if let Some(abs) = resolve_url(base_url, src_str) {
                    urls.insert(abs);
                }
            }
        }
    }

    urls.into_iter().collect()
}

fn resolve_url(base: &str, href: &str) -> Option<String> {
    if href.starts_with("http://") || href.starts_with("https://") {
        return Some(href.to_string());
    }
    if href.starts_with("//") {
        return Some(format!("https:{}", href));
    }
    Url::parse(base)
        .ok()
        .and_then(|b| b.join(href).ok())
        .map(|u| u.to_string())
}

fn is_known_library(content: &str) -> bool {
    let mut end = content.len().min(500);
    while end > 0 && !content.is_char_boundary(end) { end -= 1; }
    let first_500 = &content[..end];
    let lower = first_500.to_lowercase();
    lower.contains("react") && lower.contains("facebook")
        || lower.contains("jquery")
        || lower.contains("angular")
        || lower.contains("vue.js")
        || lower.contains("lodash")
        || lower.contains("moment.js")
        || lower.contains("underscore")
        || lower.contains("bootstrap")
        || lower.contains("polyfill")
        || lower.contains("core-js")
        || lower.contains("regenerator-runtime")
}

fn find_secrets(page_url: &str, js_url: &str, content: &str) -> Vec<Finding> {
    let mut findings = Vec::new();
    let content_lower = content.to_lowercase();

    for pattern in SECRET_PATTERNS {
        if let Some(must) = pattern.must_contain {
            if !content_lower.contains(must) {
                continue;
            }
        }

        let re = match Regex::new(pattern.regex) {
            Ok(r) => r,
            Err(_) => continue,
        };

        for mat in re.find_iter(content) {
            let matched = mat.as_str();

            // Skip common false positives
            if is_secret_fp(pattern.name, matched, content) {
                continue;
            }

            let truncated = if matched.len() > 40 {
                let head: String = matched.chars().take(20).collect();
                let tail: String = matched.chars().rev().take(10).collect::<Vec<_>>().into_iter().rev().collect();
                format!("{head}...{tail}")
            } else {
                matched.to_string()
            };

            findings.push(Finding {
                finding_type: "js-secret".to_string(),
                severity: pattern.severity.clone(),
                url: page_url.to_string(),
                method: Some("GET".to_string()),
                parameter: None,
                payload: Some(js_url.to_string()),
                evidence: Some(format!("{}: {}", pattern.name, truncated)),
                status_code: Some(200),
                extra: None,
            });
            break; // One finding per pattern per file
        }
    }

    findings
}

fn is_secret_fp(name: &str, matched: &str, context: &str) -> bool {
    // JWT: skip non-secret tokens
    if name == "JWT Token" {
        if matched.contains("example") || matched.contains("test") {
            return true;
        }
        if matched.len() < 50 {
            return true;
        }
        // Decode payload and skip config/consent tokens (OneTrust, etc.)
        let parts: Vec<&str> = matched.split('.').collect();
        if parts.len() >= 2 {
            let payload = parts[1].replace('-', "+").replace('_', "/");
            if let Ok(decoded) = base64_decode_loose(&payload) {
                let p = decoded.to_lowercase();
                if p.contains("onetrust") || p.contains("consenttype")
                    || p.contains("otjwtversion") || p.contains("cookie")
                    || p.contains("consent") || p.contains("processid")
                    || p.contains("otel") || p.contains("telemetry")
                    || p.contains("metrics") || p.contains("analytics")
                    || p.contains("tracking") || p.contains("netlify")
                    || p.contains("deploy_id") || p.contains("site_id")
                    || p.contains("vercel") || p.contains("heroku")
                {
                    return true;
                }
            }
        }
    }

    // Skip if inside a comment
    let pos = context.find(matched).unwrap_or(0);
    let before = &context[..pos.min(context.len())];
    let last_newline = before.rfind('\n').unwrap_or(0);
    let line_before = &before[last_newline..];
    if line_before.contains("//") || line_before.contains("example") || line_before.contains("placeholder") {
        return true;
    }

    // AWS keys: skip test/example keys
    if name == "AWS Access Key" && (matched == "AKIAIOSFODNN7EXAMPLE" || matched.contains("EXAMPLE")) {
        return true;
    }

    // Stripe: skip test keys
    if name.contains("Stripe") && matched.contains("_test_") {
        return true;
    }

    false
}

fn extract_api_endpoints(content: &str) -> Vec<String> {
    let mut endpoints = HashSet::new();

    for pattern in ENDPOINT_PATTERNS {
        let re = match Regex::new(pattern) {
            Ok(r) => r,
            Err(_) => continue,
        };

        for cap in re.captures_iter(content) {
            if let Some(m) = cap.get(1) {
                let ep = m.as_str().to_string();

                // Filter: must look like an API path
                if ep.len() < 5 || ep.len() > 200 {
                    continue;
                }
                // Skip static assets
                if ep.ends_with(".js") || ep.ends_with(".css") || ep.ends_with(".png")
                    || ep.ends_with(".jpg") || ep.ends_with(".svg") || ep.ends_with(".ico")
                    || ep.ends_with(".woff") || ep.ends_with(".woff2") || ep.ends_with(".ttf")
                    || ep.ends_with(".map")
                {
                    continue;
                }

                endpoints.insert(ep);
            }
        }
    }

    endpoints.into_iter().collect()
}

fn is_interesting_endpoint(endpoint: &str) -> bool {
    let lower = endpoint.to_lowercase();
    lower.contains("/api/")
        || lower.contains("/admin")
        || lower.contains("/internal")
        || lower.contains("/debug")
        || lower.contains("/graphql")
        || lower.contains("/config")
        || lower.contains("/users")
        || lower.contains("/account")
        || lower.contains("/settings")
        || lower.contains("/export")
        || lower.contains("/download")
        || lower.contains("/backup")
        || lower.contains("/status")
        || lower.contains("/health")
        || lower.contains("/metrics")
        || lower.contains("/env")
        || lower.contains("/token")
        || lower.contains("/auth")
        || lower.contains("/private")
        || lower.contains("/secret")
        || lower.contains("/dashboard")
        || lower.contains("/webhook")
}

fn looks_like_sensitive_data(body: &str) -> bool {
    let lower = body.to_lowercase();

    // Must have some content
    if body.len() < 20 {
        return false;
    }

    // JSON with sensitive-looking keys
    let sensitive_keys = [
        "\"email\"", "\"password\"", "\"token\"", "\"secret\"",
        "\"api_key\"", "\"apikey\"", "\"access_token\"", "\"private\"",
        "\"ssn\"", "\"credit_card\"", "\"phone\"", "\"address\"",
        "\"role\"", "\"admin\"", "\"permissions\"", "\"user_id\"",
        "\"username\"", "\"account\"", "\"balance\"", "\"salary\"",
    ];

    let matches: usize = sensitive_keys.iter().filter(|k| lower.contains(**k)).count();

    // Need at least 2 sensitive keys to avoid FPs
    matches >= 2
}

fn analyze_js_content(page_url: &str, content: &str, source: &str, findings: &mut Vec<Finding>) {
    let content_lower = content.to_lowercase();

    for &(pattern, desc, ref severity) in CONFIG_PATTERNS {
        let re = match Regex::new(pattern) {
            Ok(r) => r,
            Err(_) => continue,
        };

        if let Some(cap) = re.captures(content) {
            let matched = cap.get(1).or(cap.get(0)).map(|m| m.as_str()).unwrap_or("");

            // Skip if it's clearly a placeholder
            if matched.contains("REPLACE") || matched.contains("TODO") || matched.contains("xxx") {
                continue;
            }

            // For admin URLs, verify it's truly hidden — skip standard product paths
            if desc.contains("Admin URL") {
                if !matched.contains('/') {
                    continue;
                }
                // Standard product admin paths are public by design
                let lower_matched = matched.to_lowercase();
                if lower_matched.contains("/team/") || lower_matched.contains("/admin/billing")
                    || lower_matched.contains("/admin/settings") || lower_matched.contains("/dashboard")
                    || lower_matched.contains("/account/") || lower_matched.contains("/manage/")
                {
                    continue;
                }
            }

            findings.push(Finding {
                finding_type: "js-config-leak".to_string(),
                severity: severity.clone(),
                url: page_url.to_string(),
                method: Some("GET".to_string()),
                parameter: None,
                payload: Some(source.to_string()),
                evidence: Some(format!("{}: {}", desc, matched)),
                status_code: Some(200),
                extra: None,
            });
        }
    }
}

fn base64_decode_loose(input: &str) -> Result<String, ()> {
    let padded = match input.len() % 4 {
        2 => format!("{input}=="),
        3 => format!("{input}="),
        _ => input.to_string(),
    };
    general_purpose::STANDARD
        .decode(&padded)
        .map(|b| String::from_utf8_lossy(&b).to_string())
        .map_err(|_| ())
}
