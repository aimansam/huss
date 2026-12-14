use anyhow::Result;
use url::Url;

use super::Scanner;
use crate::client::HttpClient;
use crate::output::{Finding, Severity};

pub struct PathConfusionScanner;

impl PathConfusionScanner {
    pub fn new() -> Self {
        Self
    }
}

struct BypassTrick {
    suffix: &'static str,
    name: &'static str,
}

const ADMIN_PATHS: &[&str] = &[
    "/admin",
    "/console",
    "/manager",
    "/dashboard",
    "/internal",
    "/api/admin",
    "/debug",
    "/actuator",
    "/monitoring",
    "/status",
];

const TRICKS: &[BypassTrick] = &[
    // Spring-style semicolon path parameter
    BypassTrick {
        suffix: "..;/",
        name: "spring-semicolon",
    },
    // Double-encoded dot-dot
    BypassTrick {
        suffix: "%2e%2e/",
        name: "double-encoded-dotdot",
    },
    // Backslash normalization (IIS, some reverse proxies)
    BypassTrick {
        suffix: "..\\",
        name: "backslash-traversal",
    },
    // Null byte (older PHP/Nginx)
    BypassTrick {
        suffix: "%00",
        name: "null-byte",
    },
    // Tab/newline in path (parser differentials)
    BypassTrick {
        suffix: "%09",
        name: "tab-injection",
    },
    // Double slash (path normalization)
    BypassTrick {
        suffix: "/",
        name: "double-slash",
    },
    // Trailing dot (Windows IIS)
    BypassTrick {
        suffix: ".",
        name: "trailing-dot",
    },
    // Semicolon at end (Tomcat/Spring)
    BypassTrick {
        suffix: ";",
        name: "semicolon-suffix",
    },
    // Case variation
    BypassTrick {
        suffix: "UPPER",
        name: "case-toggle",
    },
];

const HEADER_BYPASSES: &[(&str, &str)] = &[
    ("X-Forwarded-For", "127.0.0.1"),
    ("X-Real-IP", "127.0.0.1"),
    ("X-Custom-IP-Authorization", "127.0.0.1"),
    ("X-Originating-IP", "127.0.0.1"),
    ("X-Remote-IP", "127.0.0.1"),
    ("X-Client-IP", "127.0.0.1"),
    ("X-ProxyUser-Ip", "127.0.0.1"),
    ("X-Forwarded-Host", "localhost"),
    ("X-Original-URL", "/"),
    ("X-Rewrite-URL", "/"),
    ("Content-Length", "0"),
];

const METHOD_BYPASSES: &[&str] = &["PUT", "PATCH", "DELETE", "TRACE", "OPTIONS", "HEAD"];

fn is_forbidden(status: u16) -> bool {
    status == 401 || status == 403
}

fn is_waf_page(body: &str) -> bool {
    let lower = body.to_lowercase();
    lower.contains("access denied")
        || lower.contains("waf_block")
        || lower.contains("captcha-delivery")
        || lower.contains("cf-browser-verification")
        || lower.contains("ddos-guard")
        || lower.contains("web application firewall")
        || lower.contains("you are unable to access")
}

#[async_trait::async_trait]
impl Scanner for PathConfusionScanner {
    fn name(&self) -> &str {
        "path-confusion"
    }

    async fn scan(&self, client: &HttpClient, url: &str) -> Result<Vec<Finding>> {
        let mut findings = Vec::new();
        let base = match Url::parse(url) {
            Ok(u) => format!("{}://{}", u.scheme(), u.host_str().unwrap_or("")),
            Err(_) => return Ok(findings),
        };

        // Phase 1: Find 403/401 paths
        let mut forbidden_paths = Vec::new();
        for path in ADMIN_PATHS {
            let target = format!("{}{}", base, path);
            let resp = match client.get(&target).await {
                Ok(r) => r,
                Err(_) => continue,
            };
            if is_forbidden(resp.status().as_u16()) {
                forbidden_paths.push(*path);
            }
        }

        if forbidden_paths.is_empty() {
            return Ok(findings);
        }

        // Phase 2: Try path confusion tricks on each forbidden path
        for path in &forbidden_paths {
            // --- Path normalization tricks ---
            for trick in TRICKS {
                let trick_url = match trick.name {
                    "spring-semicolon" => {
                        format!("{}/public/{}{}", base, trick.suffix, &path[1..])
                    }
                    "double-encoded-dotdot" => {
                        format!("{}/{}{}", base, trick.suffix, &path[1..])
                    }
                    "backslash-traversal" => {
                        format!("{}/{}{}", base, trick.suffix, &path[1..])
                    }
                    "null-byte" => format!("{}{}{}", base, path, trick.suffix),
                    "tab-injection" => format!("{}{}{}", base, path, trick.suffix),
                    "double-slash" => format!("{}/{}", base, &path[1..]),
                    "trailing-dot" => format!("{}{}{}", base, path, trick.suffix),
                    "semicolon-suffix" => format!("{}{}{}", base, path, trick.suffix),
                    "case-toggle" => {
                        format!("{}{}", base, path.to_uppercase())
                    }
                    _ => continue,
                };

                let resp = match client.get(&trick_url).await {
                    Ok(r) => r,
                    Err(_) => continue,
                };

                let status = resp.status().as_u16();
                if status != 200 {
                    continue;
                }

                let body = resp.text().await.unwrap_or_default();
                if body.len() < 100 || is_waf_page(&body) {
                    continue;
                }

                // Confirm: re-request the original forbidden path to make sure
                // it's still 403 (not a flaky response)
                let confirm = match client.get(&format!("{}{}", base, path)).await {
                    Ok(r) => r,
                    Err(_) => continue,
                };
                if !is_forbidden(confirm.status().as_u16()) {
                    continue;
                }

                findings.push(Finding {
                    finding_type: "path-bypass".to_string(),
                    severity: Severity::High,
                    url: trick_url,
                    method: Some("GET".to_string()),
                    parameter: None,
                    payload: Some(format!("technique: {}", trick.name)),
                    evidence: Some(format!(
                        "{} returned 403, bypass returned 200 ({} bytes) via {}",
                        path,
                        body.len(),
                        trick.name
                    )),
                    status_code: Some(200),
                    extra: None,
                });
            }

            // --- Header-based 403 bypass ---
            for (header, value) in HEADER_BYPASSES {
                let headers = vec![(header.to_string(), value.to_string())];
                let target = format!("{}{}", base, path);
                let resp = match client.get_with_headers(&target, &headers).await {
                    Ok(r) => r,
                    Err(_) => continue,
                };

                let status = resp.status().as_u16();
                if status != 200 {
                    continue;
                }

                let body = resp.text().await.unwrap_or_default();
                if body.len() < 100 || is_waf_page(&body) {
                    continue;
                }

                // Control: request with a random IP to filter proxies that
                // change behavior for any X-Forwarded-For value
                if header.to_lowercase().contains("ip")
                    || header.to_lowercase().contains("forwarded-for")
                {
                    let control = vec![(header.to_string(), "203.0.113.7".to_string())];
                    let ctrl_resp = match client.get_with_headers(&target, &control).await {
                        Ok(r) => r,
                        Err(_) => continue,
                    };
                    if ctrl_resp.status().as_u16() == 200 {
                        continue;
                    }
                }

                findings.push(Finding {
                    finding_type: "403-bypass".to_string(),
                    severity: Severity::High,
                    url: target,
                    method: Some("GET".to_string()),
                    parameter: Some(header.to_string()),
                    payload: Some(format!("{}: {}", header, value)),
                    evidence: Some(format!(
                        "{} returned 403, adding {} header returned 200 ({} bytes)",
                        path,
                        header,
                        body.len()
                    )),
                    status_code: Some(200),
                    extra: None,
                });
            }

            // --- HTTP method bypass ---
            for method in METHOD_BYPASSES {
                let target = format!("{}{}", base, path);
                let resp = match client
                    .request(method, &target, None, &[])
                    .await
                {
                    Ok(r) => r,
                    Err(_) => continue,
                };

                let status = resp.status().as_u16();
                if status != 200 {
                    continue;
                }

                let body = resp.text().await.unwrap_or_default();
                if body.len() < 100 || is_waf_page(&body) {
                    continue;
                }

                findings.push(Finding {
                    finding_type: "method-bypass".to_string(),
                    severity: Severity::Medium,
                    url: target,
                    method: Some(method.to_string()),
                    parameter: None,
                    payload: Some(format!("HTTP method: {}", method)),
                    evidence: Some(format!(
                        "GET {} returned 403, {} returned 200 ({} bytes)",
                        path,
                        method,
                        body.len()
                    )),
                    status_code: Some(200),
                    extra: None,
                });
            }
        }

        Ok(findings)
    }
}
