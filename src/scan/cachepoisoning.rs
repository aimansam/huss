use anyhow::Result;
use url::Url;

use super::Scanner;
use crate::client::HttpClient;
use crate::output::{Finding, Severity};

pub struct CachePoisonScanner;

impl CachePoisonScanner {
    pub fn new() -> Self {
        Self
    }
}

const CANARY: &str = "huss-cptest-7x7x7.com";

struct PoisonVector {
    headers: &'static [(&'static str, &'static str)],
    name: &'static str,
}

const VECTORS: &[PoisonVector] = &[
    PoisonVector {
        headers: &[("X-Forwarded-Host", CANARY)],
        name: "X-Forwarded-Host",
    },
    PoisonVector {
        headers: &[("X-Forwarded-Scheme", "nothttps")],
        name: "X-Forwarded-Scheme",
    },
    PoisonVector {
        headers: &[("X-Forwarded-Port", "1337")],
        name: "X-Forwarded-Port",
    },
    PoisonVector {
        headers: &[("X-Original-URL", "/huss-poison-test")],
        name: "X-Original-URL",
    },
    PoisonVector {
        headers: &[("X-Rewrite-URL", "/huss-poison-test")],
        name: "X-Rewrite-URL",
    },
    PoisonVector {
        headers: &[
            ("X-Forwarded-Host", CANARY),
            ("X-Forwarded-Scheme", "nothttps"),
        ],
        name: "X-Forwarded-Host+Scheme",
    },
    PoisonVector {
        headers: &[("X-Host", CANARY)],
        name: "X-Host",
    },
    PoisonVector {
        headers: &[("X-Forwarded-Server", CANARY)],
        name: "X-Forwarded-Server",
    },
];

fn is_cached(resp: &reqwest::Response) -> bool {
    for key in ["x-cache", "cf-cache-status", "x-cache-status", "x-varnish", "x-drupal-cache"] {
        if let Some(val) = resp.headers().get(key).and_then(|v| v.to_str().ok()) {
            let lower = val.to_lowercase();
            if lower.contains("hit") {
                return true;
            }
        }
    }
    if let Some(age) = resp.headers().get("age").and_then(|v| v.to_str().ok()) {
        if age.parse::<u64>().unwrap_or(0) > 0 {
            return true;
        }
    }
    false
}

fn has_cache_layer(resp: &reqwest::Response) -> bool {
    for key in ["x-cache", "cf-cache-status", "x-cache-status", "x-varnish"] {
        if resp.headers().get(key).is_some() {
            return true;
        }
    }
    false
}

fn cache_status(resp: &reqwest::Response) -> String {
    let mut parts = Vec::new();
    for key in ["x-cache", "cf-cache-status", "x-cache-status", "age"] {
        if let Some(val) = resp.headers().get(key).and_then(|v| v.to_str().ok()) {
            parts.push(format!("{key}: {val}"));
        }
    }
    parts.join("; ")
}

#[async_trait::async_trait]
impl Scanner for CachePoisonScanner {
    fn name(&self) -> &str {
        "cache-poison"
    }

    async fn scan(&self, client: &HttpClient, url: &str) -> Result<Vec<Finding>> {
        let mut findings = Vec::new();
        let base = match Url::parse(url) {
            Ok(u) => format!("{}://{}", u.scheme(), u.host_str().unwrap_or("")),
            Err(_) => return Ok(findings),
        };

        let target = format!("{}/", base);

        for vector in VECTORS {
            let headers: Vec<(String, String)> = vector
                .headers
                .iter()
                .map(|(k, v)| (k.to_string(), v.to_string()))
                .collect();

            let resp = match client.get_with_headers(&target, &headers).await {
                Ok(r) => r,
                Err(_) => continue,
            };

            let status = resp.status().as_u16();
            if status >= 400 {
                continue;
            }

            let cacheable = is_cached(&resp);
            let cache_info = cache_status(&resp);
            let body = resp.text().await.unwrap_or_default();

            let reflected = match vector.name {
                "X-Forwarded-Host" | "X-Forwarded-Host+Scheme" | "X-Host"
                | "X-Forwarded-Server" => body.contains(CANARY),
                "X-Forwarded-Scheme" => body.contains("nothttps://"),
                "X-Forwarded-Port" => body.contains(":1337"),
                "X-Original-URL" | "X-Rewrite-URL" => body.contains("/huss-poison-test"),
                _ => false,
            };

            if !reflected {
                continue;
            }

            // Confirm: send the same request again and check the header is
            // still reflected (rules out one-off template rendering glitches)
            let resp2 = match client.get_with_headers(&target, &headers).await {
                Ok(r) => r,
                Err(_) => continue,
            };
            let body2 = resp2.text().await.unwrap_or_default();
            let still_reflected = match vector.name {
                "X-Forwarded-Host" | "X-Forwarded-Host+Scheme" | "X-Host"
                | "X-Forwarded-Server" => body2.contains(CANARY),
                "X-Forwarded-Scheme" => body2.contains("nothttps://"),
                "X-Forwarded-Port" => body2.contains(":1337"),
                _ => body2.contains("/huss-poison-test"),
            };
            if !still_reflected {
                continue;
            }

            // If the response is cacheable, this is exploitable cache poisoning.
            // If not cached, it's still unkeyed header reflection (useful for
            // targeted attacks with connection reuse).
            let (severity, finding_type) = if cacheable {
                (Severity::High, "cache-poison")
            } else {
                (Severity::Medium, "unkeyed-header-reflection")
            };

            let evidence = if cacheable {
                format!(
                    "{} reflected in cached response ({}); attacker can poison cache for all users",
                    vector.name, cache_info
                )
            } else {
                format!(
                    "{} reflected in response body (not cached, but exploitable via connection reuse)",
                    vector.name
                )
            };

            findings.push(Finding {
                finding_type: finding_type.to_string(),
                severity,
                url: target.clone(),
                method: Some("GET".to_string()),
                parameter: Some(vector.name.to_string()),
                payload: Some(
                    vector
                        .headers
                        .iter()
                        .map(|(k, v)| format!("{k}: {v}"))
                        .collect::<Vec<_>>()
                        .join(", "),
                ),
                evidence: Some(evidence),
                status_code: Some(status),
                extra: None,
            });
        }

        // ---- Web Cache Deception ----
        // Trick a cache into storing an authenticated page by appending a
        // static extension to a path that returns dynamic HTML.
        let baseline = match client.get(&target).await {
            Ok(r) => r.text().await.unwrap_or_default(),
            Err(_) => return Ok(findings),
        };
        let baseline_len = baseline.len();

        for suffix in [
            "/anything.css",
            "/anything.js",
            "/anything.svg",
            "/anything.ico",
            "/anything.png",
        ] {
            let deception_url = format!("{}{}", base, suffix);
            let resp = match client.get(&deception_url).await {
                Ok(r) => r,
                Err(_) => continue,
            };
            let status = resp.status().as_u16();
            if status != 200 {
                continue;
            }

            let ct = resp
                .headers()
                .get("content-type")
                .and_then(|v| v.to_str().ok())
                .unwrap_or("")
                .to_lowercase();

            let has_cache = has_cache_layer(&resp);
            let body = resp.text().await.unwrap_or_default();

            if !ct.contains("text/html") {
                continue;
            }
            if body.len() < 200 {
                continue;
            }
            let diff = if body.len() > baseline_len {
                body.len() - baseline_len
            } else {
                baseline_len - body.len()
            };
            if baseline_len > 0 && diff > baseline_len / 2 {
                continue;
            }

            if !has_cache {
                continue;
            }

            // The response is behind a cache layer. Send a second request to
            // see if it actually gets cached (HIT on the second try).
            let resp2 = match client.get(&deception_url).await {
                Ok(r) => r,
                Err(_) => continue,
            };
            let actually_cached = is_cached(&resp2);
            let cache_info2 = cache_status(&resp2);

            if actually_cached {
                findings.push(Finding {
                    finding_type: "cache-deception".to_string(),
                    severity: Severity::High,
                    url: deception_url,
                    method: Some("GET".to_string()),
                    parameter: None,
                    payload: Some(suffix.to_string()),
                    evidence: Some(format!(
                        "HTML page served at static-extension path and cached on second request ({}); authenticated content may be stealable",
                        cache_info2
                    )),
                    status_code: Some(status),
                    extra: None,
                });
            }
        }

        Ok(findings)
    }
}
