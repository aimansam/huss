use anyhow::Result;
use url::Url;

use crate::client::HttpClient;
use crate::output::{Finding, Severity};
use super::Scanner;

pub struct XssScanner;

impl XssScanner {
    pub fn new() -> Self {
        Self
    }
}

const XSS_PAYLOADS: &[&str] = &[
    "<script>alert(1)</script>",
    "\"><script>alert(1)</script>",
    "'><script>alert(1)</script>",
    "<img src=x onerror=alert(1)>",
    "\"><img src=x onerror=alert(1)>",
    "javascript:alert(1)",
    "<svg/onload=alert(1)>",
    "'-alert(1)-'",
    "\"-alert(1)-\"",
    "<details open ontoggle=alert(1)>",
];

#[async_trait::async_trait]
impl Scanner for XssScanner {
    fn name(&self) -> &str {
        "xss"
    }

    async fn scan(&self, client: &HttpClient, url: &str) -> Result<Vec<Finding>> {
        let mut findings = Vec::new();
        let parsed = match Url::parse(url) {
            Ok(u) => u,
            Err(_) => return Ok(findings),
        };

        let params: Vec<(String, String)> = parsed.query_pairs().map(|(k, v)| (k.to_string(), v.to_string())).collect();
        if params.is_empty() {
            return Ok(findings);
        }

        // Deduplicate param names (some URLs have repeated params like fr=x&fr=y)
        let mut seen_params = std::collections::HashSet::new();
        let unique_params: Vec<&String> = params.iter()
            .map(|(k, _)| k)
            .filter(|k| seen_params.insert(k.to_string()))
            .collect();

        // Fetch baseline for comparison
        let baseline = match client.get(url).await {
            Ok(r) => r.text().await.unwrap_or_default(),
            Err(_) => return Ok(findings),
        };

        // Phase 1: Check for reflection
        for &param_name in &unique_params {
            let probe = "huss_xss_probe";
            let test_url = replace_param(url, param_name, probe);

            if let Ok(resp) = client.get(&test_url).await {
                if let Ok(body) = resp.text().await {
                    // Skip tiny responses (connection dropped / blocked)
                    if body.len() < 500 {
                        continue;
                    }
                    if !body.contains(probe) {
                        continue;
                    }

                    // Phase 2: Try XSS payloads on reflected params
                    for payload in XSS_PAYLOADS {
                        let attack_url = replace_param(url, param_name, payload);
                        if let Ok(resp) = client.get(&attack_url).await {
                            let status = resp.status().as_u16();
                            if let Ok(body) = resp.text().await {
                                // Skip empty/tiny responses (connection dropped)
                                if body.len() < 500 {
                                    continue;
                                }
                                if body.contains(payload) {
                                    // Payload must NOT appear in baseline (not pre-existing content)
                                    if baseline.contains(payload) {
                                        continue;
                                    }
                                    // Verify the payload is in HTML body context, not just
                                    // in a URL/href attribute echoing the request
                                    if !is_in_html_context(&body, payload) {
                                        continue;
                                    }
                                    // Confirm: re-fetch with benign value, payload should disappear
                                    let confirm_url = replace_param(url, param_name, "huss_xss_safe");
                                    if let Ok(confirm_resp) = client.get(&confirm_url).await {
                                        if let Ok(confirm_body) = confirm_resp.text().await {
                                            if confirm_body.contains(payload) {
                                                continue; // Payload in normal responses = false positive
                                            }
                                        }
                                    }
                                    findings.push(Finding {
                                        finding_type: "xss-reflected".to_string(),
                                        severity: Severity::High,
                                        url: attack_url,
                                        method: Some("GET".to_string()),
                                        parameter: Some(param_name.to_string()),
                                        payload: Some(payload.to_string()),
                                        evidence: Some("Payload reflected unescaped in response".to_string()),
                                        status_code: Some(status),
                                        extra: None,
                                    });
                                    break;
                                }
                            }
                        }
                    }

                }
            }
        }

        Ok(findings)
    }
}

fn is_in_html_context(body: &str, payload: &str) -> bool {
    for (idx, _) in body.match_indices(payload) {
        let before = &body[..idx];
        // Skip if inside an HTML tag attribute value that looks like a URL
        // e.g. href="...payload..." or action="...payload..."
        let before_100 = &before[before.len().saturating_sub(200)..];
        let before_lower = before_100.to_lowercase();

        // If the payload appears inside an href/src/action URL attribute, check if
        // it's URL-encoded context (not exploitable without additional decode)
        if let Some(attr_pos) = before_lower.rfind("href=") {
            let attr_chunk = &before_100[attr_pos..];
            // Count quotes — if odd, we're inside the attribute value
            let quote_count = attr_chunk.chars().filter(|c| *c == '"' || *c == '\'').count();
            if quote_count % 2 == 1 {
                // Inside an href attribute — check if it's a URL context
                // Only skip if the payload doesn't break out of the attribute
                if !payload.contains('"') && !payload.contains('\'') && !payload.contains('>') {
                    continue;
                }
            }
        }

        // If inside an HTML comment, skip
        if let Some(comment_start) = before.rfind("<!--") {
            if !before[comment_start..].contains("-->") {
                continue;
            }
        }

        // Found in a real HTML context
        return true;
    }
    false
}

fn replace_param(url: &str, param: &str, value: &str) -> String {
    if let Ok(mut parsed) = Url::parse(url) {
        let pairs: Vec<(String, String)> = parsed
            .query_pairs()
            .map(|(k, v)| {
                if k == param {
                    (k.to_string(), value.to_string())
                } else {
                    (k.to_string(), v.to_string())
                }
            })
            .collect();

        parsed.query_pairs_mut().clear();
        for (k, v) in pairs {
            parsed.query_pairs_mut().append_pair(&k, &v);
        }
        parsed.to_string()
    } else {
        url.to_string()
    }
}
