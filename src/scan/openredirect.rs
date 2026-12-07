use anyhow::Result;
use url::Url;

use crate::client::HttpClient;
use crate::output::{Finding, Severity};
use super::Scanner;

pub struct OpenRedirectScanner;

impl OpenRedirectScanner {
    pub fn new() -> Self {
        Self
    }
}

const REDIRECT_PAYLOADS: &[&str] = &[
    "https://evil.com",
    "//evil.com",
    "/\\evil.com",
    "https://evil.com/%2f..",
    "////evil.com",
    "https:evil.com",
    "http://evil.com",
    "//%2Fevil.com",
    "https://evil.com@legitimate.com",
];

const REDIRECT_PARAM_NAMES: &[&str] = &[
    "url", "redirect", "redirect_uri", "redirect_url", "return",
    "return_url", "returnTo", "next", "goto", "to", "target",
    "destination", "redir", "continue", "forward", "out", "view",
    "ref", "callback", "path",
];

#[async_trait::async_trait]
impl Scanner for OpenRedirectScanner {
    fn name(&self) -> &str {
        "open-redirect"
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

        for (param_name, _) in &params {
            let name_lower = param_name.to_lowercase();
            let is_redirect_param = REDIRECT_PARAM_NAMES.iter().any(|p| name_lower.contains(p));
            if !is_redirect_param {
                continue;
            }

            for payload in REDIRECT_PAYLOADS {
                let test_url = replace_param(url, param_name, payload);

                if let Ok(resp) = client.get(&test_url).await {
                    let status = resp.status().as_u16();
                    if (300..400).contains(&status) {
                        if let Some(location) = resp.headers().get("location") {
                            if let Ok(loc) = location.to_str() {
                                if loc.contains("evil.com") {
                                    findings.push(Finding {
                                        finding_type: "open-redirect".to_string(),
                                        severity: Severity::Medium,
                                        url: test_url,
                                        method: Some("GET".to_string()),
                                        parameter: Some(param_name.clone()),
                                        payload: Some(payload.to_string()),
                                        evidence: Some(format!("Redirects to: {loc}")),
                                        status_code: Some(status),
                                        extra: None,
                                    });
                                    break;
                                }
                            }
                        }
                    }

                    // Check meta refresh and JS redirects in body
                    if let Ok(body) = resp.text().await {
                        let body_lower = body.to_lowercase();
                        if body_lower.contains("evil.com")
                            && (body_lower.contains("meta http-equiv=\"refresh\"")
                                || body_lower.contains("window.location")
                                || body_lower.contains("document.location"))
                        {
                            findings.push(Finding {
                                finding_type: "open-redirect".to_string(),
                                severity: Severity::Medium,
                                url: test_url,
                                method: Some("GET".to_string()),
                                parameter: Some(param_name.clone()),
                                payload: Some(payload.to_string()),
                                evidence: Some("DOM-based redirect to evil.com".to_string()),
                                status_code: Some(status),
                                extra: None,
                            });
                            break;
                        }
                    }
                }
            }
        }

        Ok(findings)
    }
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
