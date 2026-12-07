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
    "{{7*7}}",
    "${7*7}",
    "#{7*7}",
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

        // Phase 1: Check for reflection
        for (param_name, _) in &params {
            let probe = "huss_xss_probe";
            let test_url = replace_param(url, param_name, probe);

            if let Ok(resp) = client.get(&test_url).await {
                if let Ok(body) = resp.text().await {
                    if !body.contains(probe) {
                        continue;
                    }

                    // Phase 2: Try XSS payloads on reflected params
                    for payload in XSS_PAYLOADS {
                        let attack_url = replace_param(url, param_name, payload);
                        if let Ok(resp) = client.get(&attack_url).await {
                            if let Ok(body) = resp.text().await {
                                if body.contains(payload) {
                                    findings.push(Finding {
                                        finding_type: "xss-reflected".to_string(),
                                        severity: Severity::High,
                                        url: attack_url,
                                        method: Some("GET".to_string()),
                                        parameter: Some(param_name.clone()),
                                        payload: Some(payload.to_string()),
                                        evidence: Some("Payload reflected unescaped in response".to_string()),
                                        status_code: None,
                                        extra: None,
                                    });
                                    break;
                                }
                            }
                        }
                    }

                    // Check for template injection indicators
                    let ssti_probes = &[("{{7*7}}", "49"), ("${7*7}", "49"), ("#{7*7}", "49")];
                    for (probe, expected) in ssti_probes {
                        let test_url = replace_param(url, param_name, probe);
                        if let Ok(resp) = client.get(&test_url).await {
                            if let Ok(body) = resp.text().await {
                                if body.contains(expected) && !body.contains(probe) {
                                    findings.push(Finding {
                                        finding_type: "ssti".to_string(),
                                        severity: Severity::Critical,
                                        url: test_url,
                                        method: Some("GET".to_string()),
                                        parameter: Some(param_name.clone()),
                                        payload: Some(probe.to_string()),
                                        evidence: Some(format!("Template expression evaluated: {expected}")),
                                        status_code: None,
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
