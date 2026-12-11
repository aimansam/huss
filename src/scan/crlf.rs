use anyhow::Result;
use url::Url;

use super::Scanner;
use crate::client::HttpClient;
use crate::output::{Finding, Severity};

pub struct CrlfScanner;

impl CrlfScanner {
    pub fn new() -> Self {
        Self
    }
}

const CRLF_PAYLOADS: &[&str] = &[
    "%0d%0aX-Huss-Injected:true",
    "%0AX-Huss-Injected:true",
    "%0DX-Huss-Injected:true",
    "%E5%98%8A%E5%98%8DX-Huss-Injected:true",
    "%0d%0a%0d%0a<script>alert(1)</script>",
    "\\r\\nX-Huss-Injected:true",
    "%23%0AX-Huss-Injected:true",
    "%0d%0aSet-Cookie:huss=injected",
    "%0d%0aLocation:https://evil.com",
];

#[async_trait::async_trait]
impl Scanner for CrlfScanner {
    fn name(&self) -> &str {
        "crlf"
    }

    async fn scan(&self, client: &HttpClient, url: &str) -> Result<Vec<Finding>> {
        let mut findings = Vec::new();
        let parsed = match Url::parse(url) {
            Ok(u) => u,
            Err(_) => return Ok(findings),
        };

        let params: Vec<(String, String)> = parsed
            .query_pairs()
            .map(|(k, v)| (k.to_string(), v.to_string()))
            .collect();

        // Deduplicate param names
        let mut seen_params = std::collections::HashSet::new();
        let unique_params: Vec<&String> = params.iter()
            .map(|(k, _)| k)
            .filter(|k| seen_params.insert(k.to_string()))
            .collect();

        // Test on parameters
        for &param_name in &unique_params {
            for payload in CRLF_PAYLOADS {
                let test_url = replace_param(url, param_name, payload);
                if let Some(finding) = check_crlf(client, &test_url, Some(param_name), payload).await {
                    findings.push(finding);
                    break;
                }
            }
        }

        // Test on path
        for payload in CRLF_PAYLOADS {
            let test_url = format!("{url}/{payload}");
            if let Some(finding) = check_crlf(client, &test_url, None, payload).await {
                findings.push(finding);
                break;
            }
        }

        Ok(findings)
    }
}

async fn check_crlf(
    client: &HttpClient,
    url: &str,
    param: Option<&str>,
    payload: &str,
) -> Option<Finding> {
    let resp = client.get(url).await.ok()?;
    let status = resp.status().as_u16();
    let headers = resp.headers().clone();

    // Check for injected header
    if headers.get("x-huss-injected").is_some() {
        return Some(Finding {
            finding_type: "crlf-injection".to_string(),
            severity: Severity::High,
            url: url.to_string(),
            method: Some("GET".to_string()),
            parameter: param.map(|s| s.to_string()),
            payload: Some(payload.to_string()),
            evidence: Some("Injected header 'X-Huss-Injected' present in response".to_string()),
            status_code: Some(status),
            extra: None,
        });
    }

    // Check for Set-Cookie injection — must be a standalone cookie header
    // starting with "huss=injected", not our payload reflected inside
    // another cookie's value (e.g. AK_COOKIE_REQ=...huss=injected)
    for val in headers.get_all("set-cookie") {
        if let Ok(v) = val.to_str() {
            let trimmed = v.trim();
            if trimmed.starts_with("huss=injected") {
                return Some(Finding {
                    finding_type: "crlf-cookie-injection".to_string(),
                    severity: Severity::High,
                    url: url.to_string(),
                    method: Some("GET".to_string()),
                    parameter: param.map(|s| s.to_string()),
                    payload: Some(payload.to_string()),
                    evidence: Some("Cookie injection via CRLF".to_string()),
                    status_code: Some(status),
                    extra: None,
                });
            }
        }
    }

    // Check for Location header injection — only if the Location header
    // is exactly or starts with our injected target (not just containing it
    // as a query param in a normal redirect)
    if payload.contains("Location") {
        if let Some(loc) = headers.get("location") {
            if let Ok(v) = loc.to_str() {
                let v_trimmed = v.trim();
                if v_trimmed == "https://evil.com" || v_trimmed.starts_with("https://evil.com/") {
                    return Some(Finding {
                        finding_type: "crlf-redirect".to_string(),
                        severity: Severity::High,
                        url: url.to_string(),
                        method: Some("GET".to_string()),
                        parameter: param.map(|s| s.to_string()),
                        payload: Some(payload.to_string()),
                        evidence: Some(format!("CRLF injected Location header: {v}")),
                        status_code: Some(status),
                        extra: None,
                    });
                }
            }
        }
    }

    None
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
