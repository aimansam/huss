use anyhow::Result;

use super::Scanner;
use crate::client::HttpClient;
use crate::output::{Finding, Severity};

pub struct HostHeaderScanner;

impl HostHeaderScanner {
    pub fn new() -> Self {
        Self
    }
}

#[async_trait::async_trait]
impl Scanner for HostHeaderScanner {
    fn name(&self) -> &str {
        "host-header"
    }

    async fn scan(&self, client: &HttpClient, url: &str) -> Result<Vec<Finding>> {
        let mut findings = Vec::new();

        let evil = "evil.huss.test";

        // Test Host header override
        let headers = vec![("Host".to_string(), evil.to_string())];
        if let Ok(resp) = client.get_with_headers(url, &headers).await {
            let status = resp.status().as_u16();
            let resp_headers = resp.headers().clone();
            let body = resp.text().await.unwrap_or_default();

            // Check if evil host reflected in response body (password reset poisoning)
            if body.contains(evil) {
                findings.push(Finding {
                    finding_type: "host-header-injection".to_string(),
                    severity: Severity::High,
                    url: url.to_string(),
                    method: Some("GET".to_string()),
                    parameter: Some("Host".to_string()),
                    payload: Some(evil.to_string()),
                    evidence: Some("Host header reflected in response body".to_string()),
                    status_code: Some(status),
                    extra: None,
                });
            }

            // Check if evil host in redirect location
            if let Some(loc) = resp_headers.get("location") {
                if let Ok(v) = loc.to_str() {
                    if v.contains(evil) {
                        findings.push(Finding {
                            finding_type: "host-header-redirect".to_string(),
                            severity: Severity::High,
                            url: url.to_string(),
                            method: Some("GET".to_string()),
                            parameter: Some("Host".to_string()),
                            payload: Some(evil.to_string()),
                            evidence: Some(format!("Redirects to attacker host: {v}")),
                            status_code: Some(status),
                            extra: None,
                        });
                    }
                }
            }
        }

        // Test X-Forwarded-Host
        let headers = vec![("X-Forwarded-Host".to_string(), evil.to_string())];
        if let Ok(resp) = client.get_with_headers(url, &headers).await {
            let status = resp.status().as_u16();
            let body = resp.text().await.unwrap_or_default();
            if body.contains(evil) {
                findings.push(Finding {
                    finding_type: "host-header-injection".to_string(),
                    severity: Severity::High,
                    url: url.to_string(),
                    method: Some("GET".to_string()),
                    parameter: Some("X-Forwarded-Host".to_string()),
                    payload: Some(evil.to_string()),
                    evidence: Some("X-Forwarded-Host reflected in body".to_string()),
                    status_code: Some(status),
                    extra: None,
                });
            }
        }

        // Test X-Forwarded-For header (IP spoofing / access bypass)
        let bypass_headers = [
            "X-Forwarded-For",
            "X-Real-IP",
            "X-Original-URL",
            "X-Rewrite-URL",
        ];

        for header_name in bypass_headers {
            let headers = vec![(header_name.to_string(), "127.0.0.1".to_string())];
            if let Ok(resp) = client.get_with_headers(url, &headers).await {
                let status = resp.status().as_u16();
                // If we get a 200 when the original might have been 403
                if status == 200 {
                    if let Ok(orig_resp) = client.get(url).await {
                        let orig_status = orig_resp.status().as_u16();
                        if orig_status == 403 || orig_status == 401 {
                            findings.push(Finding {
                                finding_type: "access-bypass".to_string(),
                                severity: Severity::High,
                                url: url.to_string(),
                                method: Some("GET".to_string()),
                                parameter: Some(header_name.to_string()),
                                payload: Some("127.0.0.1".to_string()),
                                evidence: Some(format!(
                                    "Bypass {orig_status} → {status} via {header_name}: 127.0.0.1"
                                )),
                                status_code: Some(status),
                                extra: None,
                            });
                        }
                    }
                }
            }
        }

        Ok(findings)
    }
}
