use anyhow::Result;

use super::Scanner;
use crate::client::HttpClient;
use crate::output::{Finding, Severity};

pub struct AccessBypassScanner;

impl AccessBypassScanner {
    pub fn new() -> Self {
        Self
    }
}

#[async_trait::async_trait]
impl Scanner for AccessBypassScanner {
    fn name(&self) -> &str {
        "access-bypass"
    }

    async fn scan(&self, client: &HttpClient, url: &str) -> Result<Vec<Finding>> {
        let mut findings = Vec::new();

        let bypass_headers = [
            "X-Forwarded-For",
            "X-Real-IP",
            "X-Original-URL",
            "X-Rewrite-URL",
        ];

        let baseline_resp = client.get(url).await;
        let (baseline_status, baseline_len) = if let Ok(r) = baseline_resp {
            let s = r.status().as_u16();
            let b = r.text().await.unwrap_or_default();
            (s, b.len())
        } else {
            (0, 0)
        };

        if baseline_status != 403 && baseline_status != 401 {
            return Ok(findings);
        }

        for header_name in bypass_headers {
            let headers = vec![(header_name.to_string(), "127.0.0.1".to_string())];
            if let Ok(resp) = client.get_with_headers(url, &headers).await {
                let status = resp.status().as_u16();
                let body = resp.text().await.unwrap_or_default();
                let body_len = body.len();
                if status != 200 || body_len <= baseline_len {
                    continue;
                }

                let size_diff = body_len - baseline_len;
                let min_len = baseline_len.max(1);
                if size_diff * 100 / min_len <= 20 {
                    continue;
                }

                let confirm_baseline = client.get(url).await;
                let confirm_bl_status = confirm_baseline
                    .map(|r| r.status().as_u16())
                    .unwrap_or(0);
                if confirm_bl_status != 403 && confirm_bl_status != 401 {
                    continue;
                }
                let confirm_bypass = client.get_with_headers(url, &headers).await;
                let confirm_status = if let Ok(r) = confirm_bypass {
                    let s = r.status().as_u16();
                    let _ = r.text().await;
                    s
                } else {
                    0
                };
                if confirm_status != 200 {
                    continue;
                }

                let is_ip_header =
                    header_name.contains("Forwarded-For") || header_name == "X-Real-IP";
                let control_value = if is_ip_header {
                    "203.0.113.7"
                } else {
                    "/huss-nonexistent-control-path"
                };
                let control_headers =
                    vec![(header_name.to_string(), control_value.to_string())];
                let control_status =
                    if let Ok(r) = client.get_with_headers(url, &control_headers).await {
                        let s = r.status().as_u16();
                        let _ = r.text().await;
                        s
                    } else {
                        0
                    };
                if control_status == 200 {
                    continue;
                }

                let body_lower = body.to_lowercase();
                if [
                    "captcha",
                    "cloudflare",
                    "attention required",
                    "access denied",
                    "request blocked",
                    "waf",
                ]
                .iter()
                .any(|s| body_lower.contains(s))
                {
                    continue;
                }

                findings.push(Finding {
                    finding_type: "access-bypass".to_string(),
                    severity: Severity::High,
                    url: url.to_string(),
                    method: Some("GET".to_string()),
                    parameter: Some(header_name.to_string()),
                    payload: Some("127.0.0.1".to_string()),
                    evidence: Some(format!(
                        "Bypass {baseline_status} → {status} via {header_name}: 127.0.0.1 (body {baseline_len}→{body_len}); control {control_value} → {control_status}"
                    )),
                    status_code: Some(status),
                    extra: None,
                });
            }
        }

        Ok(findings)
    }
}
