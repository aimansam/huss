use anyhow::Result;

use crate::client::HttpClient;
use crate::output::{Finding, Severity};
use super::Scanner;

fn extract_root_domain(host: &str) -> String {
    let parts: Vec<&str> = host.split('.').collect();
    if parts.len() >= 2 {
        parts[parts.len() - 2..].join(".")
    } else {
        host.to_string()
    }
}

pub struct CorsScanner;

impl CorsScanner {
    pub fn new() -> Self {
        Self
    }
}

#[async_trait::async_trait]
impl Scanner for CorsScanner {
    fn name(&self) -> &str {
        "cors"
    }

    async fn scan(&self, client: &HttpClient, url: &str) -> Result<Vec<Finding>> {
        let mut findings = Vec::new();

        let parsed = url::Url::parse(url)?;
        let target_host = parsed.host_str().unwrap_or("");
        let target_domain = extract_root_domain(target_host);

        // Only test fully external origin — subdomain-scoped CORS (evil.target.com)
        // requires subdomain takeover to exploit, which is not direct impact
        let origins = [
            "https://evil.com".to_string(),
        ];

        for origin in &origins {
            let headers = vec![("Origin".to_string(), origin.clone())];

            if let Ok(resp) = client.get_with_headers(url, &headers).await {
                let status = resp.status().as_u16();
                if status >= 300 {
                    continue;
                }
                let resp_headers = resp.headers().clone();

                let acao = resp_headers
                    .get("access-control-allow-origin")
                    .and_then(|v| v.to_str().ok())
                    .unwrap_or("");

                let acac = resp_headers
                    .get("access-control-allow-credentials")
                    .and_then(|v| v.to_str().ok())
                    .unwrap_or("");

                // ACAO: * never sends credentials per spec — skip
                if acao == "*" {
                    continue;
                }

                // Only report if attacker origin is reflected
                if acao != origin.as_str() {
                    continue;
                }

                // Without credentials, CORS reflection is low impact
                if !acac.eq_ignore_ascii_case("true") {
                    continue;
                }

                findings.push(Finding {
                    finding_type: "cors-misconfiguration".to_string(),
                    severity: Severity::High,
                    url: url.to_string(),
                    method: Some("GET".to_string()),
                    parameter: None,
                    payload: Some(format!("Origin: {origin}")),
                    evidence: Some(format!("ACAO: {acao}, ACAC: true (credentials exposed)")),
                    status_code: Some(status),
                    extra: None,
                });
                break;
            }
        }

        Ok(findings)
    }
}
