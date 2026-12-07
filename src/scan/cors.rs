use anyhow::Result;

use crate::client::HttpClient;
use crate::output::{Finding, Severity};
use super::Scanner;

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

        let origins = [
            "https://evil.com",
            "null",
            "https://evil.target.com",
        ];

        for origin in origins {
            let headers = vec![("Origin".to_string(), origin.to_string())];

            if let Ok(resp) = client.get_with_headers(url, &headers).await {
                let status = resp.status().as_u16();
                let resp_headers = resp.headers().clone();

                let acao = resp_headers
                    .get("access-control-allow-origin")
                    .and_then(|v| v.to_str().ok())
                    .unwrap_or("");

                let acac = resp_headers
                    .get("access-control-allow-credentials")
                    .and_then(|v| v.to_str().ok())
                    .unwrap_or("");

                if acao == origin || acao == "*" {
                    let severity = if acac.eq_ignore_ascii_case("true") {
                        Severity::High
                    } else if acao == "*" {
                        Severity::Medium
                    } else {
                        Severity::Medium
                    };

                    let evidence = if acac.eq_ignore_ascii_case("true") {
                        format!("ACAO: {acao}, ACAC: true (credentials exposed)")
                    } else {
                        format!("ACAO: {acao}")
                    };

                    findings.push(Finding {
                        finding_type: "cors-misconfiguration".to_string(),
                        severity,
                        url: url.to_string(),
                        method: Some("GET".to_string()),
                        parameter: None,
                        payload: Some(format!("Origin: {origin}")),
                        evidence: Some(evidence),
                        status_code: Some(status),
                        extra: None,
                    });
                    break;
                }
            }
        }

        Ok(findings)
    }
}
