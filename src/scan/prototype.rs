use anyhow::Result;

use super::Scanner;
use crate::client::HttpClient;
use crate::output::{Finding, Severity};

pub struct PrototypePollutionScanner;

impl PrototypePollutionScanner {
    pub fn new() -> Self {
        Self
    }
}

const PP_PAYLOADS: &[(&str, &str)] = &[
    ("__proto__[huss]=polluted", "huss"),
    ("__proto__.huss=polluted", "huss"),
    ("constructor[prototype][huss]=polluted", "huss"),
    ("constructor.prototype.huss=polluted", "huss"),
];

#[async_trait::async_trait]
impl Scanner for PrototypePollutionScanner {
    fn name(&self) -> &str {
        "prototype-pollution"
    }

    async fn scan(&self, client: &HttpClient, url: &str) -> Result<Vec<Finding>> {
        let mut findings = Vec::new();

        for (payload, marker) in PP_PAYLOADS {
            let sep = if url.contains('?') { "&" } else { "?" };
            let test_url = format!("{url}{sep}{payload}");

            if let Ok(resp) = client.get(&test_url).await {
                let status = resp.status().as_u16();
                if let Ok(body) = resp.text().await {
                    // Check if the pollution marker appears in JSON responses
                    if body.contains(&format!("\"{marker}\"")) && body.contains("\"polluted\"") {
                        findings.push(Finding {
                            finding_type: "prototype-pollution".to_string(),
                            severity: Severity::High,
                            url: test_url.clone(),
                            method: Some("GET".to_string()),
                            parameter: Some("__proto__".to_string()),
                            payload: Some(payload.to_string()),
                            evidence: Some("Polluted property reflected in JSON response".to_string()),
                            status_code: Some(status),
                            extra: None,
                        });
                        break;
                    }

                    // Check for DOM-based indicators
                    if body.contains("__proto__") || body.contains("constructor.prototype") {
                        let body_lower = body.to_lowercase();
                        let dangerous_sinks = [
                            "innerhtml", "outerhtml", "document.write", "eval(",
                            "settimeout(", "setinterval(", "new function(",
                            "$.extend(", "_.merge(", "_.defaultsdeep(",
                            "object.assign(", "jquery.extend(",
                        ];
                        for sink in dangerous_sinks {
                            if body_lower.contains(sink) {
                                findings.push(Finding {
                                    finding_type: "prototype-pollution-dom".to_string(),
                                    severity: Severity::Medium,
                                    url: test_url.clone(),
                                    method: Some("GET".to_string()),
                                    parameter: Some("__proto__".to_string()),
                                    payload: Some(payload.to_string()),
                                    evidence: Some(format!(
                                        "Prototype references + dangerous sink: {sink}"
                                    )),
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

        Ok(findings)
    }
}
