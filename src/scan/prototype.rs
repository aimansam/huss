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

        // Fetch baseline — if marker already present, skip entirely
        let baseline = match client.get(url).await {
            Ok(r) => r.text().await.unwrap_or_default(),
            Err(_) => return Ok(findings),
        };

        for (payload, marker) in PP_PAYLOADS {
            let sep = if url.contains('?') { "&" } else { "?" };
            let test_url = format!("{url}{sep}{payload}");

            if let Ok(resp) = client.get(&test_url).await {
                let status = resp.status().as_u16();
                if let Ok(body) = resp.text().await {
                    // The marker must appear as a JSON property: "huss":"polluted"
                    // Not just the strings "huss" and "polluted" separately
                    let pollution_sig = format!("\"{marker}\":\"polluted\"");
                    let pollution_sig_spaced = format!("\"{marker}\": \"polluted\"");
                    if (body.contains(&pollution_sig) || body.contains(&pollution_sig_spaced))
                        && !baseline.contains(&pollution_sig)
                        && !baseline.contains(&pollution_sig_spaced)
                    {
                        // Exclude if it appears inside a "currentQuery" context —
                        // Drupal/CMS sites echo query params back in JSON settings
                        let is_query_reflection = body.contains("currentQuery")
                            && (body.contains(&format!("__proto__[{marker}]"))
                                || body.contains(&format!("__proto__%5B{marker}%5D"))
                                || body.contains(&format!("constructor[prototype][{marker}]"))
                                || body.contains(&format!("constructor%5Bprototype%5D%5B{marker}%5D")));
                        if !is_query_reflection {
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
                    }
                }
            }
        }

        Ok(findings)
    }
}
