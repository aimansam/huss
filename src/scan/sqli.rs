use anyhow::Result;
use url::Url;

use crate::client::HttpClient;
use crate::output::{Finding, Severity};
use super::Scanner;

pub struct SqliScanner;

impl SqliScanner {
    pub fn new() -> Self {
        Self
    }
}

const SQLI_PAYLOADS: &[(&str, &[&str])] = &[
    ("'", &["SQL syntax", "mysql_", "sqlite3", "ORA-", "PostgreSQL", "ODBC", "Microsoft SQL", "syntax error", "unclosed quotation"]),
    ("\"", &["SQL syntax", "mysql_", "sqlite3", "ORA-", "PostgreSQL", "ODBC", "Microsoft SQL"]),
    ("' OR '1'='1", &[]),
    ("1 OR 1=1", &[]),
    ("' UNION SELECT NULL--", &["SQL syntax", "UNION"]),
    ("1; WAITFOR DELAY '0:0:5'--", &[]),
    ("1' AND SLEEP(5)--", &[]),
    ("1 AND 1=1", &[]),
    ("1 AND 1=2", &[]),
];

#[async_trait::async_trait]
impl Scanner for SqliScanner {
    fn name(&self) -> &str {
        "sqli"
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

        // Get baseline response
        let baseline = match client.get(url).await {
            Ok(r) => match r.text().await {
                Ok(b) => b,
                Err(_) => return Ok(findings),
            },
            Err(_) => return Ok(findings),
        };

        for (param_name, original_value) in &params {
            // Error-based detection
            for (payload, error_sigs) in SQLI_PAYLOADS {
                let test_url = replace_param(url, param_name, payload);

                if let Ok(resp) = client.get(&test_url).await {
                    let status = resp.status().as_u16();
                    if let Ok(body) = resp.text().await {
                        // Check for SQL error messages
                        let body_lower = body.to_lowercase();
                        for sig in *error_sigs {
                            if body_lower.contains(&sig.to_lowercase()) && !baseline.to_lowercase().contains(&sig.to_lowercase()) {
                                findings.push(Finding {
                                    finding_type: "sqli-error".to_string(),
                                    severity: Severity::High,
                                    url: test_url.clone(),
                                    method: Some("GET".to_string()),
                                    parameter: Some(param_name.clone()),
                                    payload: Some(payload.to_string()),
                                    evidence: Some(format!("SQL error signature: {sig}")),
                                    status_code: Some(status),
                                    extra: None,
                                });
                                break;
                            }
                        }
                    }
                }
            }

            // Boolean-based detection
            let true_url = replace_param(url, param_name, &format!("{original_value} AND 1=1"));
            let false_url = replace_param(url, param_name, &format!("{original_value} AND 1=2"));

            if let (Ok(true_resp), Ok(false_resp)) =
                (client.get(&true_url).await, client.get(&false_url).await)
            {
                let true_status = true_resp.status().as_u16();
                let _false_status = false_resp.status().as_u16();
                let true_body = true_resp.text().await.unwrap_or_default();
                let false_body = false_resp.text().await.unwrap_or_default();

                if true_body.len() != false_body.len()
                    && (true_body.len() as i64 - baseline.len() as i64).abs() < 100
                    && (true_body.len() as i64 - false_body.len() as i64).abs() > 50
                {
                    findings.push(Finding {
                        finding_type: "sqli-boolean".to_string(),
                        severity: Severity::High,
                        url: url.to_string(),
                        method: Some("GET".to_string()),
                        parameter: Some(param_name.clone()),
                        payload: Some("Boolean-based blind".to_string()),
                        evidence: Some(format!(
                            "Response diff: true={} bytes, false={} bytes, baseline={} bytes",
                            true_body.len(),
                            false_body.len(),
                            baseline.len()
                        )),
                        status_code: Some(true_status),
                        extra: None,
                    });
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
