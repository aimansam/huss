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

const SQL_ERROR_SIGS: &[&str] = &[
    "you have an error in your sql syntax",
    "mysql_fetch",
    "mysql_num_rows",
    "mysql_query",
    "pg_query",
    "pg_exec",
    "sqlite3_",
    "sqlite_error",
    "ora-00",
    "ora-01",
    "ora-06512",
    "postgresql error",
    "psqlexception",
    "odbc sql server driver",
    "microsoft ole db provider for sql server",
    "unclosed quotation mark",
    "quoted string not properly terminated",
    "sqlstate",
    "sql command not properly ended",
    "unexpected end of sql command",
    "invalid column name",
    "unknown column",
    "unterminated string literal",
    "javax.persistence",
    "hibernate",
    "sqlexception",
    "sql error",
    "warning: mysql_",
    "warning: pg_",
    "warning: sqlite",
    "supplied argument is not a valid mysql",
    "division by zero",
];

const SQLI_PAYLOADS: &[(&str, bool)] = &[
    ("'", false),
    ("\"", false),
    ("' OR '1'='1", false),
    ("' UNION SELECT NULL--", false),
    ("1; WAITFOR DELAY '0:0:5'--", true),
    ("1' AND SLEEP(5)--", true),
    ("1 AND 1=1", false),
    ("1 AND 1=2", false),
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

        let baseline_lower = baseline.to_lowercase();

        // Deduplicate param names
        let mut seen_params = std::collections::HashSet::new();
        let unique_params: Vec<(String, String)> = params.into_iter()
            .filter(|(k, _)| seen_params.insert(k.to_string()))
            .collect();

        for (param_name, original_value) in &unique_params {
            // Error-based detection
            for (payload, is_time_based) in SQLI_PAYLOADS {
                if *is_time_based {
                    // Time-based blind — compare against control request
                    let control_url = replace_param(url, param_name, "husstest");
                    let ctrl_start = std::time::Instant::now();
                    let _ = client.get(&control_url).await;
                    let ctrl_time = ctrl_start.elapsed();

                    let test_url = replace_param(url, param_name, payload);
                    let start = std::time::Instant::now();
                    if let Ok(_resp) = client.get(&test_url).await {
                        let elapsed = start.elapsed();
                        if elapsed.as_secs() >= 4 && elapsed.as_secs_f64() - ctrl_time.as_secs_f64() > 3.0 {
                            let ctrl2_start = std::time::Instant::now();
                            let _ = client.get(&control_url).await;
                            let ctrl2_time = ctrl2_start.elapsed();

                            let start2 = std::time::Instant::now();
                            let _ = client.get(&test_url).await;
                            let elapsed2 = start2.elapsed();
                            if elapsed2.as_secs() >= 4 && elapsed2.as_secs_f64() - ctrl2_time.as_secs_f64() > 3.0 {
                                findings.push(Finding {
                                    finding_type: "sqli-blind".to_string(),
                                    severity: Severity::High,
                                    url: test_url,
                                    method: Some("GET".to_string()),
                                    parameter: Some(param_name.clone()),
                                    payload: Some(payload.to_string()),
                                    evidence: Some(format!(
                                        "Time-based: {:.1}s vs control {:.1}s (x2: {:.1}s vs {:.1}s)",
                                        elapsed.as_secs_f64(), ctrl_time.as_secs_f64(),
                                        elapsed2.as_secs_f64(), ctrl2_time.as_secs_f64(),
                                    )),
                                    status_code: None,
                                    extra: None,
                                });
                                break;
                            }
                        }
                    }
                    continue;
                }

                let test_url = replace_param(url, param_name, payload);
                if let Ok(resp) = client.get(&test_url).await {
                    let status = resp.status().as_u16();
                    if let Ok(body) = resp.text().await {
                        let body_lower = body.to_lowercase();
                        for sig in SQL_ERROR_SIGS {
                            if body_lower.contains(sig) && !baseline_lower.contains(sig) {
                                findings.push(Finding {
                                    finding_type: "sqli-error".to_string(),
                                    severity: Severity::High,
                                    url: test_url.clone(),
                                    method: Some("GET".to_string()),
                                    parameter: Some(param_name.clone()),
                                    payload: Some(payload.to_string()),
                                    evidence: Some(format!("SQL error: {sig}")),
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

                // All three responses must have meaningful content (not empty/dropped)
                // Use proportional thresholds — on a 500KB page, 100 bytes is noise
                let page_size = baseline.len().max(1) as f64;
                let true_vs_baseline = (true_body.len() as i64 - baseline.len() as i64).abs() as f64;
                let true_vs_false = (true_body.len() as i64 - false_body.len() as i64).abs() as f64;
                // true response should be ~same as baseline (<1% diff)
                // false response should be meaningfully different (>5% diff OR >500 bytes)
                if true_body.len() > 500
                    && false_body.len() > 500
                    && baseline.len() > 500
                    && true_body.len() != false_body.len()
                    && (true_vs_baseline / page_size) < 0.01
                    && (true_vs_false / page_size) > 0.05
                {
                    // Confirm with a second pair to rule out generic value-change behavior
                    let confirm_true = replace_param(url, param_name, &format!("{original_value} OR 1=1"));
                    let confirm_false = replace_param(url, param_name, &format!("{original_value} OR 1=2"));
                    let confirmed = if let (Ok(ct_resp), Ok(cf_resp)) =
                        (client.get(&confirm_true).await, client.get(&confirm_false).await)
                    {
                        let ct_body = ct_resp.text().await.unwrap_or_default();
                        let cf_body = cf_resp.text().await.unwrap_or_default();
                        let ct_vs_baseline = (ct_body.len() as i64 - baseline.len() as i64).abs() as f64;
                        let ct_vs_cf = (ct_body.len() as i64 - cf_body.len() as i64).abs() as f64;
                        (ct_vs_baseline / page_size) < 0.01 && (ct_vs_cf / page_size) > 0.05
                    } else { false };
                    if confirmed {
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
