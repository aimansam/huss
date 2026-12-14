use anyhow::Result;
use url::Url;

use super::Scanner;
use crate::client::HttpClient;
use crate::output::{Finding, Severity};

pub struct RaceConditionScanner;

impl RaceConditionScanner {
    pub fn new() -> Self {
        Self
    }
}

struct RaceTarget {
    path_contains: &'static [&'static str],
    description: &'static str,
}

const RACE_TARGETS: &[RaceTarget] = &[
    RaceTarget {
        path_contains: &["coupon", "voucher", "promo", "discount", "redeem"],
        description: "coupon/voucher redemption",
    },
    RaceTarget {
        path_contains: &["transfer", "send", "withdraw", "payout"],
        description: "money transfer",
    },
    RaceTarget {
        path_contains: &["follow", "like", "vote", "upvote", "rate"],
        description: "social action",
    },
    RaceTarget {
        path_contains: &["invite", "referral", "bonus"],
        description: "invite/referral bonus",
    },
    RaceTarget {
        path_contains: &["claim", "reward", "faucet", "airdrop"],
        description: "reward claim",
    },
];

fn is_race_sensitive_endpoint(url: &str) -> Option<&'static str> {
    let lower = url.to_lowercase();
    for target in RACE_TARGETS {
        for keyword in target.path_contains {
            if lower.contains(keyword) {
                return Some(target.description);
            }
        }
    }
    None
}

#[async_trait::async_trait]
impl Scanner for RaceConditionScanner {
    fn name(&self) -> &str {
        "race-condition"
    }

    async fn scan(&self, client: &HttpClient, url: &str) -> Result<Vec<Finding>> {
        let mut findings = Vec::new();
        let base = match Url::parse(url) {
            Ok(u) => format!("{}://{}", u.scheme(), u.host_str().unwrap_or("")),
            Err(_) => return Ok(findings),
        };

        // Phase 1: Detect state-changing endpoints that lack idempotency
        // Send identical GET requests in parallel and check for race indicators
        let description = match is_race_sensitive_endpoint(url) {
            Some(d) => d,
            None => {
                // Also check common API patterns on the base URL
                let api_paths = [
                    "/api/claim",
                    "/api/redeem",
                    "/api/transfer",
                    "/api/withdraw",
                    "/api/v1/claim",
                    "/api/v1/redeem",
                ];
                for path in api_paths {
                    let target = format!("{}{}", base, path);
                    let resp = match client.get(&target).await {
                        Ok(r) => r,
                        Err(_) => continue,
                    };
                    let status = resp.status().as_u16();
                    // 405 Method Not Allowed on GET means there IS a POST endpoint here
                    if status == 405 {
                        let body = resp.text().await.unwrap_or_default();
                        let lower = body.to_lowercase();
                        if lower.contains("method not allowed") || lower.contains("post") {
                            findings.push(Finding {
                                finding_type: "race-condition-target".to_string(),
                                severity: Severity::Info,
                                url: target,
                                method: Some("GET".to_string()),
                                parameter: None,
                                payload: None,
                                evidence: Some(
                                    "State-changing endpoint found (405 on GET = POST expected); test for race condition with concurrent POST requests".to_string(),
                                ),
                                status_code: Some(status),
                                extra: None,
                            });
                        }
                    }
                }
                return Ok(findings);
            }
        };

        // Phase 2: For URLs that match race-sensitive patterns, send 5 parallel
        // GET requests and check if responses are inconsistent (indicating
        // shared mutable state without proper locking)
        let mut handles = Vec::new();
        for _ in 0..5 {
            let client_clone = client.clone();
            let url_clone = url.to_string();
            handles.push(tokio::spawn(async move {
                match client_clone.get(&url_clone).await {
                    Ok(r) => {
                        let status = r.status().as_u16();
                        let body = r.text().await.unwrap_or_default();
                        Some((status, body.len(), body))
                    }
                    Err(_) => None,
                }
            }));
        }

        let mut results = Vec::new();
        for handle in handles {
            if let Ok(Some(result)) = handle.await {
                results.push(result);
            }
        }

        if results.len() < 3 {
            return Ok(findings);
        }

        // Check for inconsistent responses (different status codes or wildly
        // different body sizes indicate shared state issues)
        let statuses: Vec<u16> = results.iter().map(|(s, _, _)| *s).collect();
        let unique_statuses: std::collections::HashSet<u16> = statuses.iter().copied().collect();
        let sizes: Vec<usize> = results.iter().map(|(_, s, _)| *s).collect();
        let min_size = sizes.iter().copied().min().unwrap_or(0);
        let max_size = sizes.iter().copied().max().unwrap_or(0);

        let status_inconsistent = unique_statuses.len() > 1
            && !unique_statuses.iter().all(|s| *s == 200 || *s == 304);
        let size_inconsistent = min_size > 0 && max_size > min_size * 2;

        if status_inconsistent || size_inconsistent {
            findings.push(Finding {
                finding_type: "race-condition-suspect".to_string(),
                severity: Severity::Medium,
                url: url.to_string(),
                method: Some("GET".to_string()),
                parameter: None,
                payload: Some(format!("5 concurrent requests")),
                evidence: Some(format!(
                    "{} endpoint shows inconsistent concurrent responses: statuses={:?}, sizes={:?}; shared state may lack proper locking",
                    description, statuses, sizes
                )),
                status_code: None,
                extra: None,
            });
        }

        // Phase 3: Check if the endpoint lacks anti-replay headers
        if let Some((status, _, ref body)) = results.first() {
            if *status == 200 {
                let lower = body.to_lowercase();
                // Check for idempotency key support
                let has_idempotency = lower.contains("idempotency")
                    || lower.contains("idempotent")
                    || lower.contains("request-id")
                    || lower.contains("x-request-id");

                if !has_idempotency {
                    findings.push(Finding {
                        finding_type: "race-condition-target".to_string(),
                        severity: Severity::Low,
                        url: url.to_string(),
                        method: Some("GET".to_string()),
                        parameter: None,
                        payload: None,
                        evidence: Some(format!(
                            "{} endpoint responds to concurrent requests without idempotency controls; test with authenticated POST for duplicate processing",
                            description
                        )),
                        status_code: Some(*status),
                        extra: None,
                    });
                }
            }
        }

        Ok(findings)
    }
}
