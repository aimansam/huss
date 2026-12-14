use anyhow::Result;
use url::Url;

use super::Scanner;
use crate::client::HttpClient;
use crate::output::{Finding, Severity};

pub struct BizLogicScanner;

impl BizLogicScanner {
    pub fn new() -> Self {
        Self
    }
}

struct ParamTamper {
    target_params: &'static [&'static str],
    payloads: &'static [(&'static str, &'static str)],
    finding_type: &'static str,
    description: &'static str,
}

const TAMPERS: &[ParamTamper] = &[
    ParamTamper {
        target_params: &["price", "amount", "total", "cost", "value", "fee"],
        payloads: &[
            ("-1", "negative value"),
            ("0", "zero value"),
            ("0.001", "tiny value"),
            ("99999999", "huge value"),
        ],
        finding_type: "bizlogic-price-tamper",
        description: "price/amount parameter accepted modified values",
    },
    ParamTamper {
        target_params: &["quantity", "qty", "count", "num"],
        payloads: &[
            ("-1", "negative quantity"),
            ("0", "zero quantity"),
            ("999999", "huge quantity"),
        ],
        finding_type: "bizlogic-quantity-tamper",
        description: "quantity parameter accepted modified values",
    },
    ParamTamper {
        target_params: &["discount", "coupon_value", "discount_percent"],
        payloads: &[
            ("100", "full discount"),
            ("999", "over 100% discount"),
            ("-50", "negative discount"),
        ],
        finding_type: "bizlogic-discount-tamper",
        description: "discount parameter accepted modified values",
    },
];

fn is_api_endpoint(url: &str) -> bool {
    let lower = url.to_lowercase();
    lower.contains("/api/")
        || lower.contains("/v1/")
        || lower.contains("/v2/")
        || lower.contains("/rest/")
        || lower.contains("/graphql")
}

#[async_trait::async_trait]
impl Scanner for BizLogicScanner {
    fn name(&self) -> &str {
        "bizlogic"
    }

    async fn scan(&self, client: &HttpClient, url: &str) -> Result<Vec<Finding>> {
        let mut findings = Vec::new();
        let base = match Url::parse(url) {
            Ok(u) => format!("{}://{}", u.scheme(), u.host_str().unwrap_or("")),
            Err(_) => return Ok(findings),
        };
        let parsed = match Url::parse(url) {
            Ok(u) => u,
            Err(_) => return Ok(findings),
        };

        // Phase 1: Parameter tampering on URLs with numeric params
        let query_params: Vec<(String, String)> = parsed.query_pairs()
            .map(|(k, v)| (k.to_string(), v.to_string()))
            .collect();

        if !query_params.is_empty() {
            let original = match client.get(url).await {
                Ok(r) => r,
                Err(_) => return Ok(findings),
            };
            let original_status = original.status().as_u16();
            if original_status != 200 {
                return Ok(findings);
            }
            let original_body = original.text().await.unwrap_or_default();

            for tamper in TAMPERS {
                for (param_name, param_value) in &query_params {
                    let lower_name = param_name.to_lowercase();
                    if !tamper.target_params.iter().any(|t| lower_name.contains(t)) {
                        continue;
                    }
                    // Original must be a number
                    if param_value.parse::<f64>().is_err() {
                        continue;
                    }

                    for (payload, payload_desc) in tamper.payloads {
                        let mut new_params: Vec<String> = Vec::new();
                        for (k, v) in &query_params {
                            if k == param_name {
                                new_params.push(format!("{}={}", k, payload));
                            } else {
                                new_params.push(format!("{}={}", k, v));
                            }
                        }
                        let test_url = format!(
                            "{}://{}{}?{}",
                            parsed.scheme(),
                            parsed.host_str().unwrap_or(""),
                            parsed.path(),
                            new_params.join("&")
                        );

                        let resp = match client.get(&test_url).await {
                            Ok(r) => r,
                            Err(_) => continue,
                        };
                        let status = resp.status().as_u16();
                        if status != 200 {
                            continue;
                        }
                        let body = resp.text().await.unwrap_or_default();

                        // If the server accepted the tampered value without error
                        let lower = body.to_lowercase();
                        if lower.contains("error")
                            || lower.contains("invalid")
                            || lower.contains("must be")
                            || lower.contains("cannot be")
                            || lower.contains("not allowed")
                        {
                            continue;
                        }

                        // Response should differ from original (the tampered
                        // value affected the output)
                        if body == original_body {
                            continue;
                        }

                        // Check if response contains a price/total that changed
                        let has_financial_data = lower.contains("total")
                            || lower.contains("price")
                            || lower.contains("amount")
                            || lower.contains("cost")
                            || lower.contains("balance")
                            || lower.contains("fee")
                            || lower.contains("$")
                            || lower.contains("usd")
                            || lower.contains("eur");

                        if has_financial_data {
                            findings.push(Finding {
                                finding_type: tamper.finding_type.to_string(),
                                severity: Severity::High,
                                url: test_url,
                                method: Some("GET".to_string()),
                                parameter: Some(param_name.clone()),
                                payload: Some(format!(
                                    "{}={} ({})",
                                    param_name, payload, payload_desc
                                )),
                                evidence: Some(format!(
                                    "{}: {}={} accepted as {} (original: {}); response contains financial data",
                                    tamper.description, param_name, payload, payload_desc, param_value
                                )),
                                status_code: Some(200),
                                extra: None,
                            });
                            break;
                        }
                    }
                }
            }
        }

        // Phase 2: Check for exposed payment/checkout APIs without auth
        if is_api_endpoint(url) || query_params.is_empty() {
            let sensitive_apis = [
                ("/api/orders", "orders API"),
                ("/api/v1/orders", "orders API"),
                ("/api/payments", "payments API"),
                ("/api/v1/payments", "payments API"),
                ("/api/transactions", "transactions API"),
                ("/api/invoices", "invoices API"),
                ("/api/checkout", "checkout API"),
                ("/api/cart", "cart API"),
                ("/api/wallet", "wallet API"),
                ("/api/balance", "balance API"),
                ("/api/v1/wallet", "wallet API"),
                ("/api/v1/balance", "balance API"),
            ];

            for (path, desc) in sensitive_apis {
                let target = format!("{}{}", base, path);
                let resp = match client.get(&target).await {
                    Ok(r) => r,
                    Err(_) => continue,
                };
                let status = resp.status().as_u16();
                if status != 200 {
                    continue;
                }
                let ct = resp
                    .headers()
                    .get("content-type")
                    .and_then(|v| v.to_str().ok())
                    .unwrap_or("")
                    .to_lowercase();
                if ct.contains("text/html") {
                    continue;
                }
                let body = resp.text().await.unwrap_or_default();
                if body.len() < 20 {
                    continue;
                }
                if !body.starts_with('{') && !body.starts_with('[') {
                    continue;
                }
                let lower = body.to_lowercase();
                if lower.contains("unauthorized")
                    || lower.contains("not found")
                    || lower.contains("forbidden")
                {
                    continue;
                }

                // Must have actual data
                let has_data = lower.contains("amount")
                    || lower.contains("total")
                    || lower.contains("price")
                    || lower.contains("balance")
                    || lower.contains("status")
                    || lower.contains("user")
                    || lower.contains("email")
                    || lower.contains("address");

                if has_data {
                    findings.push(Finding {
                        finding_type: "exposed-financial-api".to_string(),
                        severity: Severity::High,
                        url: target,
                        method: Some("GET".to_string()),
                        parameter: None,
                        payload: None,
                        evidence: Some(format!(
                            "{} accessible without authentication; returns {}B with financial/user data",
                            desc,
                            body.len()
                        )),
                        status_code: Some(200),
                        extra: None,
                    });
                }
            }
        }

        Ok(findings)
    }
}
