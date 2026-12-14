use std::collections::HashMap;

use anyhow::Result;
use url::Url;

use super::Scanner;
use crate::client::HttpClient;
use crate::output::{Finding, Severity};

pub struct GraphqlIntrospectScanner;

impl GraphqlIntrospectScanner {
    pub fn new() -> Self {
        Self
    }
}

const GQL_PATHS: &[&str] = &[
    "/graphql",
    "/api/graphql",
    "/gql",
    "/v1/graphql",
    "/v2/graphql",
    "/query",
    "/api/query",
    "/graphiql",
    "/altair",
    "/playground",
    "/api/v1/graphql",
    "/graphql/v1",
    "/admin/graphql",
    "/internal/graphql",
];

const INTROSPECTION_QUERY: &str =
    r#"{"query":"{ __schema { queryType { name } mutationType { name } types { name kind fields { name type { name kind ofType { name } } } } } }"}"#;

const SIMPLE_PROBE: &str = r#"{"query":"{ __typename }"}"#;

const BATCH_PROBE: &str = r#"[{"query":"{ __typename }"},{"query":"{ __typename }"}]"#;

fn extract_mutations(body: &str) -> Vec<String> {
    let mut mutations = Vec::new();
    if let Ok(val) = serde_json::from_str::<serde_json::Value>(body) {
        if let Some(types) = val
            .pointer("/data/__schema/types")
            .and_then(|v| v.as_array())
        {
            for t in types {
                let name = t.get("name").and_then(|n| n.as_str()).unwrap_or("");
                if name.starts_with("__") || name.is_empty() {
                    continue;
                }
                let kind = t.get("kind").and_then(|k| k.as_str()).unwrap_or("");
                if kind == "OBJECT" {
                    if let Some(fields) = t.get("fields").and_then(|f| f.as_array()) {
                        for field in fields {
                            let fname = field.get("name").and_then(|n| n.as_str()).unwrap_or("");
                            let lower = fname.to_lowercase();
                            if lower.starts_with("create")
                                || lower.starts_with("update")
                                || lower.starts_with("delete")
                                || lower.starts_with("remove")
                                || lower.starts_with("add")
                                || lower.starts_with("set")
                                || lower.starts_with("register")
                                || lower.starts_with("login")
                                || lower.starts_with("reset")
                                || lower.starts_with("change")
                                || lower.starts_with("transfer")
                                || lower.starts_with("grant")
                                || lower.starts_with("revoke")
                                || lower.starts_with("admin")
                            {
                                mutations.push(fname.to_string());
                            }
                        }
                    }
                }
            }
        }
    }
    mutations
}

fn extract_sensitive_types(body: &str) -> Vec<String> {
    let mut sensitive = Vec::new();
    if let Ok(val) = serde_json::from_str::<serde_json::Value>(body) {
        if let Some(types) = val
            .pointer("/data/__schema/types")
            .and_then(|v| v.as_array())
        {
            for t in types {
                let name = t.get("name").and_then(|n| n.as_str()).unwrap_or("");
                if name.starts_with("__") {
                    continue;
                }
                let lower = name.to_lowercase();
                if lower.contains("user")
                    || lower.contains("admin")
                    || lower.contains("auth")
                    || lower.contains("token")
                    || lower.contains("credential")
                    || lower.contains("secret")
                    || lower.contains("password")
                    || lower.contains("payment")
                    || lower.contains("invoice")
                    || lower.contains("order")
                    || lower.contains("wallet")
                    || lower.contains("account")
                    || lower.contains("session")
                    || lower.contains("permission")
                    || lower.contains("role")
                {
                    sensitive.push(name.to_string());
                }
            }
        }
    }
    sensitive
}

fn count_types(body: &str) -> usize {
    let val = match serde_json::from_str::<serde_json::Value>(body) {
        Ok(v) => v,
        Err(_) => return 0,
    };
    val.pointer("/data/__schema/types")
        .and_then(|v| v.as_array())
        .map(|a| a.len())
        .unwrap_or(0)
}

#[async_trait::async_trait]
impl Scanner for GraphqlIntrospectScanner {
    fn name(&self) -> &str {
        "graphql-introspect"
    }

    async fn scan(&self, client: &HttpClient, url: &str) -> Result<Vec<Finding>> {
        let mut findings = Vec::new();
        let base = match Url::parse(url) {
            Ok(u) => format!("{}://{}", u.scheme(), u.host_str().unwrap_or("")),
            Err(_) => return Ok(findings),
        };

        for gql_path in GQL_PATHS {
            let target = format!("{}{}", base, gql_path);

            // Quick probe: does this path accept GraphQL at all?
            let probe = match client.post(&target, SIMPLE_PROBE, "application/json").await {
                Ok(r) => r,
                Err(_) => continue,
            };
            let probe_status = probe.status().as_u16();
            let probe_body = probe.text().await.unwrap_or_default();
            if probe_status >= 400 || !probe_body.contains("__typename") {
                // Try GET-based GraphQL
                let get_url = format!("{}?query={{__typename}}", target);
                let get_resp = match client.get(&get_url).await {
                    Ok(r) => r,
                    Err(_) => continue,
                };
                let get_body = get_resp.text().await.unwrap_or_default();
                if !get_body.contains("__typename") {
                    continue;
                }
            }

            // Full introspection
            let intro = match client
                .post(&target, INTROSPECTION_QUERY, "application/json")
                .await
            {
                Ok(r) => r,
                Err(_) => continue,
            };
            let intro_status = intro.status().as_u16();
            let intro_body = intro.text().await.unwrap_or_default();

            if intro_status >= 400 || !intro_body.contains("__schema") {
                continue;
            }

            let type_count = count_types(&intro_body);
            let sensitive = extract_sensitive_types(&intro_body);
            let mutations = extract_mutations(&intro_body);

            let severity = if !mutations.is_empty() || !sensitive.is_empty() {
                Severity::High
            } else if type_count > 20 {
                Severity::Medium
            } else {
                Severity::Low
            };

            let mut evidence = format!("GraphQL introspection enabled: {} types", type_count);
            if !sensitive.is_empty() {
                evidence.push_str(&format!(
                    "; sensitive types: {}",
                    sensitive[..sensitive.len().min(10)].join(", ")
                ));
            }
            if !mutations.is_empty() {
                evidence.push_str(&format!(
                    "; mutation-like fields: {}",
                    mutations[..mutations.len().min(10)].join(", ")
                ));
            }

            let mut extra = HashMap::new();
            extra.insert("type_count".to_string(), type_count.to_string());
            if !sensitive.is_empty() {
                extra.insert("sensitive_types".to_string(), sensitive.join(", "));
            }
            if !mutations.is_empty() {
                extra.insert("mutation_fields".to_string(), mutations.join(", "));
            }

            findings.push(Finding {
                finding_type: "graphql-introspection".to_string(),
                severity: severity.clone(),
                url: target.clone(),
                method: Some("POST".to_string()),
                parameter: None,
                payload: Some("{ __schema { ... } }".to_string()),
                evidence: Some(evidence),
                status_code: Some(intro_status),
                extra: Some(extra),
            });

            // Check for query batching (DoS / rate-limit bypass)
            let batch = match client
                .post(&target, BATCH_PROBE, "application/json")
                .await
            {
                Ok(r) => r,
                Err(_) => continue,
            };
            let batch_body = batch.text().await.unwrap_or_default();
            if batch_body.starts_with('[')
                && batch_body.contains("__typename")
                && batch_body.matches("__typename").count() >= 2
            {
                findings.push(Finding {
                    finding_type: "graphql-batching".to_string(),
                    severity: Severity::Medium,
                    url: target.clone(),
                    method: Some("POST".to_string()),
                    parameter: None,
                    payload: Some("[{query1},{query2}]".to_string()),
                    evidence: Some(
                        "GraphQL query batching enabled — rate limit bypass / DoS amplification"
                            .to_string(),
                    ),
                    status_code: Some(200),
                    extra: None,
                });
            }
        }

        Ok(findings)
    }
}
