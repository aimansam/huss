use std::collections::HashMap;

use anyhow::Result;
use url::Url;

use super::Scanner;
use crate::client::HttpClient;
use crate::output::{Finding, Severity};

pub struct PrivescScanner;

impl PrivescScanner {
    pub fn new() -> Self {
        Self
    }
}

const ADMIN_PARAMS: &[(&str, &str)] = &[
    ("admin", "true"),
    ("isAdmin", "true"),
    ("is_admin", "true"),
    ("role", "admin"),
    ("user_role", "admin"),
    ("access_level", "admin"),
    ("privilege", "admin"),
    ("debug", "true"),
    ("internal", "true"),
    ("staff", "true"),
    ("superuser", "true"),
];

const METHOD_OVERRIDE_HEADERS: &[(&str, &str)] = &[
    ("X-HTTP-Method-Override", "PUT"),
    ("X-HTTP-Method", "PUT"),
    ("X-Method-Override", "PUT"),
];

const ADMIN_API_PATHS: &[&str] = &[
    "/api/admin/users",
    "/api/v1/admin/users",
    "/api/users?role=admin",
    "/api/admin/settings",
    "/api/admin/config",
    "/admin/api/users",
    "/api/internal/users",
    "/api/v1/internal/config",
    "/api/admin/dashboard",
    "/internal/api/users",
    "/management/users",
    "/api/admin",
    "/api/staff",
];

#[async_trait::async_trait]
impl Scanner for PrivescScanner {
    fn name(&self) -> &str {
        "privesc"
    }

    async fn scan(&self, client: &HttpClient, url: &str) -> Result<Vec<Finding>> {
        let mut findings = Vec::new();
        let base = match Url::parse(url) {
            Ok(u) => format!("{}://{}", u.scheme(), u.host_str().unwrap_or("")),
            Err(_) => return Ok(findings),
        };

        // Phase 1: Parameter injection — add admin/role params to existing URLs
        // If the original URL has query params, the app is an API; try adding
        // privilege-related params
        let parsed = match Url::parse(url) {
            Ok(u) => u,
            Err(_) => return Ok(findings),
        };

        if parsed.query().is_some() {
            let original = match client.get(url).await {
                Ok(r) => r,
                Err(_) => return Ok(findings),
            };
            let original_status = original.status().as_u16();
            if original_status != 200 {
                return Ok(findings);
            }
            let original_body = original.text().await.unwrap_or_default();
            let original_len = original_body.len();

            for (param, value) in ADMIN_PARAMS {
                // Skip if param already exists in URL
                if url.contains(&format!("{}=", param)) {
                    continue;
                }
                let test_url = format!("{}&{}={}", url, param, value);
                let resp = match client.get(&test_url).await {
                    Ok(r) => r,
                    Err(_) => continue,
                };
                let status = resp.status().as_u16();
                if status != 200 {
                    continue;
                }
                let body = resp.text().await.unwrap_or_default();

                // Check if response changed meaningfully (more data returned)
                if body.len() > original_len + 100
                    && body.len() > original_len * 11 / 10
                    && body != original_body
                {
                    let lower = body.to_lowercase();
                    // Extra confidence: response contains admin-like content
                    let has_admin_content = lower.contains("admin")
                        || lower.contains("permission")
                        || lower.contains("role")
                        || lower.contains("privilege")
                        || lower.contains("internal")
                        || lower.contains("staff")
                        || lower.contains("superuser");

                    if has_admin_content {
                        findings.push(Finding {
                            finding_type: "privesc-param-injection".to_string(),
                            severity: Severity::High,
                            url: test_url,
                            method: Some("GET".to_string()),
                            parameter: Some(param.to_string()),
                            payload: Some(format!("{}={}", param, value)),
                            evidence: Some(format!(
                                "Adding {}={} returned {} more bytes with admin-related content; possible privilege escalation via mass assignment",
                                param, value, body.len() - original_len
                            )),
                            status_code: Some(200),
                            extra: None,
                        });
                    }
                }
            }
        }

        // Phase 2: Check admin API endpoints directly (many apps expose them
        // relying only on frontend routing for access control)
        for path in ADMIN_API_PATHS {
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
            let body = resp.text().await.unwrap_or_default();

            // Must be JSON/API response, not an HTML SPA page
            if ct.contains("text/html") {
                continue;
            }
            if body.len() < 20 {
                continue;
            }
            // Must look like actual data
            let lower = body.to_lowercase();
            if lower.contains("not found")
                || lower.contains("unauthorized")
                || lower.contains("forbidden")
            {
                continue;
            }
            // Must have some structure (JSON)
            if !body.starts_with('{') && !body.starts_with('[') {
                continue;
            }

            let has_sensitive = lower.contains("email")
                || lower.contains("user")
                || lower.contains("password")
                || lower.contains("token")
                || lower.contains("key")
                || lower.contains("config")
                || lower.contains("setting");

            if has_sensitive {
                findings.push(Finding {
                    finding_type: "exposed-admin-api".to_string(),
                    severity: Severity::Critical,
                    url: target,
                    method: Some("GET".to_string()),
                    parameter: None,
                    payload: None,
                    evidence: Some(format!(
                        "Admin API endpoint accessible without authentication; returns {}B of JSON with sensitive fields",
                        body.len()
                    )),
                    status_code: Some(200),
                    extra: None,
                });
            }
        }

        // Phase 3: HTTP method override — some apps check auth only on POST
        // but not on overridden PUT/PATCH via headers
        for path in &["/api/admin", "/admin/settings", "/api/users"] {
            let target = format!("{}{}", base, path);
            let orig = match client.get(&target).await {
                Ok(r) => r,
                Err(_) => continue,
            };
            let orig_status = orig.status().as_u16();
            if orig_status != 403 && orig_status != 401 {
                continue;
            }

            for (header, value) in METHOD_OVERRIDE_HEADERS {
                let headers = vec![(header.to_string(), value.to_string())];
                let resp = match client.get_with_headers(&target, &headers).await {
                    Ok(r) => r,
                    Err(_) => continue,
                };
                if resp.status().as_u16() == 200 {
                    let body = resp.text().await.unwrap_or_default();
                    if body.len() > 50 {
                        findings.push(Finding {
                            finding_type: "method-override-bypass".to_string(),
                            severity: Severity::High,
                            url: target.clone(),
                            method: Some("GET".to_string()),
                            parameter: Some(header.to_string()),
                            payload: Some(format!("{}: {}", header, value)),
                            evidence: Some(format!(
                                "GET returned {}, adding {} header returned 200 ({}B); auth check bypassed via method override",
                                orig_status, header, body.len()
                            )),
                            status_code: Some(200),
                            extra: None,
                        });
                    }
                }
            }
        }

        Ok(findings)
    }
}
