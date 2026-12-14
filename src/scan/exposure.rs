use anyhow::Result;
use url::Url;

use super::Scanner;
use crate::client::HttpClient;
use crate::output::{Finding, Severity};

pub struct ExposureScanner;

impl ExposureScanner {
    pub fn new() -> Self {
        Self
    }
}

struct PathCheck {
    path: &'static str,
    signatures: &'static [&'static str],
    finding_type: &'static str,
    severity: Severity,
    description: &'static str,
}

const PATHS: &[PathCheck] = &[
    PathCheck {
        path: "/.env",
        signatures: &[
            "DB_PASSWORD",
            "DB_HOST",
            "API_KEY",
            "SECRET_KEY",
            "APP_KEY",
            "DATABASE_URL",
            "AWS_ACCESS_KEY",
        ],
        finding_type: "exposed-env",
        severity: Severity::Critical,
        description: ".env file exposed with credentials",
    },
    PathCheck {
        path: "/.git/config",
        signatures: &["[core]", "repositoryformatversion"],
        finding_type: "exposed-git",
        severity: Severity::High,
        description: ".git/config exposed — source code disclosure",
    },
    PathCheck {
        path: "/.git/HEAD",
        signatures: &["ref: refs/"],
        finding_type: "exposed-git",
        severity: Severity::High,
        description: ".git/HEAD exposed — source code disclosure",
    },
    PathCheck {
        path: "/server-status",
        signatures: &["Apache Server Status", "Total accesses", "Server uptime"],
        finding_type: "exposed-status",
        severity: Severity::Medium,
        description: "Apache server-status exposed",
    },
    PathCheck {
        path: "/server-info",
        signatures: &["Apache Server Information", "Server Settings"],
        finding_type: "exposed-status",
        severity: Severity::Medium,
        description: "Apache server-info exposed",
    },
    PathCheck {
        path: "/actuator/env",
        signatures: &["activeProfiles", "propertySources", "systemProperties"],
        finding_type: "exposed-actuator",
        severity: Severity::High,
        description: "Spring Boot actuator /env exposed",
    },
    PathCheck {
        path: "/actuator/health",
        signatures: &["\"status\"", "\"UP\"", "\"DOWN\""],
        finding_type: "exposed-actuator",
        severity: Severity::Low,
        description: "Spring Boot actuator /health exposed",
    },
    PathCheck {
        path: "/actuator/configprops",
        signatures: &["configprops", "beans", "prefix"],
        finding_type: "exposed-actuator",
        severity: Severity::High,
        description: "Spring Boot actuator configprops exposed",
    },
    PathCheck {
        path: "/actuator/mappings",
        signatures: &["dispatcherServlets", "requestMappingConditions"],
        finding_type: "exposed-actuator",
        severity: Severity::Medium,
        description: "Spring Boot actuator mappings exposed",
    },
    PathCheck {
        path: "/.DS_Store",
        signatures: &["Bud1"],
        finding_type: "exposed-dsstore",
        severity: Severity::Low,
        description: ".DS_Store file exposed — directory listing possible",
    },
    PathCheck {
        path: "/phpinfo.php",
        signatures: &["phpinfo()", "PHP Version", "PHP License"],
        finding_type: "exposed-phpinfo",
        severity: Severity::Medium,
        description: "phpinfo() page exposed",
    },
    PathCheck {
        path: "/info.php",
        signatures: &["phpinfo()", "PHP Version", "PHP License"],
        finding_type: "exposed-phpinfo",
        severity: Severity::Medium,
        description: "phpinfo() page exposed",
    },
    PathCheck {
        path: "/wp-config.php.bak",
        signatures: &["DB_NAME", "DB_USER", "DB_PASSWORD", "table_prefix"],
        finding_type: "exposed-config",
        severity: Severity::Critical,
        description: "WordPress config backup exposed with database credentials",
    },
    PathCheck {
        path: "/wp-config.php~",
        signatures: &["DB_NAME", "DB_USER", "DB_PASSWORD", "table_prefix"],
        finding_type: "exposed-config",
        severity: Severity::Critical,
        description: "WordPress config backup exposed with database credentials",
    },
    PathCheck {
        path: "/web.config",
        signatures: &["connectionString", "<appSettings>", "password"],
        finding_type: "exposed-config",
        severity: Severity::High,
        description: "IIS web.config exposed with sensitive settings",
    },
    PathCheck {
        path: "/.htaccess",
        signatures: &["RewriteRule", "RewriteEngine", "AuthType", "Require"],
        finding_type: "exposed-htaccess",
        severity: Severity::Medium,
        description: ".htaccess file exposed",
    },
    PathCheck {
        path: "/elmah.axd",
        signatures: &["Error Log for", "ELMAH", "errorDetail"],
        finding_type: "exposed-errorlog",
        severity: Severity::High,
        description: "ELMAH error log exposed",
    },
    PathCheck {
        path: "/trace.axd",
        signatures: &["Application Trace", "Request Details", "Trace Information"],
        finding_type: "exposed-trace",
        severity: Severity::High,
        description: "ASP.NET trace.axd exposed",
    },
    PathCheck {
        path: "/swagger.json",
        signatures: &["\"swagger\"", "\"openapi\"", "\"paths\""],
        finding_type: "exposed-api-docs",
        severity: Severity::Low,
        description: "Swagger/OpenAPI spec exposed",
    },
    PathCheck {
        path: "/api-docs",
        signatures: &["\"swagger\"", "\"openapi\"", "\"paths\""],
        finding_type: "exposed-api-docs",
        severity: Severity::Low,
        description: "API documentation exposed",
    },
    PathCheck {
        path: "/graphql",
        signatures: &["__schema", "__type", "Query"],
        finding_type: "exposed-graphql",
        severity: Severity::Medium,
        description: "GraphQL endpoint with introspection enabled",
    },
    PathCheck {
        path: "/_profiler",
        signatures: &["Symfony Profiler", "sf-toolbar", "profiler"],
        finding_type: "exposed-debug",
        severity: Severity::High,
        description: "Symfony profiler exposed",
    },
    PathCheck {
        path: "/debug/pprof/",
        signatures: &["Types of profiles available", "heap", "goroutine"],
        finding_type: "exposed-debug",
        severity: Severity::High,
        description: "Go pprof debug endpoint exposed",
    },
    PathCheck {
        path: "/debug/vars",
        signatures: &["cmdline", "memstats"],
        finding_type: "exposed-debug",
        severity: Severity::High,
        description: "Go expvar debug endpoint exposed",
    },
    PathCheck {
        path: "/.dockerenv",
        signatures: &[],
        finding_type: "exposed-docker",
        severity: Severity::Low,
        description: "Docker environment detected",
    },
    PathCheck {
        path: "/composer.json",
        signatures: &["\"require\"", "\"autoload\"", "\"name\""],
        finding_type: "exposed-config",
        severity: Severity::Low,
        description: "Composer config exposed — dependency disclosure",
    },
    PathCheck {
        path: "/package.json",
        signatures: &["\"dependencies\"", "\"scripts\"", "\"name\""],
        finding_type: "exposed-config",
        severity: Severity::Low,
        description: "package.json exposed — dependency disclosure",
    },
    PathCheck {
        path: "/.aws/credentials",
        signatures: &["aws_access_key_id", "aws_secret_access_key"],
        finding_type: "exposed-credentials",
        severity: Severity::Critical,
        description: "AWS credentials file exposed",
    },
    PathCheck {
        path: "/config.php.bak",
        signatures: &["<?php", "password", "database"],
        finding_type: "exposed-config",
        severity: Severity::Critical,
        description: "PHP config backup with credentials",
    },
    PathCheck {
        path: "/backup.sql",
        signatures: &["CREATE TABLE", "INSERT INTO", "DROP TABLE"],
        finding_type: "exposed-database",
        severity: Severity::Critical,
        description: "SQL database dump exposed",
    },
    PathCheck {
        path: "/dump.sql",
        signatures: &["CREATE TABLE", "INSERT INTO", "DROP TABLE"],
        finding_type: "exposed-database",
        severity: Severity::Critical,
        description: "SQL database dump exposed",
    },
    PathCheck {
        path: "/crossdomain.xml",
        signatures: &["allow-access-from domain=\"*\""],
        finding_type: "exposed-crossdomain",
        severity: Severity::Medium,
        description: "Overly permissive crossdomain.xml",
    },
    PathCheck {
        path: "/clientaccesspolicy.xml",
        signatures: &["<domain uri=\"*\""],
        finding_type: "exposed-crossdomain",
        severity: Severity::Medium,
        description: "Overly permissive clientaccesspolicy.xml",
    },
    PathCheck {
        path: "/.well-known/openid-configuration",
        signatures: &["issuer", "authorization_endpoint", "token_endpoint"],
        finding_type: "exposed-oidc",
        severity: Severity::Info,
        description: "OpenID Connect configuration exposed",
    },
];

#[async_trait::async_trait]
impl Scanner for ExposureScanner {
    fn name(&self) -> &str {
        "exposure"
    }

    async fn scan(&self, client: &HttpClient, url: &str) -> Result<Vec<Finding>> {
        let mut findings = Vec::new();

        let base = match Url::parse(url) {
            Ok(u) => format!("{}://{}", u.scheme(), u.host_str().unwrap_or("")),
            Err(_) => return Ok(findings),
        };

        // Get a baseline 404 to detect soft-404 pages
        let not_found_body = match client
            .get(&format!("{}/aHR0cHM6Ly9ub3RoaW5n_{}", base, rand_path()))
            .await
        {
            Ok(resp) => {
                let body = resp.text().await.unwrap_or_default();
                body
            }
            Err(_) => String::new(),
        };
        let baseline_len = not_found_body.len();

        for check in PATHS {
            let target = format!("{}{}", base, check.path);

            let resp = match client.get(&target).await {
                Ok(r) => r,
                Err(_) => continue,
            };

            let status = resp.status().as_u16();

            // Skip non-200 responses
            if status != 200 {
                continue;
            }

            let content_type = resp
                .headers()
                .get("content-type")
                .and_then(|v| v.to_str().ok())
                .unwrap_or("")
                .to_lowercase();
            let body = resp.text().await.unwrap_or_default();

            // Skip empty responses
            if body.is_empty() {
                continue;
            }

            // For .env files: must NOT be HTML (Shopify storefronts, SPAs return HTML for all paths)
            if check.path == "/.env" || check.path == "/.aws/credentials" {
                if content_type.contains("text/html")
                    || body.trim_start().starts_with("<!doctype")
                    || body.trim_start().starts_with("<!DOCTYPE")
                    || body.trim_start().starts_with("<html")
                {
                    continue;
                }
            }

            // For actuator/debug endpoints and web.config: must NOT be HTML
            // SPAs return HTML for all paths; real configs are XML/JSON/plaintext
            if check.path.starts_with("/actuator")
                || check.path.starts_with("/debug")
                || check.path == "/web.config"
            {
                if content_type.contains("text/html")
                    || body.trim_start().starts_with("<!doctype")
                    || body.trim_start().starts_with("<!DOCTYPE")
                    || body.trim_start().starts_with("<html")
                {
                    continue;
                }
            }

            // Soft-404 detection: if body length is similar to baseline 404 and no signatures match,
            // it's likely a custom error page
            if check.signatures.is_empty() {
                // For checks without signatures (like .dockerenv), just verify it exists with 200
                // but skip if body looks like a 404 page
                if is_soft_404(&body, baseline_len) {
                    continue;
                }
            } else {
                // Strip URL-reflected content: WAF/error pages often reflect the requested path
                // back in their response, causing the scanner to match its own path signatures.
                let path_encoded = urlencoding::encode(check.path).to_string();
                let cleaned = body
                    .replace(check.path, "")
                    .replace(&path_encoded, "")
                    .replace(&check.path.replace("/", "%2F"), "");

                let matched = check.signatures.iter().any(|sig| cleaned.contains(sig));
                if !matched {
                    continue;
                }

                // Skip WAF/block pages
                if is_waf_page(&body) {
                    continue;
                }

                // Skip if body is too similar to baseline 404 (soft-404 that happens to match)
                if is_soft_404(&body, baseline_len) {
                    continue;
                }
            }

            findings.push(Finding {
                finding_type: check.finding_type.to_string(),
                severity: check.severity.clone(),
                url: target,
                method: Some("GET".to_string()),
                parameter: None,
                payload: None,
                evidence: Some(check.description.to_string()),
                status_code: Some(status),
                extra: None,
            });
        }

        // Check GraphQL introspection separately (POST request)
        let graphql_url = format!("{}/graphql", base);
        let gql_body = r#"{"query":"{__schema{types{name}}}"}"#;
        if let Ok(resp) = client
            .post(&graphql_url, gql_body, "application/json")
            .await
        {
            if resp.status().as_u16() == 200 {
                let body = resp.text().await.unwrap_or_default();
                if body.contains("__schema") && body.contains("types") && body.contains("name") {
                    // Only add if we didn't already find it via GET
                    if !findings.iter().any(|f| f.url.contains("/graphql")) {
                        findings.push(Finding {
                            finding_type: "exposed-graphql".to_string(),
                            severity: Severity::Medium,
                            url: graphql_url,
                            method: Some("POST".to_string()),
                            parameter: None,
                            payload: Some("{__schema{types{name}}}".to_string()),
                            evidence: Some("GraphQL introspection enabled".to_string()),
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

fn rand_path() -> String {
    use std::time::{SystemTime, UNIX_EPOCH};
    let t = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_nanos();
    format!("{:x}", t % 0xFFFFFF)
}

fn is_waf_page(body: &str) -> bool {
    let lower = body.to_lowercase();
    lower.contains("waf_block")
        || lower.contains("captcha-delivery")
        || lower.contains("cf-browser-verification")
        || lower.contains("ddos-guard")
        || lower.contains("access denied")
        || lower.contains("web application firewall")
        || lower.contains("security verification")
        || lower.contains("punish/block")
        || (lower.contains("\"action\"") && lower.contains("\"block\""))
}

fn is_soft_404(body: &str, baseline_len: usize) -> bool {
    let body_lower = body.to_lowercase();

    // Common 404 page indicators
    if body_lower.contains("not found")
        || body_lower.contains("page not found")
        || body_lower.contains("404")
        || body_lower.contains("does not exist")
        || body_lower.contains("no such file")
    {
        return true;
    }

    // If body length is within 20% of baseline 404, likely soft-404
    if baseline_len > 0 {
        let diff = if body.len() > baseline_len {
            body.len() - baseline_len
        } else {
            baseline_len - body.len()
        };
        let threshold = baseline_len / 5;
        if diff < threshold {
            return true;
        }
    }

    false
}
