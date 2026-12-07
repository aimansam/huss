use anyhow::Result;

use crate::client::HttpClient;
use crate::output::{Finding, Severity};
use super::Scanner;

pub struct HeaderScanner;

impl HeaderScanner {
    pub fn new() -> Self {
        Self
    }
}

#[async_trait::async_trait]
impl Scanner for HeaderScanner {
    fn name(&self) -> &str {
        "headers"
    }

    async fn scan(&self, client: &HttpClient, url: &str) -> Result<Vec<Finding>> {
        let mut findings = Vec::new();

        let resp = match client.get(url).await {
            Ok(r) => r,
            Err(_) => return Ok(findings),
        };

        let status = resp.status().as_u16();
        let headers = resp.headers().clone();

        // Missing security headers
        let security_headers = [
            ("strict-transport-security", "Missing HSTS header", Severity::Medium),
            ("x-content-type-options", "Missing X-Content-Type-Options", Severity::Low),
            ("x-frame-options", "Missing X-Frame-Options (clickjacking)", Severity::Medium),
            ("content-security-policy", "Missing Content-Security-Policy", Severity::Medium),
            ("x-xss-protection", "Missing X-XSS-Protection", Severity::Low),
            ("referrer-policy", "Missing Referrer-Policy", Severity::Low),
            ("permissions-policy", "Missing Permissions-Policy", Severity::Low),
        ];

        for (header, desc, severity) in security_headers {
            if headers.get(header).is_none() {
                findings.push(Finding {
                    finding_type: "missing-header".to_string(),
                    severity,
                    url: url.to_string(),
                    method: Some("GET".to_string()),
                    parameter: None,
                    payload: None,
                    evidence: Some(desc.to_string()),
                    status_code: Some(status),
                    extra: None,
                });
            }
        }

        // Information disclosure headers
        let disclosure_headers = [
            "server",
            "x-powered-by",
            "x-aspnet-version",
            "x-aspnetmvc-version",
        ];

        for header in disclosure_headers {
            if let Some(val) = headers.get(header) {
                if let Ok(v) = val.to_str() {
                    findings.push(Finding {
                        finding_type: "info-disclosure".to_string(),
                        severity: Severity::Info,
                        url: url.to_string(),
                        method: Some("GET".to_string()),
                        parameter: None,
                        payload: None,
                        evidence: Some(format!("{header}: {v}")),
                        status_code: Some(status),
                        extra: None,
                    });
                }
            }
        }

        // Insecure cookie flags
        for val in headers.get_all("set-cookie") {
            if let Ok(cookie) = val.to_str() {
                let cookie_lower = cookie.to_lowercase();
                let name = cookie.split('=').next().unwrap_or("unknown");

                if !cookie_lower.contains("httponly") {
                    findings.push(Finding {
                        finding_type: "insecure-cookie".to_string(),
                        severity: Severity::Low,
                        url: url.to_string(),
                        method: Some("GET".to_string()),
                        parameter: None,
                        payload: None,
                        evidence: Some(format!("Cookie '{name}' missing HttpOnly flag")),
                        status_code: Some(status),
                        extra: None,
                    });
                }

                if !cookie_lower.contains("secure") {
                    findings.push(Finding {
                        finding_type: "insecure-cookie".to_string(),
                        severity: Severity::Low,
                        url: url.to_string(),
                        method: Some("GET".to_string()),
                        parameter: None,
                        payload: None,
                        evidence: Some(format!("Cookie '{name}' missing Secure flag")),
                        status_code: Some(status),
                        extra: None,
                    });
                }

                if !cookie_lower.contains("samesite") {
                    findings.push(Finding {
                        finding_type: "insecure-cookie".to_string(),
                        severity: Severity::Low,
                        url: url.to_string(),
                        method: Some("GET".to_string()),
                        parameter: None,
                        payload: None,
                        evidence: Some(format!("Cookie '{name}' missing SameSite flag")),
                        status_code: Some(status),
                        extra: None,
                    });
                }
            }
        }

        Ok(findings)
    }
}
