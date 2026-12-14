use anyhow::Result;
use url::Url;

use super::Scanner;
use crate::client::HttpClient;
use crate::output::{Finding, Severity};

pub struct PasswordResetScanner;

impl PasswordResetScanner {
    pub fn new() -> Self {
        Self
    }
}

const RESET_PATHS: &[&str] = &[
    "/password/reset",
    "/forgot-password",
    "/forgot_password",
    "/auth/forgot-password",
    "/auth/reset-password",
    "/api/password/reset",
    "/api/auth/forgot-password",
    "/api/v1/auth/forgot-password",
    "/api/v1/password/reset",
    "/account/forgot-password",
    "/users/password/new",
    "/reset-password",
    "/password-reset",
    "/api/forgot-password",
];

#[async_trait::async_trait]
impl Scanner for PasswordResetScanner {
    fn name(&self) -> &str {
        "password-reset"
    }

    async fn scan(&self, client: &HttpClient, url: &str) -> Result<Vec<Finding>> {
        let mut findings = Vec::new();
        let base = match Url::parse(url) {
            Ok(u) => format!("{}://{}", u.scheme(), u.host_str().unwrap_or("")),
            Err(_) => return Ok(findings),
        };

        for path in RESET_PATHS {
            let target = format!("{}{}", base, path);
            let resp = match client.get(&target).await {
                Ok(r) => r,
                Err(_) => continue,
            };
            let status = resp.status().as_u16();
            if status == 404 || status >= 500 {
                continue;
            }
            let body = resp.text().await.unwrap_or_default();
            let lower = body.to_lowercase();

            let is_reset_page = lower.contains("reset")
                || lower.contains("forgot")
                || lower.contains("recover")
                || lower.contains("email")
                    && (lower.contains("password") || lower.contains("account"));

            if !is_reset_page {
                continue;
            }

            // Test 1: Host header poisoning on reset endpoint
            // If the reset email link uses the Host header, an attacker can
            // intercept the reset token
            let poison_headers = vec![
                ("X-Forwarded-Host".to_string(), "evil-reset-test.com".to_string()),
            ];
            let poison_resp = match client.get_with_headers(&target, &poison_headers).await {
                Ok(r) => r,
                Err(_) => continue,
            };
            let poison_body = poison_resp.text().await.unwrap_or_default();
            if poison_body.contains("evil-reset-test.com") {
                findings.push(Finding {
                    finding_type: "password-reset-poisoning".to_string(),
                    severity: Severity::High,
                    url: target.clone(),
                    method: Some("GET".to_string()),
                    parameter: Some("X-Forwarded-Host".to_string()),
                    payload: Some("evil-reset-test.com".to_string()),
                    evidence: Some(
                        "Password reset page reflects X-Forwarded-Host; reset emails may contain attacker-controlled domain in token link".to_string(),
                    ),
                    status_code: Some(status),
                    extra: None,
                });
            }

            // Test 2: Check if reset endpoint returns token in response
            // (Some APIs return the token directly instead of only emailing it)
            let test_body = r#"{"email":"test@example.com"}"#;
            if let Ok(post_resp) = client.post(&target, test_body, "application/json").await {
                let post_status = post_resp.status().as_u16();
                let post_body = post_resp.text().await.unwrap_or_default();
                let post_lower = post_body.to_lowercase();

                // Check if response contains a token/link
                if post_lower.contains("token")
                    && (post_lower.contains("reset") || post_lower.contains("password"))
                    && !post_lower.contains("csrf")
                {
                    // Look for actual token values (hex strings, UUIDs, JWTs)
                    let has_token_value = post_body.contains("eyJ") // JWT
                        || post_body.len() > 50
                            && (post_body.matches(|c: char| c.is_ascii_hexdigit()).count()
                                > post_body.len() / 3);

                    if has_token_value {
                        findings.push(Finding {
                            finding_type: "password-reset-token-leak".to_string(),
                            severity: Severity::Critical,
                            url: target.clone(),
                            method: Some("POST".to_string()),
                            parameter: Some("email".to_string()),
                            payload: Some("test@example.com".to_string()),
                            evidence: Some(format!(
                                "Password reset endpoint returns token in API response (status={}); attacker can reset any account by requesting token via API",
                                post_status
                            )),
                            status_code: Some(post_status),
                            extra: None,
                        });
                    }
                }

                // Test 3: No rate limiting on password reset
                if post_status != 429 {
                    let has_ratelimit = false; // Headers already consumed

                    // Only flag if the endpoint actually processed the request
                    // (not "method not allowed" or "bad request" for JSON parse)
                    if !has_ratelimit
                        && post_status != 405
                        && (post_lower.contains("sent")
                            || post_lower.contains("email")
                            || post_lower.contains("success")
                            || post_lower.contains("check your")
                            || post_lower.contains("not found")
                            || post_lower.contains("no account"))
                    {
                        // Check if the response differs for existing vs non-existing
                        // users (account enumeration)
                        let test_body2 =
                            r#"{"email":"definitely-not-exists-xyzzy@nonexistent-domain-test.com"}"#;
                        if let Ok(post_resp2) =
                            client.post(&target, test_body2, "application/json").await
                        {
                            let post_body2 = post_resp2.text().await.unwrap_or_default();
                            if post_body != post_body2 {
                                let size_diff = if post_body.len() > post_body2.len() {
                                    post_body.len() - post_body2.len()
                                } else {
                                    post_body2.len() - post_body.len()
                                };
                                if size_diff > 10 {
                                    findings.push(Finding {
                                        finding_type: "account-enumeration".to_string(),
                                        severity: Severity::Medium,
                                        url: target.clone(),
                                        method: Some("POST".to_string()),
                                        parameter: Some("email".to_string()),
                                        payload: None,
                                        evidence: Some(format!(
                                            "Password reset returns different responses for existing vs non-existing accounts ({}B vs {}B); user enumeration possible",
                                            post_body.len(), post_body2.len()
                                        )),
                                        status_code: Some(post_status),
                                        extra: None,
                                    });
                                }
                            }
                        }
                    }
                }
            }

            // Also try form-encoded POST (common for traditional web apps)
            let form_body = "email=test%40example.com";
            if let Ok(form_resp) = client
                .post(&target, form_body, "application/x-www-form-urlencoded")
                .await
            {
                let form_status = form_resp.status().as_u16();
                let form_body_text = form_resp.text().await.unwrap_or_default();
                let form_lower = form_body_text.to_lowercase();

                if form_lower.contains("token") && form_body_text.contains("eyJ") {
                    findings.push(Finding {
                        finding_type: "password-reset-token-leak".to_string(),
                        severity: Severity::Critical,
                        url: target.clone(),
                        method: Some("POST".to_string()),
                        parameter: Some("email".to_string()),
                        payload: Some("test@example.com (form-encoded)".to_string()),
                        evidence: Some(
                            "Password reset endpoint returns JWT token in form response".to_string(),
                        ),
                        status_code: Some(form_status),
                        extra: None,
                    });
                }
            }

            break; // Only test first matching reset endpoint
        }

        Ok(findings)
    }
}
