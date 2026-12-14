use anyhow::Result;
use url::Url;

use super::Scanner;
use crate::client::HttpClient;
use crate::output::{Finding, Severity};

pub struct TwofaBypassScanner;

impl TwofaBypassScanner {
    pub fn new() -> Self {
        Self
    }
}

const TWOFA_PATHS: &[&str] = &[
    "/2fa",
    "/mfa",
    "/verify",
    "/otp",
    "/two-factor",
    "/auth/2fa",
    "/auth/mfa",
    "/auth/verify",
    "/login/2fa",
    "/login/verify",
    "/account/2fa",
    "/api/2fa/verify",
    "/api/mfa/verify",
    "/api/auth/verify-otp",
    "/api/v1/auth/2fa",
];

const POST_AUTH_PATHS: &[&str] = &[
    "/dashboard",
    "/account",
    "/profile",
    "/settings",
    "/api/me",
    "/api/user",
    "/api/v1/me",
    "/api/v1/user",
    "/home",
    "/app",
    "/console",
    "/panel",
];

#[async_trait::async_trait]
impl Scanner for TwofaBypassScanner {
    fn name(&self) -> &str {
        "2fa-bypass"
    }

    async fn scan(&self, client: &HttpClient, url: &str) -> Result<Vec<Finding>> {
        let mut findings = Vec::new();
        let base = match Url::parse(url) {
            Ok(u) => format!("{}://{}", u.scheme(), u.host_str().unwrap_or("")),
            Err(_) => return Ok(findings),
        };

        // Phase 1: Detect 2FA/MFA endpoints
        let mut twofa_found = false;
        for path in TWOFA_PATHS {
            let target = format!("{}{}", base, path);
            let resp = match client.get(&target).await {
                Ok(r) => r,
                Err(_) => continue,
            };
            let status = resp.status().as_u16();
            if status == 404 || status >= 500 {
                continue;
            }
            let has_ratelimit_headers = resp
                .headers()
                .keys()
                .any(|k| {
                    let name = k.as_str().to_lowercase();
                    name.contains("ratelimit")
                        || name.contains("rate-limit")
                        || name.contains("x-ratelimit")
                        || name.contains("retry-after")
                });
            let body = resp.text().await.unwrap_or_default();
            let lower = body.to_lowercase();

            if lower.contains("verification code")
                || lower.contains("two-factor")
                || lower.contains("2fa")
                || lower.contains("authenticator")
                || lower.contains("one-time")
                || lower.contains("otp")
                || lower.contains("mfa")
                || lower.contains("totp")
            {
                twofa_found = true;

                if status == 200
                    && (lower.contains("<form") || lower.contains("<input"))
                    && !lower.contains("session expired")
                    && !lower.contains("please log in")
                    && !lower.contains("redirect")
                {
                    findings.push(Finding {
                        finding_type: "2fa-no-session-check".to_string(),
                        severity: Severity::Medium,
                        url: target.clone(),
                        method: Some("GET".to_string()),
                        parameter: None,
                        payload: None,
                        evidence: Some(
                            "2FA verification form accessible without an authenticated session; test if submitting a code works without prior login step".to_string(),
                        ),
                        status_code: Some(status),
                        extra: None,
                    });
                }

                let headers_indicate_ratelimit = has_ratelimit_headers;

                // POST to the 2FA endpoint with empty/dummy code
                let post_body = r#"{"code":"000000"}"#;
                if let Ok(post_resp) = client
                    .post(&target, post_body, "application/json")
                    .await
                {
                    let post_status = post_resp.status().as_u16();
                    let post_headers_ratelimit = post_resp.headers().keys().any(|k| {
                        let name = k.as_str().to_lowercase();
                        name.contains("ratelimit")
                            || name.contains("rate-limit")
                            || name.contains("x-ratelimit")
                    });
                    let post_body_text = post_resp.text().await.unwrap_or_default();

                    // If we get a normal error (not 429) and no rate-limit
                    // headers, the endpoint may be vulnerable
                    if post_status != 429
                        && !post_headers_ratelimit
                        && !headers_indicate_ratelimit
                    {
                        let lower_post = post_body_text.to_lowercase();
                        // Must have actually processed our request
                        // (not "not logged in" or "session required")
                        if lower_post.contains("invalid")
                            || lower_post.contains("incorrect")
                            || lower_post.contains("wrong")
                            || lower_post.contains("expired")
                        {
                            findings.push(Finding {
                                finding_type: "2fa-no-ratelimit".to_string(),
                                severity: Severity::High,
                                url: target.clone(),
                                method: Some("POST".to_string()),
                                parameter: Some("code".to_string()),
                                payload: Some("000000".to_string()),
                                evidence: Some(format!(
                                    "2FA endpoint validates codes without rate limiting (status={}, no ratelimit headers); 6-digit codes are exhaustible in ~1M attempts",
                                    post_status
                                )),
                                status_code: Some(post_status),
                                extra: None,
                            });
                        }
                    }
                }

                break;
            }
        }

        // Phase 2: Direct access bypass — try accessing post-auth pages
        // directly to see if 2FA step can be skipped
        if twofa_found {
            for path in POST_AUTH_PATHS {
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
                let lower = body.to_lowercase();

                // Check if the page has user-specific content (dashboard, settings)
                // while being accessible without auth
                let is_authenticated_content = (lower.contains("dashboard")
                    || lower.contains("account")
                    || lower.contains("settings")
                    || lower.contains("profile"))
                    && !lower.contains("log in")
                    && !lower.contains("sign in")
                    && !lower.contains("login");

                // For API endpoints, check if JSON data is returned
                let is_api_data = !ct.contains("text/html")
                    && (body.starts_with('{') || body.starts_with('['))
                    && body.len() > 20
                    && !lower.contains("unauthorized")
                    && !lower.contains("not found");

                if is_api_data {
                    findings.push(Finding {
                        finding_type: "2fa-bypass-direct-access".to_string(),
                        severity: Severity::High,
                        url: target,
                        method: Some("GET".to_string()),
                        parameter: None,
                        payload: None,
                        evidence: Some(format!(
                            "Post-auth API endpoint accessible without 2FA; returns {}B of data despite 2FA being configured",
                            body.len()
                        )),
                        status_code: Some(200),
                        extra: None,
                    });
                }
            }
        }

        // Phase 3: Check for 2FA disable without confirmation
        let disable_paths = [
            "/api/2fa/disable",
            "/api/mfa/disable",
            "/account/2fa/disable",
            "/settings/security/2fa/disable",
            "/api/v1/auth/2fa/disable",
        ];
        for path in disable_paths {
            let target = format!("{}{}", base, path);
            let resp = match client.get(&target).await {
                Ok(r) => r,
                Err(_) => continue,
            };
            let status = resp.status().as_u16();
            // 405 means the endpoint exists but needs POST/DELETE
            if status == 405 {
                findings.push(Finding {
                    finding_type: "2fa-disable-endpoint".to_string(),
                    severity: Severity::Low,
                    url: target,
                    method: Some("GET".to_string()),
                    parameter: None,
                    payload: None,
                    evidence: Some(
                        "2FA disable endpoint exists (405 on GET); test with authenticated POST/DELETE for CSRF on 2FA disable"
                            .to_string(),
                    ),
                    status_code: Some(status),
                    extra: None,
                });
            }
        }

        Ok(findings)
    }
}
