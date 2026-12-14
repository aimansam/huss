use anyhow::Result;
use url::Url;

use super::Scanner;
use crate::client::HttpClient;
use crate::output::{Finding, Severity};

pub struct OauthScanner;

impl OauthScanner {
    pub fn new() -> Self {
        Self
    }
}

const OAUTH_PATHS: &[&str] = &[
    "/oauth/authorize",
    "/oauth2/authorize",
    "/auth/authorize",
    "/connect/authorize",
    "/api/oauth/authorize",
    "/oauth/auth",
    "/login/oauth/authorize",
    "/.well-known/openid-configuration",
];

const REDIRECT_BYPASSES: &[&str] = &[
    // Open redirect via subdomain confusion
    "https://evil.com",
    // @ sign confusion
    "https://legit.com@evil.com",
    // Path traversal
    "https://legit.com/callback/../../../evil.com",
    // Double URL encoding
    "https://legit.com%252f%252fevil.com",
    // Localhost/internal
    "http://localhost",
    "http://127.0.0.1",
    // Fragment override
    "https://legit.com#@evil.com",
    // Null byte
    "https://legit.com%00.evil.com",
    // Backslash
    "https://legit.com\\@evil.com",
];

fn extract_oidc_endpoints(body: &str) -> Vec<(String, String)> {
    let mut endpoints = Vec::new();
    if let Ok(val) = serde_json::from_str::<serde_json::Value>(body) {
        for key in [
            "authorization_endpoint",
            "token_endpoint",
            "userinfo_endpoint",
            "revocation_endpoint",
            "introspection_endpoint",
            "device_authorization_endpoint",
            "registration_endpoint",
        ] {
            if let Some(ep) = val.get(key).and_then(|v| v.as_str()) {
                endpoints.push((key.to_string(), ep.to_string()));
            }
        }
    }
    endpoints
}

#[async_trait::async_trait]
impl Scanner for OauthScanner {
    fn name(&self) -> &str {
        "oauth"
    }

    async fn scan(&self, client: &HttpClient, url: &str) -> Result<Vec<Finding>> {
        let mut findings = Vec::new();
        let base = match Url::parse(url) {
            Ok(u) => format!("{}://{}", u.scheme(), u.host_str().unwrap_or("")),
            Err(_) => return Ok(findings),
        };
        let host = Url::parse(url)
            .ok()
            .and_then(|u| u.host_str().map(|h| h.to_string()))
            .unwrap_or_default();

        // Phase 1: Find OAuth/OIDC endpoints
        let mut auth_endpoint = None;

        // Check OIDC discovery
        let oidc_url = format!("{}/.well-known/openid-configuration", base);
        if let Ok(resp) = client.get(&oidc_url).await {
            if resp.status().as_u16() == 200 {
                let body = resp.text().await.unwrap_or_default();
                if body.contains("authorization_endpoint") {
                    let endpoints = extract_oidc_endpoints(&body);

                    // Check for registration endpoint (dynamic client registration)
                    for (key, ep) in &endpoints {
                        if key == "registration_endpoint" {
                            findings.push(Finding {
                                finding_type: "oauth-dynamic-registration".to_string(),
                                severity: Severity::High,
                                url: ep.clone(),
                                method: Some("POST".to_string()),
                                parameter: None,
                                payload: None,
                                evidence: Some(
                                    "Dynamic client registration endpoint exposed; attacker can register malicious OAuth clients with arbitrary redirect_uri".to_string(),
                                ),
                                status_code: Some(200),
                                extra: None,
                            });
                        }
                        if key == "authorization_endpoint" {
                            auth_endpoint = Some(ep.clone());
                        }
                    }
                }
            }
        }

        // Check common OAuth paths if OIDC discovery didn't work
        if auth_endpoint.is_none() {
            for path in OAUTH_PATHS {
                if *path == "/.well-known/openid-configuration" {
                    continue;
                }
                let target = format!("{}{}", base, path);
                let resp = match client.get(&target).await {
                    Ok(r) => r,
                    Err(_) => continue,
                };
                let status = resp.status().as_u16();
                // OAuth authorize endpoints typically return 302 (to login) or
                // 400 (missing params) or 200 (consent form)
                if status == 200 || status == 302 || status == 400 {
                    let body = resp.text().await.unwrap_or_default();
                    let lower = body.to_lowercase();
                    if lower.contains("client_id")
                        || lower.contains("redirect_uri")
                        || lower.contains("response_type")
                        || lower.contains("oauth")
                        || lower.contains("authorize")
                    {
                        auth_endpoint = Some(target);
                        break;
                    }
                }
            }
        }

        // Phase 2: Test redirect_uri manipulation on the authorize endpoint
        if let Some(ref auth_ep) = auth_endpoint {
            for bypass in REDIRECT_BYPASSES {
                let test_url = if auth_ep.contains('?') {
                    format!(
                        "{}&redirect_uri={}&response_type=code&client_id=test",
                        auth_ep,
                        urlencoding::encode(bypass)
                    )
                } else {
                    format!(
                        "{}?redirect_uri={}&response_type=code&client_id=test",
                        auth_ep,
                        urlencoding::encode(bypass)
                    )
                };

                let resp = match client.get(&test_url).await {
                    Ok(r) => r,
                    Err(_) => continue,
                };

                let status = resp.status().as_u16();

                // If we get a 302 redirect that includes our evil redirect_uri,
                // the OAuth server accepted it
                if status == 302 || status == 301 {
                    if let Some(location) = resp.headers().get("location") {
                        let loc = location.to_str().unwrap_or("");
                        if loc.contains("evil.com")
                            || loc.contains("localhost")
                            || loc.contains("127.0.0.1")
                        {
                            findings.push(Finding {
                                finding_type: "oauth-redirect-bypass".to_string(),
                                severity: Severity::Critical,
                                url: test_url,
                                method: Some("GET".to_string()),
                                parameter: Some("redirect_uri".to_string()),
                                payload: Some(bypass.to_string()),
                                evidence: Some(format!(
                                    "OAuth authorize accepted attacker-controlled redirect_uri; redirect to: {}. Auth code / token theft possible.",
                                    loc
                                )),
                                status_code: Some(status),
                                extra: None,
                            });
                            break;
                        }
                    }
                }

                // If the response body contains our redirect_uri without error,
                // it may be reflected in a consent form
                if status == 200 {
                    let body = resp.text().await.unwrap_or_default();
                    if body.contains("evil.com")
                        && !body.to_lowercase().contains("invalid")
                        && !body.to_lowercase().contains("error")
                        && !body.to_lowercase().contains("not allowed")
                    {
                        findings.push(Finding {
                            finding_type: "oauth-redirect-reflected".to_string(),
                            severity: Severity::High,
                            url: test_url,
                            method: Some("GET".to_string()),
                            parameter: Some("redirect_uri".to_string()),
                            payload: Some(bypass.to_string()),
                            evidence: Some(
                                "Attacker redirect_uri reflected in OAuth consent page without error; may allow token theft if user approves".to_string(),
                            ),
                            status_code: Some(200),
                            extra: None,
                        });
                        break;
                    }
                }
            }

            // Phase 3: Check for missing state parameter (CSRF)
            let test_url = if auth_ep.contains('?') {
                format!(
                    "{}&redirect_uri=https://{}/callback&response_type=code&client_id=test",
                    auth_ep, host
                )
            } else {
                format!(
                    "{}?redirect_uri=https://{}/callback&response_type=code&client_id=test",
                    auth_ep, host
                )
            };

            if let Ok(resp) = client.get(&test_url).await {
                let status = resp.status().as_u16();
                if status == 302 {
                    if let Some(location) = resp.headers().get("location") {
                        let loc = location.to_str().unwrap_or("");
                        // If the redirect doesn't require a state parameter, CSRF is possible
                        if !loc.contains("state=") && loc.contains("code") {
                            findings.push(Finding {
                                finding_type: "oauth-missing-state".to_string(),
                                severity: Severity::Medium,
                                url: test_url,
                                method: Some("GET".to_string()),
                                parameter: Some("state".to_string()),
                                payload: None,
                                evidence: Some(
                                    "OAuth flow proceeds without state parameter; CSRF on login possible (attacker can force victim to log in as attacker's account)".to_string(),
                                ),
                                status_code: Some(status),
                                extra: None,
                            });
                        }
                    }
                }
            }
        }

        // Phase 4: Check for token leakage via response_type=token (implicit flow)
        if let Some(ref auth_ep) = auth_endpoint {
            let implicit_url = if auth_ep.contains('?') {
                format!(
                    "{}&redirect_uri=https://{}/callback&response_type=token&client_id=test",
                    auth_ep, host
                )
            } else {
                format!(
                    "{}?redirect_uri=https://{}/callback&response_type=token&client_id=test",
                    auth_ep, host
                )
            };

            if let Ok(resp) = client.get(&implicit_url).await {
                let status = resp.status().as_u16();
                let body = resp.text().await.unwrap_or_default();
                // If implicit flow is supported (not rejected with error), that's notable
                if status == 200 || status == 302 {
                    let lower = body.to_lowercase();
                    if !lower.contains("unsupported_response_type")
                        && !lower.contains("invalid_request")
                        && !lower.contains("response_type")
                    {
                        findings.push(Finding {
                            finding_type: "oauth-implicit-flow".to_string(),
                            severity: Severity::Low,
                            url: implicit_url,
                            method: Some("GET".to_string()),
                            parameter: Some("response_type".to_string()),
                            payload: Some("token".to_string()),
                            evidence: Some(
                                "OAuth implicit flow (response_type=token) is enabled; tokens exposed in URL fragment, vulnerable to leakage via referrer/history".to_string(),
                            ),
                            status_code: Some(status),
                            extra: None,
                        });
                    }
                }
            }
        }

        Ok(findings)
    }
}
