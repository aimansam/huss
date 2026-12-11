use anyhow::Result;
use regex::Regex;
use url::Url;

use super::Scanner;
use crate::client::HttpClient;
use crate::output::{Finding, Severity};

pub struct AuthScanner;

impl AuthScanner {
    pub fn new() -> Self {
        Self
    }
}

// Well-known auth/OAuth endpoints to probe
const AUTH_PATHS: &[&str] = &[
    "/login",
    "/signin",
    "/sign-in",
    "/auth/login",
    "/api/auth/login",
    "/oauth/authorize",
    "/oauth2/authorize",
    "/oauth/auth",
    "/authorize",
    "/connect/authorize",
    "/auth/realms/master/protocol/openid-connect/auth",
    "/.well-known/openid-configuration",
    "/.well-known/oauth-authorization-server",
    "/password/reset",
    "/forgot-password",
    "/reset-password",
    "/account/recover",
    "/api/auth/forgot",
    "/api/v1/auth/login",
    "/api/v2/auth/login",
    "/sso/login",
    "/cas/login",
    "/saml/login",
];

// redirect_uri bypass payloads — ordered from subtle to obvious
const REDIRECT_URI_BYPASSES: &[&str] = &[
    "https://evil.com",
    "https://evil.com@legitimate.com",
    "https://legitimate.com.evil.com",
    "https://legitimate.com%40evil.com",
    "https://legitimate.com/.evil.com",
    "https://legitimate.com%252f.evil.com",
    "https://legitimate.com/callback?next=https://evil.com",
    "https://legitimate.com/callback/../../../evil.com",
    "https://evil.com#@legitimate.com",
    "https://evil.com\\@legitimate.com",
    "//evil.com",
    "https://legitimate.com.evil.com/callback",
    "https://evil.com/%23@legitimate.com",
];

struct AuthEndpoint {
    url: String,
    endpoint_type: EndpointType,
    has_redirect_param: Option<String>,
    oauth_params: Vec<(String, String)>,
}

#[derive(Debug, Clone, PartialEq)]
enum EndpointType {
    OAuthAuthorize,
    OpenIdConfig,
    Login,
    PasswordReset,
    Unknown,
}

#[async_trait::async_trait]
impl Scanner for AuthScanner {
    fn name(&self) -> &str {
        "auth"
    }

    async fn scan(&self, client: &HttpClient, url: &str) -> Result<Vec<Finding>> {
        let mut findings = Vec::new();
        let parsed = match Url::parse(url) {
            Ok(u) => u,
            Err(_) => return Ok(findings),
        };

        let base = format!("{}://{}", parsed.scheme(), parsed.host_str().unwrap_or(""));

        // Phase 1: Discover auth endpoints
        let endpoints = discover_auth_endpoints(client, &base, url).await;

        for ep in &endpoints {
            match ep.endpoint_type {
                EndpointType::OAuthAuthorize => {
                    // Test OAuth-specific attacks
                    let mut f = test_redirect_uri_bypass(client, ep, &base).await;
                    findings.append(&mut f);

                    let mut f = test_missing_state(client, ep).await;
                    findings.append(&mut f);

                    let mut f = test_response_type_token(client, ep).await;
                    findings.append(&mut f);
                }
                EndpointType::OpenIdConfig => {
                    let mut f = test_openid_config(client, ep).await;
                    findings.append(&mut f);
                }
                EndpointType::PasswordReset => {
                    let mut f = test_password_reset_poisoning(client, ep).await;
                    findings.append(&mut f);
                }
                EndpointType::Login => {
                    let mut f = test_login_enumeration(client, ep, &base).await;
                    findings.append(&mut f);
                }
                EndpointType::Unknown => {}
            }
        }

        // Phase 2: Check the original URL for auth-related params
        let params: Vec<(String, String)> = parsed
            .query_pairs()
            .map(|(k, v)| (k.to_string(), v.to_string()))
            .collect();

        // If the URL itself has OAuth params, test it directly
        let has_redirect = params.iter().find(|(k, _)| {
            let kl = k.to_lowercase();
            kl == "redirect_uri" || kl == "redirect_url" || kl == "callback"
                || kl == "return_to" || kl == "return_url"
        });
        if let Some((param_name, _)) = has_redirect {
            let ep = AuthEndpoint {
                url: url.to_string(),
                endpoint_type: EndpointType::OAuthAuthorize,
                has_redirect_param: Some(param_name.clone()),
                oauth_params: params.clone(),
            };
            let mut f = test_redirect_uri_bypass(client, &ep, &base).await;
            findings.append(&mut f);
        }

        // Phase 3: Test password reset host header poisoning on the base URL
        let reset_paths = ["/password/reset", "/forgot-password", "/reset-password",
            "/account/recover", "/api/auth/forgot"];
        for path in reset_paths {
            let reset_url = format!("{base}{path}");
            let ep = AuthEndpoint {
                url: reset_url,
                endpoint_type: EndpointType::PasswordReset,
                has_redirect_param: None,
                oauth_params: vec![],
            };
            let mut f = test_password_reset_poisoning(client, &ep).await;
            findings.append(&mut f);
        }

        Ok(findings)
    }
}

async fn discover_auth_endpoints(
    client: &HttpClient,
    base: &str,
    original_url: &str,
) -> Vec<AuthEndpoint> {
    let mut endpoints = Vec::new();

    for path in AUTH_PATHS {
        let url = format!("{base}{path}");
        if let Ok(resp) = client.get(&url).await {
            let status = resp.status().as_u16();
            // Skip 404s and server errors
            if status == 404 || status >= 500 {
                continue;
            }

            let resp_headers = resp.headers().clone();
            let body = resp.text().await.unwrap_or_default();

            let ep_type = classify_endpoint(path, status, &body, &resp_headers);
            if ep_type == EndpointType::Unknown {
                continue;
            }

            // Check for redirect params in the response (e.g., login page with redirect_uri in form)
            let redirect_param = find_redirect_param(&body);

            // Extract OAuth params from redirect Location
            let oauth_params = if let Some(loc) = resp_headers.get("location") {
                if let Ok(loc_str) = loc.to_str() {
                    if let Ok(loc_url) = Url::parse(loc_str) {
                        loc_url.query_pairs()
                            .map(|(k, v)| (k.to_string(), v.to_string()))
                            .collect()
                    } else {
                        vec![]
                    }
                } else {
                    vec![]
                }
            } else {
                vec![]
            };

            endpoints.push(AuthEndpoint {
                url,
                endpoint_type: ep_type,
                has_redirect_param: redirect_param,
                oauth_params,
            });
        }
    }

    // Also crawl the original page for auth-related links
    if let Ok(resp) = client.get(original_url).await {
        if let Ok(body) = resp.text().await {
            let link_re = Regex::new(r#"(?i)(?:href|action|src)\s*=\s*["']([^"']*(?:oauth|auth|login|signin|authorize|callback)[^"']*)["']"#).unwrap();
            for cap in link_re.captures_iter(&body) {
                if let Some(href) = cap.get(1) {
                    let href_str = href.as_str();
                    let full_url = if href_str.starts_with("http") {
                        href_str.to_string()
                    } else if href_str.starts_with('/') {
                        format!("{base}{href_str}")
                    } else {
                        continue;
                    };

                    if let Ok(parsed) = Url::parse(&full_url) {
                        let path = parsed.path();
                        let ep_type = if path.contains("authorize") || path.contains("oauth") {
                            EndpointType::OAuthAuthorize
                        } else if path.contains("login") || path.contains("signin") {
                            EndpointType::Login
                        } else {
                            EndpointType::Unknown
                        };

                        if ep_type != EndpointType::Unknown {
                            let redirect_param = parsed.query_pairs()
                                .find(|(k, _)| {
                                    let kl = k.to_lowercase();
                                    kl.contains("redirect") || kl.contains("callback") || kl.contains("return")
                                })
                                .map(|(k, _)| k.to_string());

                            let oauth_params = parsed.query_pairs()
                                .map(|(k, v)| (k.to_string(), v.to_string()))
                                .collect();

                            endpoints.push(AuthEndpoint {
                                url: full_url,
                                endpoint_type: ep_type,
                                has_redirect_param: redirect_param,
                                oauth_params,
                            });
                        }
                    }
                }
            }
        }
    }

    endpoints
}

fn classify_endpoint(
    path: &str,
    status: u16,
    body: &str,
    _headers: &reqwest::header::HeaderMap,
) -> EndpointType {
    let path_lower = path.to_lowercase();
    let body_lower = body.to_lowercase();

    if path_lower.contains("well-known/openid") || path_lower.contains("well-known/oauth") {
        if body_lower.contains("authorization_endpoint") || body_lower.contains("issuer") {
            return EndpointType::OpenIdConfig;
        }
    }

    if path_lower.contains("oauth") || path_lower.contains("authorize") {
        if status == 200 || status == 302 || status == 301 || status == 400 {
            return EndpointType::OAuthAuthorize;
        }
    }

    if path_lower.contains("reset") || path_lower.contains("forgot") || path_lower.contains("recover") {
        if status == 200 || status == 302 || status == 301 || status == 405 {
            if body_lower.contains("email") || body_lower.contains("password")
                || body_lower.contains("reset") || body_lower.contains("recover")
                || status == 302 || status == 405
            {
                return EndpointType::PasswordReset;
            }
        }
    }

    if path_lower.contains("login") || path_lower.contains("signin") || path_lower.contains("sign-in") {
        if status == 200 || status == 302 || status == 301 {
            return EndpointType::Login;
        }
    }

    EndpointType::Unknown
}

fn find_redirect_param(body: &str) -> Option<String> {
    let re = Regex::new(r#"(?i)name\s*=\s*["'](redirect_uri|redirect_url|callback_url|return_url|return_to|next|continue)["']"#).unwrap();
    re.captures(body).map(|c| c[1].to_string())
}

// ── OAuth: redirect_uri bypass ──────────────────────────────────────

async fn test_redirect_uri_bypass(
    client: &HttpClient,
    ep: &AuthEndpoint,
    base: &str,
) -> Vec<Finding> {
    let mut findings = Vec::new();

    let redirect_param = match &ep.has_redirect_param {
        Some(p) => p.clone(),
        None => {
            // Try common redirect param names
            let candidates = ["redirect_uri", "redirect_url", "callback", "return_url", "return_to"];
            let mut found = None;
            for candidate in candidates {
                let test_url = if ep.url.contains('?') {
                    format!("{}&{candidate}=https://test.com", ep.url)
                } else {
                    format!("{}?{candidate}=https://test.com", ep.url)
                };
                if let Ok(resp) = client.get(&test_url).await {
                    let status = resp.status().as_u16();
                    // If it doesn't 404, the param might be accepted
                    if status != 404 {
                        if let Some(loc) = resp.headers().get("location") {
                            if let Ok(v) = loc.to_str() {
                                if v.contains("test.com") {
                                    found = Some(candidate.to_string());
                                    break;
                                }
                            }
                        }
                    }
                }
            }
            match found {
                Some(p) => p,
                None => return findings,
            }
        }
    };

    // Extract the legitimate redirect domain from the URL
    let legit_domain = Url::parse(base)
        .ok()
        .and_then(|u| u.host_str().map(|h| h.to_string()))
        .unwrap_or_default();

    for bypass in REDIRECT_URI_BYPASSES {
        let payload = bypass.replace("legitimate.com", &legit_domain);
        let test_url = replace_param(&ep.url, &redirect_param, &payload);

        if let Ok(resp) = client.get(&test_url).await {
            let status = resp.status().as_u16();
            let resp_headers = resp.headers().clone();
            let body = resp.text().await.unwrap_or_default();

            // Check if the redirect goes to evil.com
            if let Some(loc) = resp_headers.get("location") {
                if let Ok(v) = loc.to_str() {
                    if v.contains("evil.com") && !v.contains("error") {
                        findings.push(Finding {
                            finding_type: "oauth-redirect-bypass".to_string(),
                            severity: Severity::Critical,
                            url: test_url,
                            method: Some("GET".to_string()),
                            parameter: Some(redirect_param.clone()),
                            payload: Some(payload),
                            evidence: Some(format!(
                                "OAuth redirect to attacker domain: {v} (token/code theft → ATO)"
                            )),
                            status_code: Some(status),
                            extra: None,
                        });
                        return findings; // One confirmed bypass is enough
                    }
                }
            }

            // Check if the body contains a form/link pointing to evil.com
            if body.contains("evil.com") && !body.contains("error") && !body.contains("invalid") {
                let body_lower = body.to_lowercase();
                if body_lower.contains("action=") || body_lower.contains("href=") {
                    findings.push(Finding {
                        finding_type: "oauth-redirect-bypass".to_string(),
                        severity: Severity::Critical,
                        url: test_url,
                        method: Some("GET".to_string()),
                        parameter: Some(redirect_param.clone()),
                        payload: Some(payload),
                        evidence: Some("OAuth accepts attacker-controlled redirect_uri in page".to_string()),
                        status_code: Some(status),
                        extra: None,
                    });
                    return findings;
                }
            }
        }
    }

    findings
}

// ── OAuth: missing state (CSRF) ─────────────────────────────────────

async fn test_missing_state(client: &HttpClient, ep: &AuthEndpoint) -> Vec<Finding> {
    let mut findings = Vec::new();

    // Build an OAuth URL without state parameter
    let has_state = ep.oauth_params.iter().any(|(k, _)| k == "state");

    // If the endpoint already has params, remove state and test
    let mut test_url = ep.url.clone();
    if has_state {
        test_url = remove_param(&test_url, "state");
    }

    if let Ok(resp) = client.get(&test_url).await {
        let status = resp.status().as_u16();
        // If the OAuth flow proceeds without state (302 redirect, not error)
        if status == 302 || status == 301 {
            if let Some(loc) = resp.headers().get("location") {
                if let Ok(v) = loc.to_str() {
                    // The redirect shouldn't contain state if we didn't send one
                    // and the server should reject — if it redirects anyway, it's vulnerable
                    if !v.contains("error") && !v.contains("state_required") {
                        let loc_has_code_or_token = v.contains("code=") || v.contains("token=")
                            || v.contains("access_token=");
                        if loc_has_code_or_token {
                            findings.push(Finding {
                                finding_type: "oauth-missing-state".to_string(),
                                severity: Severity::High,
                                url: test_url,
                                method: Some("GET".to_string()),
                                parameter: Some("state".to_string()),
                                payload: Some("Removed state parameter".to_string()),
                                evidence: Some(format!(
                                    "OAuth flow proceeds without CSRF state param → login CSRF / ATO: {v}"
                                )),
                                status_code: Some(status),
                                extra: None,
                            });
                        }
                    }
                }
            }
        }
    }

    findings
}

// ── OAuth: implicit flow token exposure ─────────────────────────────

async fn test_response_type_token(client: &HttpClient, ep: &AuthEndpoint) -> Vec<Finding> {
    let mut findings = Vec::new();

    // Try forcing implicit grant (response_type=token) which exposes tokens in URL fragment
    let test_url = if ep.url.contains("response_type=") {
        replace_param(&ep.url, "response_type", "token")
    } else if ep.url.contains('?') {
        format!("{}&response_type=token", ep.url)
    } else {
        format!("{}?response_type=token", ep.url)
    };

    if let Ok(resp) = client.get(&test_url).await {
        let status = resp.status().as_u16();
        // If the server accepts implicit flow
        if status == 302 || status == 301 || status == 200 {
            let resp_headers = resp.headers().clone();
            let body = resp.text().await.unwrap_or_default();

            if let Some(loc) = resp_headers.get("location") {
                if let Ok(v) = loc.to_str() {
                    if v.contains("access_token=") || v.contains("#token=") {
                        findings.push(Finding {
                            finding_type: "oauth-implicit-flow".to_string(),
                            severity: Severity::High,
                            url: test_url.clone(),
                            method: Some("GET".to_string()),
                            parameter: Some("response_type".to_string()),
                            payload: Some("response_type=token".to_string()),
                            evidence: Some(format!(
                                "Implicit grant enabled — token exposed in URL fragment (Referer leakage → ATO): {v}"
                            )),
                            status_code: Some(status),
                            extra: None,
                        });
                    }
                }
            }

            // Also check if the page shows a consent screen (implicit flow accepted)
            let body_lower = body.to_lowercase();
            if body_lower.contains("access_token") && body_lower.contains("authorize") {
                if !body_lower.contains("unsupported_response_type") && !body_lower.contains("error") {
                    findings.push(Finding {
                        finding_type: "oauth-implicit-flow".to_string(),
                        severity: Severity::High,
                        url: test_url,
                        method: Some("GET".to_string()),
                        parameter: Some("response_type".to_string()),
                        payload: Some("response_type=token".to_string()),
                        evidence: Some("Implicit grant flow accepted (tokens in URL → Referer leakage)".to_string()),
                        status_code: Some(status),
                        extra: None,
                    });
                }
            }
        }
    }

    findings
}

// ── OpenID Configuration leak ───────────────────────────────────────

async fn test_openid_config(client: &HttpClient, ep: &AuthEndpoint) -> Vec<Finding> {
    let mut findings = Vec::new();

    if let Ok(resp) = client.get(&ep.url).await {
        let status = resp.status().as_u16();
        if let Ok(body) = resp.text().await {
            let body_lower = body.to_lowercase();

            // Check for sensitive endpoints exposed in config
            if body_lower.contains("authorization_endpoint") && body_lower.contains("token_endpoint") {
                // Check if registration endpoint is open (dynamic client registration)
                if body_lower.contains("registration_endpoint") {
                    let reg_re = Regex::new(r#""registration_endpoint"\s*:\s*"([^"]+)""#).unwrap();
                    if let Some(reg_cap) = reg_re.captures(&body) {
                        let reg_url = &reg_cap[1];
                        // Confirm: actually POST to the registration endpoint
                        let test_redirect = "https://huss-test.invalid/callback";
                        let reg_body = format!(
                            r#"{{"redirect_uris":["{}"],"client_name":"huss-test"}}"#,
                            test_redirect
                        );
                        let registered = if let Ok(reg_resp) = client.post(reg_url, &reg_body, "application/json").await {
                            let rs = reg_resp.status().as_u16();
                            if let Ok(rb) = reg_resp.text().await {
                                // Must return client_id AND accept our attacker redirect_uri
                                (rs == 200 || rs == 201) && rb.contains("client_id")
                                    && rb.contains(test_redirect)
                            } else { false }
                        } else { false };
                        if registered {
                            findings.push(Finding {
                                finding_type: "oauth-dynamic-registration".to_string(),
                                severity: Severity::High,
                                url: ep.url.clone(),
                                method: Some("POST".to_string()),
                                parameter: None,
                                payload: Some(reg_url.to_string()),
                                evidence: Some(
                                    "OpenID registration_endpoint accepts client registration with \
                                     arbitrary redirect_uri → attacker can create malicious OAuth client → ATO"
                                        .to_string(),
                                ),
                                status_code: Some(status),
                                extra: None,
                            });
                        }
                    }
                }

                // Extract and test the authorization endpoint
                let auth_ep_re = Regex::new(r#""authorization_endpoint"\s*:\s*"([^"]+)""#).unwrap();
                if let Some(cap) = auth_ep_re.captures(&body) {
                    let auth_url = &cap[1];
                    // Try to discover if this auth endpoint has weak redirect_uri validation
                    let test_ep = AuthEndpoint {
                        url: auth_url.to_string(),
                        endpoint_type: EndpointType::OAuthAuthorize,
                        has_redirect_param: Some("redirect_uri".to_string()),
                        oauth_params: vec![],
                    };
                    let base = Url::parse(auth_url)
                        .ok()
                        .map(|u| format!("{}://{}", u.scheme(), u.host_str().unwrap_or("")))
                        .unwrap_or_default();
                    let mut f = test_redirect_uri_bypass(client, &test_ep, &base).await;
                    findings.append(&mut f);
                }

                // Check for JWKS endpoint (can sometimes be used to forge tokens)
                if body_lower.contains("jwks_uri") {
                    let jwks_re = Regex::new(r#""jwks_uri"\s*:\s*"([^"]+)""#).unwrap();
                    if let Some(cap) = jwks_re.captures(&body) {
                        let jwks_url = &cap[1];
                        if let Ok(jwks_resp) = client.get(jwks_url).await {
                            if let Ok(jwks_body) = jwks_resp.text().await {
                                // Check for weak keys (small RSA modulus)
                                if jwks_body.contains("\"kty\":\"RSA\"") || jwks_body.contains("\"kty\": \"RSA\"") {
                                    // If using symmetric alg, that's exploitable
                                    if jwks_body.contains("\"HS256\"") || jwks_body.contains("\"HS384\"") || jwks_body.contains("\"HS512\"") {
                                        findings.push(Finding {
                                            finding_type: "oauth-jwt-confusion".to_string(),
                                            severity: Severity::Critical,
                                            url: jwks_url.to_string(),
                                            method: Some("GET".to_string()),
                                            parameter: None,
                                            payload: None,
                                            evidence: Some(
                                                "JWKS exposes symmetric + asymmetric keys — \
                                                 potential algorithm confusion attack (forge JWT → ATO)"
                                                    .to_string(),
                                            ),
                                            status_code: None,
                                            extra: None,
                                        });
                                    }
                                }
                            }
                        }
                    }
                }
            }
        }
    }

    findings
}

// ── Password reset: Host header poisoning ───────────────────────────

async fn test_password_reset_poisoning(
    client: &HttpClient,
    ep: &AuthEndpoint,
) -> Vec<Finding> {
    let mut findings = Vec::new();

    // First check the endpoint exists and shows a real password reset form
    let exists = if let Ok(resp) = client.get(&ep.url).await {
        let status = resp.status().as_u16();
        if status == 200 {
            let body = resp.text().await.unwrap_or_default().to_lowercase();
            body.contains("password") || body.contains("reset") || body.contains("forgot")
                || body.contains("email")
        } else {
            false
        }
    } else {
        false
    };

    if !exists {
        return findings;
    }

    let evil_host = "evil.huss.test";

    // Test Host header override on POST (password reset submission)
    let headers = vec![("Host".to_string(), evil_host.to_string())];
    if let Ok(resp) = client.get_with_headers(&ep.url, &headers).await {
        let status = resp.status().as_u16();
        let body = resp.text().await.unwrap_or_default();

        // Skip redirects — generic host reflection, not password reset
        if body.contains(evil_host) && status == 200 {
            let body_lower = body.to_lowercase();
            if body_lower.contains("href=") || body_lower.contains("action=") {
                findings.push(Finding {
                    finding_type: "password-reset-poisoning".to_string(),
                    severity: Severity::Critical,
                    url: ep.url.clone(),
                    method: Some("GET".to_string()),
                    parameter: Some("Host".to_string()),
                    payload: Some(evil_host.to_string()),
                    evidence: Some(format!(
                        "Password reset page uses Host header in links — \
                         attacker poisons reset email link → captures reset token → ATO"
                    )),
                    status_code: Some(status),
                    extra: None,
                });
            }
        }
    }

    // Test X-Forwarded-Host (some apps trust this for URL generation)
    let headers = vec![("X-Forwarded-Host".to_string(), evil_host.to_string())];
    if let Ok(resp) = client.get_with_headers(&ep.url, &headers).await {
        let status = resp.status().as_u16();
        let body = resp.text().await.unwrap_or_default();

        if body.contains(evil_host) && status == 200 {
            let body_lower = body.to_lowercase();
            if body_lower.contains("href=") || body_lower.contains("action=") {
                findings.push(Finding {
                    finding_type: "password-reset-poisoning".to_string(),
                    severity: Severity::Critical,
                    url: ep.url.clone(),
                    method: Some("GET".to_string()),
                    parameter: Some("X-Forwarded-Host".to_string()),
                    payload: Some(evil_host.to_string()),
                    evidence: Some(
                        "X-Forwarded-Host reflected in password reset links → ATO via reset token theft"
                            .to_string(),
                    ),
                    status_code: Some(status),
                    extra: None,
                });
            }
        }
    }

    findings
}

// ── Login: user enumeration ─────────────────────────────────────────

async fn test_login_enumeration(
    client: &HttpClient,
    ep: &AuthEndpoint,
    _base: &str,
) -> Vec<Finding> {
    let mut findings = Vec::new();

    // POST login with known-bad credentials and compare responses
    let real_user = "admin@test.com";
    let fake_user = "definitely_not_a_real_user_xq9z@test.com";
    let password = "WrongPassword123!";

    let payloads = [
        format!("username={real_user}&password={password}"),
        format!("username={fake_user}&password={password}"),
        format!("email={real_user}&password={password}"),
        format!("email={fake_user}&password={password}"),
    ];

    // Try form-encoded POST
    let resp1 = client
        .post(&ep.url, &payloads[0], "application/x-www-form-urlencoded")
        .await;
    let resp2 = client
        .post(&ep.url, &payloads[1], "application/x-www-form-urlencoded")
        .await;

    if let (Ok(r1), Ok(r2)) = (resp1, resp2) {
        let s1 = r1.status().as_u16();
        let s2 = r2.status().as_u16();
        let b1 = r1.text().await.unwrap_or_default();
        let b2 = r2.text().await.unwrap_or_default();

        // Different status codes = enumeration
        if s1 != s2 {
            findings.push(Finding {
                finding_type: "user-enumeration".to_string(),
                severity: Severity::Medium,
                url: ep.url.clone(),
                method: Some("POST".to_string()),
                parameter: Some("username".to_string()),
                payload: Some(format!("Status diff: {real_user}→{s1}, {fake_user}→{s2}")),
                evidence: Some(format!(
                    "Login returns different status for valid vs invalid users ({s1} vs {s2}) \
                     — enables credential stuffing"
                )),
                status_code: Some(s1),
                extra: None,
            });
        }

        // Different response body length (significant diff) = enumeration
        let len_diff = (b1.len() as i64 - b2.len() as i64).abs();
        if len_diff > 50 && s1 == s2 {
            let b1_lower = b1.to_lowercase();
            let b2_lower = b2.to_lowercase();
            // Check for different error messages
            let msg1_has_user = b1_lower.contains("user not found") || b1_lower.contains("account not found")
                || b1_lower.contains("no account") || b1_lower.contains("does not exist");
            let msg2_has_user = b2_lower.contains("user not found") || b2_lower.contains("account not found")
                || b2_lower.contains("no account") || b2_lower.contains("does not exist");
            let msg1_has_pass = b1_lower.contains("incorrect password") || b1_lower.contains("wrong password")
                || b1_lower.contains("invalid password");
            let msg2_has_pass = b2_lower.contains("incorrect password") || b2_lower.contains("wrong password")
                || b2_lower.contains("invalid password");

            if (msg1_has_pass && msg2_has_user) || (msg1_has_user && msg2_has_pass)
                || (msg1_has_pass && !msg2_has_pass) || (!msg1_has_pass && msg2_has_pass)
            {
                findings.push(Finding {
                    finding_type: "user-enumeration".to_string(),
                    severity: Severity::Medium,
                    url: ep.url.clone(),
                    method: Some("POST".to_string()),
                    parameter: Some("username".to_string()),
                    payload: Some("Different error messages for valid/invalid users".to_string()),
                    evidence: Some(
                        "Login distinguishes valid from invalid usernames via error message — \
                         enables targeted credential stuffing"
                            .to_string(),
                    ),
                    status_code: Some(s1),
                    extra: None,
                });
            }
        }
    }

    // Try JSON POST
    let json1 = format!(r#"{{"email":"{real_user}","password":"{password}"}}"#);
    let json2 = format!(r#"{{"email":"{fake_user}","password":"{password}"}}"#);

    let resp1 = client.post(&ep.url, &json1, "application/json").await;
    let resp2 = client.post(&ep.url, &json2, "application/json").await;

    if let (Ok(r1), Ok(r2)) = (resp1, resp2) {
        let s1 = r1.status().as_u16();
        let s2 = r2.status().as_u16();

        if s1 != s2 && s1 != 405 && s2 != 405 {
            findings.push(Finding {
                finding_type: "user-enumeration".to_string(),
                severity: Severity::Medium,
                url: ep.url.clone(),
                method: Some("POST".to_string()),
                parameter: Some("email".to_string()),
                payload: Some(format!("JSON: Status diff {s1} vs {s2}")),
                evidence: Some(format!(
                    "JSON login API returns different status for valid vs invalid users ({s1} vs {s2})"
                )),
                status_code: Some(s1),
                extra: None,
            });
        }
    }

    findings
}

// ── Helpers ─────────────────────────────────────────────────────────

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

fn remove_param(url: &str, param: &str) -> String {
    if let Ok(mut parsed) = Url::parse(url) {
        let pairs: Vec<(String, String)> = parsed
            .query_pairs()
            .filter(|(k, _)| k != param)
            .map(|(k, v)| (k.to_string(), v.to_string()))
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
