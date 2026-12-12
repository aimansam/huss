use anyhow::Result;
use url::Url;

use super::htmlctx::{self, Actionable, Context};
use super::Scanner;
use crate::client::HttpClient;
use crate::output::{Finding, Severity};

pub struct HostHeaderScanner;

impl HostHeaderScanner {
    pub fn new() -> Self {
        Self
    }
}

#[async_trait::async_trait]
impl Scanner for HostHeaderScanner {
    fn name(&self) -> &str {
        "host-header"
    }

    async fn scan(&self, client: &HttpClient, url: &str) -> Result<Vec<Finding>> {
        let mut findings = Vec::new();
        let evil = "evil.huss.test";

        // Test Host header override
        let headers = vec![("Host".to_string(), evil.to_string())];
        if let Ok(resp) = client.get_with_headers(url, &headers).await {
            let status = resp.status().as_u16();
            let resp_headers = resp.headers().clone();
            let body = resp.text().await.unwrap_or_default();

            if status < 400 {
                let body_lower = body.to_lowercase();
                // Skip Bitly branded domain landing pages
                if body_lower.contains("bitly") || body_lower.contains("branded-short-domains") {
                    return Ok(findings);
                }
                // Skip imgix CDN setup pages
                if body_lower.contains("imgix.com") && body_lower.contains("utm_source") {
                    return Ok(findings);
                }
                // Skip WWW-Authenticate realm reflection (not exploitable)
                if let Some(www_auth) = resp_headers.get("www-authenticate") {
                    if let Ok(v) = www_auth.to_str() {
                        if v.contains(evil) {
                            return Ok(findings);
                        }
                    }
                }
                if let Some(reflection) = classify_reflection(&body, evil) {
                    findings.push(build_finding("Host", evil, url, status, &reflection));
                }
            }

            // A Host-controlled redirect is only interesting when the target
            // host is exactly the attacker host and the redirect does not also
            // happen without the header.
            if status < 400 {
                if let Some(loc) = resp_headers.get("location") {
                    if let Ok(v) = loc.to_str() {
                        let target_host = Url::parse(v)
                            .ok()
                            .and_then(|u| u.host_str().map(|h| h.to_ascii_lowercase()));
                        if target_host.as_deref() == Some(evil)
                            && !is_waf(&body, v)
                            && redirect_requires_header(client, url, evil).await
                        {
                            let reflection = Reflection {
                                kind: ReflectionKind::Redirect,
                                evidence: format!("Location header: {v}"),
                                tag: "redirect".to_string(),
                            };
                            findings.push(build_finding("Host", evil, url, status, &reflection));
                        }
                    }
                }
            }
        }

        // Test X-Forwarded-Host
        let headers = vec![("X-Forwarded-Host".to_string(), evil.to_string())];
        if let Ok(resp) = client.get_with_headers(url, &headers).await {
            let status = resp.status().as_u16();
            let body = resp.text().await.unwrap_or_default();
            if status < 400 {
                if let Some(reflection) = classify_reflection(&body, evil) {
                    findings.push(build_finding(
                        "X-Forwarded-Host",
                        evil,
                        url,
                        status,
                        &reflection,
                    ));
                }
            }
        }

        // Test X-Forwarded-For header (IP spoofing / access bypass)
        let bypass_headers = [
            "X-Forwarded-For",
            "X-Real-IP",
            "X-Original-URL",
            "X-Rewrite-URL",
        ];

        // First get baseline response without bypass headers
        let baseline_resp = client.get(url).await;
        let (baseline_status, baseline_len) = if let Ok(r) = baseline_resp {
            let s = r.status().as_u16();
            let b = r.text().await.unwrap_or_default();
            (s, b.len())
        } else {
            (0, 0)
        };

        for header_name in bypass_headers {
            let headers = vec![(header_name.to_string(), "127.0.0.1".to_string())];
            if let Ok(resp) = client.get_with_headers(url, &headers).await {
                let status = resp.status().as_u16();
                let body = resp.text().await.unwrap_or_default();
                let body_len = body.len();
                if status == 200
                    && (baseline_status == 403 || baseline_status == 401)
                    && body_len > baseline_len
                {
                    let size_diff = body_len - baseline_len;
                    let min_len = baseline_len.max(1);
                    if size_diff * 100 / min_len > 20 {
                        // Retry confirmation: baseline must still be 403 and bypass still 200
                        let confirm_baseline = client.get(url).await;
                        let confirm_bl_status = confirm_baseline
                            .map(|r| r.status().as_u16())
                            .unwrap_or(0);
                        if confirm_bl_status != 403 && confirm_bl_status != 401 {
                            continue; // baseline flipped — flaky server
                        }
                        let confirm_bypass = client.get_with_headers(url, &headers).await;
                        let confirm_status = if let Ok(r) = confirm_bypass {
                            let s = r.status().as_u16();
                            let _ = r.text().await;
                            s
                        } else {
                            0
                        };
                        if confirm_status != 200 {
                            continue; // bypass didn't hold — flaky server
                        }

                        // Control request: a random IP / nonexistent path must
                        // NOT bypass. Otherwise the origin ignores the header and
                        // the 403→200 change came from something else.
                        let is_ip_header =
                            header_name.contains("Forwarded-For") || header_name == "X-Real-IP";
                        let control_value = if is_ip_header {
                            "203.0.113.7"
                        } else {
                            "/huss-nonexistent-control-path"
                        };
                        let control_headers =
                            vec![(header_name.to_string(), control_value.to_string())];
                        let control_status =
                            if let Ok(r) = client.get_with_headers(url, &control_headers).await {
                                let s = r.status().as_u16();
                                let _ = r.text().await;
                                s
                            } else {
                                0
                            };
                        if control_status == 200 {
                            continue;
                        }

                        // Skip WAF/captcha interstitials that happen to be larger
                        let body_lower = body.to_lowercase();
                        if [
                            "captcha",
                            "cloudflare",
                            "attention required",
                            "access denied",
                            "request blocked",
                            "waf",
                        ]
                        .iter()
                        .any(|s| body_lower.contains(s))
                        {
                            continue;
                        }

                        findings.push(Finding {
                            finding_type: "access-bypass".to_string(),
                            severity: Severity::High,
                            url: url.to_string(),
                            method: Some("GET".to_string()),
                            parameter: Some(header_name.to_string()),
                            payload: Some("127.0.0.1".to_string()),
                            evidence: Some(format!(
                                "Bypass {baseline_status} → {status} via {header_name}: 127.0.0.1 (body {baseline_len}→{body_len}); control {control_value} → {control_status}"
                            )),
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

fn build_finding(param: &str, evil: &str, url: &str, status: u16, r: &Reflection) -> Finding {
    let (severity, finding_type, note) = severity_for(r, url);
    Finding {
        finding_type: finding_type.to_string(),
        severity,
        url: url.to_string(),
        method: Some("GET".to_string()),
        parameter: Some(param.to_string()),
        payload: Some(evil.to_string()),
        evidence: Some(format!("{param} reflected in {} ({note})", r.evidence)),
        status_code: Some(status),
        extra: None,
    }
}

/// The redirect must be caused by the injected header: a normal request must
/// not already redirect to the same host.
async fn redirect_requires_header(client: &HttpClient, url: &str, evil: &str) -> bool {
    if let Ok(verify) = client.get(url).await {
        if let Some(loc) = verify.headers().get("location") {
            if let Ok(v) = loc.to_str() {
                if v.contains(evil) {
                    return false;
                }
            }
        }
    }
    true
}

fn is_waf(body: &str, location: &str) -> bool {
    let body = body.to_lowercase();
    let location = location.to_lowercase();
    body.contains("incapsula")
        || body.contains("_incapsula_resource")
        || body.contains("cf-browser-verification")
        || body.contains("ddos-guard")
        || body.contains("access denied")
        || body.contains("waf_block")
        || location.contains("captcha")
        || location.contains("challenge")
}


#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ReflectionKind {
    FormAction,
    UrlAttribute,
    Redirect,
    Script,
}

struct Reflection {
    kind: ReflectionKind,
    evidence: String,
    tag: String,
}

/// Finds the first actionable reflection of `marker` in `body`.
///
/// `meta`/`link` tags are ignored: canonical URLs, `og:url`, `dns-prefetch`
/// and similar metadata routinely embed the request Host without any security
/// impact.
fn classify_reflection(body: &str, marker: &str) -> Option<Reflection> {
    match htmlctx::actionable_reflection(body, marker) {
        Some(Actionable::FormAction { tag }) => {
            return Some(Reflection {
                kind: ReflectionKind::FormAction,
                evidence: "form action".to_string(),
                tag,
            });
        }
        Some(Actionable::AbsoluteUrl { tag, attribute }) => {
            return Some(Reflection {
                kind: ReflectionKind::UrlAttribute,
                evidence: format!("<{tag} {attribute}>"),
                tag,
            });
        }
        None => {}
    }

    // Inline-script reflection is reported as low severity only.
    for (idx, _) in body.match_indices(marker) {
        if let Context::Script { .. } = htmlctx::context_at(body, idx) {
            return Some(Reflection {
                kind: ReflectionKind::Script,
                evidence: "inline script".to_string(),
                tag: "script".to_string(),
            });
        }
    }
    None
}

fn severity_for(r: &Reflection, url: &str) -> (Severity, &'static str, &'static str) {
    let path = Url::parse(url)
        .map(|u| u.path().to_ascii_lowercase())
        .unwrap_or_default();
    let account_flow = [
        "reset", "forgot", "recover", "verify", "invite", "signup", "register", "login",
        "account", "password", "oauth", "mfa",
    ]
    .iter()
    .any(|p| path.contains(p));

    match r.kind {
        ReflectionKind::FormAction if account_flow => (
            Severity::High,
            "host-header-injection",
            "credentials may be submitted to an attacker-controlled host",
        ),
        ReflectionKind::FormAction => (
            Severity::Medium,
            "host-header-injection",
            "form action built from the Host header; verify impact",
        ),
        ReflectionKind::UrlAttribute if r.tag == "script" || r.tag == "iframe" => (
            Severity::High,
            "host-header-injection",
            "active content loaded from an attacker-controlled host",
        ),
        ReflectionKind::UrlAttribute if account_flow => (
            Severity::Medium,
            "host-header-injection",
            "account-flow link built from the Host header; verify password-reset poisoning",
        ),
        ReflectionKind::UrlAttribute => (
            Severity::Low,
            "host-header-injection",
            "absolute link built from the Host header; verify manually",
        ),
        ReflectionKind::Redirect if account_flow => (
            Severity::High,
            "host-header-redirect",
            "redirect target controlled by the Host header on an account flow",
        ),
        ReflectionKind::Redirect => (
            Severity::Medium,
            "host-header-redirect",
            "redirect target controlled by the Host header",
        ),
        ReflectionKind::Script => (
            Severity::Low,
            "host-header-injection",
            "reflected inside inline script; verify quoting manually",
        ),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn canonical_meta_is_ignored() {
        let body = r#"<link rel="canonical" href="https://evil.huss.test/page">"#;
        assert!(classify_reflection(body, "evil.huss.test").is_none());
    }

    #[test]
    fn og_url_meta_is_ignored() {
        let body = r#"<meta property="og:url" content="https://evil.huss.test/page">"#;
        assert!(classify_reflection(body, "evil.huss.test").is_none());
    }

    #[test]
    fn form_action_is_flagged() {
        let body = r#"<form action="https://evil.huss.test/reset" method="post">"#;
        let r = classify_reflection(body, "evil.huss.test").expect("flag");
        assert_eq!(r.kind, ReflectionKind::FormAction);
    }

    #[test]
    fn query_string_link_is_ignored() {
        let body = r#"<a href="/search?q=evil.huss.test">next</a>"#;
        assert!(classify_reflection(body, "evil.huss.test").is_none());
    }

    #[test]
    fn relative_link_is_ignored() {
        let body = r#"<a href="/evil.huss.test">next</a>"#;
        assert!(classify_reflection(body, "evil.huss.test").is_none());
    }

    #[test]
    fn absolute_link_is_flagged() {
        let body = r#"<a href="https://evil.huss.test/login">login</a>"#;
        let r = classify_reflection(body, "evil.huss.test").expect("flag");
        assert_eq!(r.kind, ReflectionKind::UrlAttribute);
    }

    #[test]
    fn account_flow_link_is_medium() {
        let body = r#"<a href="https://evil.huss.test">reset</a>"#;
        let r = classify_reflection(body, "evil.huss.test").expect("flag");
        let (sev, _, _) = severity_for(&r, "https://example.com/account/reset");
        assert_eq!(sev, Severity::Medium);
    }
}

