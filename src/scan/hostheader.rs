use anyhow::Result;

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

            // Check if evil host reflected in actionable context (not just HTML comments or error pages)
            if body.contains(evil) && status != 404 && status != 400 {
                let body_lower = body.to_lowercase();
                // Skip Bitly branded domain landing pages
                if body_lower.contains("bitly") || body_lower.contains("branded-short-domains") {
                    return Ok(findings);
                }
                // Skip imgix CDN setup pages
                if body_lower.contains("imgix.com") && body_lower.contains("utm_source") {
                    return Ok(findings);
                }
                // Skip WWW-Authenticate realm reflection (not exploitable for bounty)
                if let Some(www_auth) = resp_headers.get("www-authenticate") {
                    if let Ok(v) = www_auth.to_str() {
                        if v.contains(evil) {
                            return Ok(findings);
                        }
                    }
                }
                if let Some(context) = find_reflection_context(&body, evil) {
                    findings.push(Finding {
                        finding_type: "host-header-injection".to_string(),
                        severity: Severity::High,
                        url: url.to_string(),
                        method: Some("GET".to_string()),
                        parameter: Some("Host".to_string()),
                        payload: Some(evil.to_string()),
                        evidence: Some(format!("Host reflected in {context}")),
                        status_code: Some(status),
                        extra: None,
                    });
                }
            }

            // Check if evil host in redirect location — only exploitable via cache poisoning
            if let Some(loc) = resp_headers.get("location") {
                if let Ok(v) = loc.to_str() {
                    if v.contains(evil) {
                        let v_lower = v.to_lowercase();
                        let body_lower = body.to_lowercase();
                        let is_waf = status >= 400
                            || body_lower.contains("incapsula")
                            || body_lower.contains("_incapsula_resource")
                            || body_lower.contains("cf-browser-verification")
                            || body_lower.contains("ddos-guard")
                            || body_lower.contains("access denied")
                            || body_lower.contains("waf_block")
                            || v_lower.contains("incapsula")
                            || v_lower.contains("captcha")
                            || v_lower.contains("challenge")
                            || v_lower.contains("block");

                        let has_cdn = resp_headers.get("x-iinfo").is_some()
                            || resp_headers.get("x-cdn").is_some()
                            || resp_headers.iter().any(|(k, val)| {
                                let ks = k.as_str().to_lowercase();
                                let vs = val.to_str().unwrap_or("").to_lowercase();
                                ks.contains("incap") || vs.contains("incapsula")
                                    || ks == "cf-ray" || ks == "cf-cache-status"
                            });

                        if !is_waf && !has_cdn {
                            // Verify cache poisoning: normal request should also get evil redirect
                            let mut is_cached = false;
                            if let Ok(verify) = client.get(url).await {
                                if let Some(vloc) = verify.headers().get("location") {
                                    if let Ok(vv) = vloc.to_str() {
                                        if vv.contains(evil) {
                                            is_cached = true;
                                        }
                                    }
                                }
                            }
                            if is_cached {
                                findings.push(Finding {
                                    finding_type: "host-header-cache-poison".to_string(),
                                    severity: Severity::High,
                                    url: url.to_string(),
                                    method: Some("GET".to_string()),
                                    parameter: Some("Host".to_string()),
                                    payload: Some(evil.to_string()),
                                    evidence: Some(format!("Cache poisoned redirect to attacker host: {v}")),
                                    status_code: Some(status),
                                    extra: None,
                                });
                            }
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
            if body.contains(evil) && status != 404 && status != 400 {
                if let Some(context) = find_reflection_context(&body, evil) {
                    findings.push(Finding {
                        finding_type: "host-header-injection".to_string(),
                        severity: Severity::High,
                        url: url.to_string(),
                        method: Some("GET".to_string()),
                        parameter: Some("X-Forwarded-Host".to_string()),
                        payload: Some(evil.to_string()),
                        evidence: Some(format!("X-Forwarded-Host reflected in {context}")),
                        status_code: Some(status),
                        extra: None,
                    });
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
                if status == 200 && (baseline_status == 403 || baseline_status == 401)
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
                        } else { 0 };
                        if confirm_status != 200 {
                            continue; // bypass didn't hold — flaky server
                        }
                        findings.push(Finding {
                            finding_type: "access-bypass".to_string(),
                            severity: Severity::High,
                            url: url.to_string(),
                            method: Some("GET".to_string()),
                            parameter: Some(header_name.to_string()),
                            payload: Some("127.0.0.1".to_string()),
                            evidence: Some(format!(
                                "Bypass {baseline_status} → {status} via {header_name}: 127.0.0.1 (body {baseline_len}→{body_len})"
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

fn find_reflection_context(body: &str, marker: &str) -> Option<String> {
    let lower = body.to_lowercase();
    let marker_lower = marker.to_lowercase();

    for (idx, _) in lower.match_indices(&marker_lower) {
        let before = &body[..idx];
        let after_start = (idx + marker.len()).min(body.len());
        let after = &body[after_start..];

        // Skip if inside an HTML comment
        if let Some(comment_start) = before.rfind("<!--") {
            if !before[comment_start..].contains("-->") {
                continue;
            }
        }

        // Check actionable contexts
        // In an href or src attribute
        let before_100 = &before[before.len().saturating_sub(100)..];
        let before_lower = before_100.to_lowercase();
        if before_lower.contains("href=") || before_lower.contains("src=") || before_lower.contains("action=") {
            return Some("link/form attribute (password reset poisoning)".to_string());
        }
        // In a meta tag
        if before_lower.contains("<meta") && !before_lower.contains('>') {
            return Some("meta tag".to_string());
        }
        // In a script tag
        if let Some(script_start) = before_lower.rfind("<script") {
            if !before_lower[script_start..].contains("</script") {
                return Some("script context".to_string());
            }
        }
        // In a form
        if before_lower.contains("<form") {
            let after_100 = &after[..100.min(after.len())].to_lowercase();
            if after_100.contains("</form") || after_100.contains("input") {
                return Some("form action".to_string());
            }
        }
    }
    // All reflections were in non-exploitable contexts (comments, etc)
    None
}
