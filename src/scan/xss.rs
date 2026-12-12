use anyhow::Result;
use url::Url;

use crate::client::HttpClient;
use crate::output::{Finding, Severity};
use super::Scanner;

pub struct XssScanner;

impl XssScanner {
    pub fn new() -> Self {
        Self
    }
}

const XSS_PAYLOADS: &[&str] = &[
    "<script>alert(1)</script>",
    "\"><script>alert(1)</script>",
    "'><script>alert(1)</script>",
    "<img src=x onerror=alert(1)>",
    "\"><img src=x onerror=alert(1)>",
    "javascript:alert(1)",
    "<svg/onload=alert(1)>",
    "'-alert(1)-'",
    "\"-alert(1)-\"",
    "<details open ontoggle=alert(1)>",
];

#[async_trait::async_trait]
impl Scanner for XssScanner {
    fn name(&self) -> &str {
        "xss"
    }

    async fn scan(&self, client: &HttpClient, url: &str) -> Result<Vec<Finding>> {
        let mut findings = Vec::new();
        let parsed = match Url::parse(url) {
            Ok(u) => u,
            Err(_) => return Ok(findings),
        };

        let params: Vec<(String, String)> = parsed.query_pairs().map(|(k, v)| (k.to_string(), v.to_string())).collect();
        if params.is_empty() {
            return Ok(findings);
        }

        // Deduplicate param names (some URLs have repeated params like fr=x&fr=y)
        let mut seen_params = std::collections::HashSet::new();
        let unique_params: Vec<&String> = params.iter()
            .map(|(k, _)| k)
            .filter(|k| seen_params.insert(k.to_string()))
            .collect();

        // Fetch two baselines to gauge response stability
        let baseline1 = match client.get(url).await {
            Ok(r) => r.text().await.unwrap_or_default(),
            Err(_) => return Ok(findings),
        };
        let baseline2 = match client.get(url).await {
            Ok(r) => r.text().await.unwrap_or_default(),
            Err(_) => baseline1.clone(),
        };

        // If the two baselines differ hugely, the page is too dynamic for reliable XSS detection
        if baseline1.len() < 500 || baseline2.len() < 500 {
            return Ok(findings);
        }
        let baseline_variance = (baseline1.len() as i64 - baseline2.len() as i64).abs();
        let baseline = baseline1;

        // Phase 1: Check for reflection
        for &param_name in &unique_params {
            let probe = "huss_xss_probe";
            let test_url = replace_param(url, param_name, probe);

            if let Ok(resp) = client.get(&test_url).await {
                if let Ok(body) = resp.text().await {
                    // Skip tiny responses (connection dropped / blocked)
                    if body.len() < 500 {
                        continue;
                    }
                    if !body.contains(probe) {
                        continue;
                    }

                    // Phase 2: Try XSS payloads on reflected params
                    for payload in XSS_PAYLOADS {
                        let attack_url = replace_param(url, param_name, payload);
                        if let Ok(resp) = client.get(&attack_url).await {
                            let status = resp.status().as_u16();
                            if let Ok(body) = resp.text().await {
                                // Skip empty/tiny responses (connection dropped)
                                if body.len() < 500 {
                                    continue;
                                }
                                if body.contains(payload) {
                                    // Payload must NOT appear in baseline (not pre-existing content)
                                    if baseline.contains(payload) {
                                        continue;
                                    }
                                    // Verify the payload is in HTML body context, not just
                                    // in a URL/href attribute echoing the request
                                    if !is_in_html_context(&body, payload) {
                                        continue;
                                    }
                                    // Confirm: re-fetch with benign value, payload should disappear
                                    let confirm_url = replace_param(url, param_name, "huss_xss_safe");
                                    if let Ok(confirm_resp) = client.get(&confirm_url).await {
                                        if let Ok(confirm_body) = confirm_resp.text().await {
                                            if confirm_body.contains(payload) {
                                                continue; // Payload in normal responses = false positive
                                            }
                                        }
                                    }
                                    findings.push(Finding {
                                        finding_type: "xss-reflected".to_string(),
                                        severity: Severity::High,
                                        url: attack_url,
                                        method: Some("GET".to_string()),
                                        parameter: Some(param_name.to_string()),
                                        payload: Some(payload.to_string()),
                                        evidence: Some("Payload reflected unescaped in response".to_string()),
                                        status_code: Some(status),
                                        extra: None,
                                    });
                                    break;
                                }
                            }
                        }
                    }

                }
            }
        }

        Ok(findings)
    }
}

fn is_in_html_context(body: &str, payload: &str) -> bool {
    for (idx, _) in body.match_indices(payload) {
        let before = &body[..idx];
        let after_start = (idx + payload.len()).min(body.len());

        // Skip if inside an HTML comment
        if let Some(comment_start) = before.rfind("<!--") {
            if !before[comment_start..].contains("-->") {
                continue;
            }
        }

        let before_lower_full = before.to_lowercase();

        // Skip if inside <title> tag — not executable
        {
            let last_open = before_lower_full.rfind("<title");
            let last_close = before_lower_full.rfind("</title");
            if matches!((last_open, last_close), (Some(o), Some(c)) if o > c)
                || matches!((last_open, last_close), (Some(_), None))
            {
                continue;
            }
        }

        // Skip if inside <textarea> — not executable
        {
            let last_open = before_lower_full.rfind("<textarea");
            let last_close = before_lower_full.rfind("</textarea");
            if matches!((last_open, last_close), (Some(o), Some(c)) if o > c)
                || matches!((last_open, last_close), (Some(_), None))
            {
                continue;
            }
        }

        // Skip if inside a <meta> tag — not executable
        {
            let last_lt = before_lower_full.rfind('<');
            if let Some(lt) = last_lt {
                let tag_start = &before_lower_full[lt..];
                if tag_start.starts_with("<meta ")
                    && !before_lower_full[lt..].contains('>')
                {
                    continue;
                }
            }
        }

        // Check if inside a <script> tag
        let in_script = {
            let last_open = before_lower_full.rfind("<script");
            let last_close = before_lower_full.rfind("</script");
            match (last_open, last_close) {
                (Some(o), Some(c)) => o > c,
                (Some(_), None) => true,
                _ => false,
            }
        };

        // Skip if inside <script type="application/ld+json"> — JSON, not JS
        if in_script {
            if let Some(script_pos) = before_lower_full.rfind("<script") {
                let script_tag = &before_lower_full[script_pos..];
                if let Some(gt) = script_tag.find('>') {
                    let tag = &script_tag[..gt];
                    if tag.contains("application/ld+json") || tag.contains("application/json") {
                        continue;
                    }
                }
            }
        }

        if in_script {
            // Inside a script tag — check if we're in a JSON string context
            // where quotes are escaped (meaning we can't break out)
            // Look for the quote before the payload
            let near_before = &before[before.len().saturating_sub(10)..];
            let near_after = &body[after_start..after_start.saturating_add(10).min(body.len())];

            // If surrounded by JSON-style escaped quotes or regular quotes
            let in_json_string = (near_before.ends_with("\":\"") || near_before.ends_with("\\\"")
                || near_before.ends_with('"'))
                && (near_after.starts_with('"') || near_after.starts_with("\\\"")
                || near_after.starts_with("\"}"));

            if in_json_string {
                // Check if our breakout chars (", <, >) would be escaped
                // Test: does a quote in the payload get escaped?
                if !payload.contains('"') && !payload.contains('<') && !payload.contains('>') {
                    // Simple payload like javascript:alert(1) — no breakout possible
                    // from a JSON string context
                    continue;
                }
                // If payload has quotes, check if they were escaped in the body
                if payload.contains('"') {
                    let escaped_payload = payload.replace('"', "\\\"");
                    if body[idx.saturating_sub(5)..after_start.saturating_add(5).min(body.len())]
                        .contains(&escaped_payload)
                    {
                        continue; // Quotes are escaped, can't break out
                    }
                }
            }

            // Inside script but NOT in escaped JSON string — could be exploitable
            // Only if the payload contains actual JS-dangerous content
            if payload.contains('<') || payload.contains("</script") {
                return true;
            }
            // For payloads like '-alert(1)-' that could break JS string context
            if payload.contains('\'') || payload.contains('"') {
                // Check if quotes are escaped
                let escaped_single = payload.replace('\'', "\\'");
                let escaped_double = payload.replace('"', "\\\"");
                let chunk = &body[idx.saturating_sub(2)..after_start.saturating_add(2).min(body.len())];
                if chunk.contains(&escaped_single) || chunk.contains(&escaped_double) {
                    continue; // Escaped, can't break out
                }
                return true; // Unescaped quotes in script = exploitable
            }
            continue; // In script but no breakout vector
        }

        // Not in script — check HTML context
        let before_200 = &before[before.len().saturating_sub(200)..];
        let before_lower = before_200.to_lowercase();

        // javascript: payloads only execute in href=/src=/action= attributes,
        // not in raw HTML text, title, meta, etc.
        if payload.starts_with("javascript:") {
            let last_gt = before_lower.rfind('>').unwrap_or(0);
            let tag_region = &before_lower[last_gt..];
            let in_link_attr = tag_region.contains("href=")
                || tag_region.contains("src=")
                || tag_region.contains("action=");
            if !in_link_attr {
                continue;
            }
            return true;
        }

        // If inside a non-executable attribute (data-*, value=, class=, etc.)
        let last_gt = before_lower.rfind('>').unwrap_or(0);
        let tag_region = &before_lower[last_gt..];
        let in_safe_attr = tag_region.contains("data-")
            || tag_region.contains("value=")
            || tag_region.contains("class=")
            || tag_region.contains("placeholder=")
            || tag_region.contains("title=")
            || tag_region.contains("alt=")
            || tag_region.contains("name=")
            || tag_region.contains("id=")
            || tag_region.contains("content=");
        if in_safe_attr && !payload.contains('"') && !payload.contains('\'') && !payload.contains('>') {
            continue;
        }

        // If inside an href/src/action URL attribute
        if let Some(attr_pos) = before_lower.rfind("href=") {
            let attr_chunk = &before_200[attr_pos..];
            let quote_count = attr_chunk.chars().filter(|c| *c == '"' || *c == '\'').count();
            if quote_count % 2 == 1 {
                // Inside an href attribute
                if !payload.contains('"') && !payload.contains('\'') && !payload.contains('>') {
                    continue;
                }
            }
        }

        // Found in a regular HTML context — exploitable
        return true;
    }
    false
}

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
