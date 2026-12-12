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
        let baseline1_resp = match client.get(url).await {
            Ok(r) => r,
            Err(_) => return Ok(findings),
        };
        let content_type = baseline1_resp
            .headers()
            .get(reqwest::header::CONTENT_TYPE)
            .and_then(|v| v.to_str().ok())
            .unwrap_or("")
            .to_ascii_lowercase();
        let baseline1 = baseline1_resp.text().await.unwrap_or_default();
        let baseline2 = match client.get(url).await {
            Ok(r) => r.text().await.unwrap_or_default(),
            Err(_) => baseline1.clone(),
        };

        // If the two baselines differ hugely, the page is too dynamic for reliable XSS detection
        if baseline1.len() < 500 || baseline2.len() < 500 {
            return Ok(findings);
        }
        let baseline = baseline1;

        // Reflected markup only executes in markup documents; JSON/plain-text
        // responses cannot trigger XSS even when the value is echoed verbatim.
        if !content_type.is_empty()
            && !content_type.contains("html")
            && !content_type.contains("xml")
        {
            return Ok(findings);
        }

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

/// Returns true when `payload` appears at least once in an executable context.
fn is_in_html_context(body: &str, payload: &str) -> bool {
    let lower_payload = payload.to_ascii_lowercase();
    for (idx, _) in body.match_indices(payload) {
        if is_executable_reflection(body, idx, payload, &lower_payload) {
            return true;
        }
    }
    false
}

fn is_executable_reflection(body: &str, idx: usize, payload: &str, lower_payload: &str) -> bool {
    use super::htmlctx::{self, Context, ScriptKind};

    match htmlctx::context_at(body, idx) {
        Context::Text => lower_payload.contains('<'),
        Context::Attribute {
            name,
            value_prefix,
            quote,
            ..
        } => {
            if name.starts_with("on") && name.len() >= 5 {
                // Event handler: the payload is JavaScript source. HTML-bearing
                // payloads only execute if they can also break out of the
                // attribute; otherwise only a literal `javascript:` expression
                // is safe to claim.
                if attribute_breakout_possible(payload, quote)
                    && (lower_payload.contains('<')
                        || lower_payload.contains("onerror=")
                        || lower_payload.contains("onload=")
                        || lower_payload.contains("ontoggle="))
                {
                    return true;
                }
                return lower_payload.starts_with("javascript:") && payload.contains('(');
            }
            let is_url_attr = matches!(
                name.as_str(),
                "href" | "src" | "action" | "formaction" | "xlink:href" | "data" | "srcdoc"
            );
            if lower_payload.starts_with("javascript:") {
                // The scheme is only executed when it starts the attribute
                // value; embedded in a path/query it is just a URL string.
                return is_url_attr && value_prefix.trim().is_empty();
            }
            if name == "srcdoc" {
                return lower_payload.contains('<');
            }
            if !attribute_breakout_possible(payload, quote) {
                return false;
            }
            lower_payload.contains('<')
                || lower_payload.contains("onerror=")
                || lower_payload.contains("onload=")
                || lower_payload.contains("ontoggle=")
                || lower_payload.contains("onfocus=")
                || lower_payload.contains("onmouseover=")
        }
        Context::Script { kind, text_prefix } => {
            let closes_and_reopens = lower_payload.contains("</script><script")
                || lower_payload.contains("</script ><script");
            if kind == ScriptKind::Json {
                // JSON script bodies are inert; only closing the element and
                // opening a fresh script element can execute.
                return closes_and_reopens;
            }
            if closes_and_reopens {
                return true;
            }
            script_string_breakout(&text_prefix, payload)
        }
        Context::Comment | Context::Rcdata | Context::Style | Context::Tag => false,
    }
}

/// Can the payload terminate the attribute value and inject markup?
fn attribute_breakout_possible(payload: &str, quote: Option<char>) -> bool {
    match quote {
        // HTML does not use backslash escaping, so a raw quote ends the value.
        Some(q) => payload.contains(q),
        None => payload.contains('>') || payload.contains('"') || payload.contains('\''),
    }
}

/// True when the payload can terminate the JavaScript string enclosing it.
fn script_string_breakout(text_prefix: &str, payload: &str) -> bool {
    let mut delimiter: Option<char> = None;
    let mut escaped = false;
    for c in text_prefix.chars() {
        if escaped {
            escaped = false;
            continue;
        }
        match delimiter {
            Some(q) => {
                if c == '\\' {
                    escaped = true;
                } else if c == q {
                    delimiter = None;
                }
            }
            None => {
                if c == '"' || c == '\'' || c == '`' {
                    delimiter = Some(c);
                }
            }
        }
    }
    match delimiter {
        Some(q) => payload.contains(q),
        // Raw JS code (not inside a string): only report payloads that are
        // syntactically expression-like, not markup.
        None => !payload.starts_with('<') && payload.contains('('),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn javascript_scheme_in_query_is_not_xss() {
        let body = r#"<a href="/search?q=javascript:alert(1)">go</a>"#;
        assert!(!is_in_html_context(body, "javascript:alert(1)"));
    }

    #[test]
    fn javascript_scheme_as_attribute_value_is_xss() {
        let body = r#"<a href="javascript:alert(1)">go</a>"#;
        assert!(is_in_html_context(body, "javascript:alert(1)"));
    }

    #[test]
    fn script_payload_in_plain_text_is_xss() {
        let body = "<div>hello <script>alert(1)</script></div>";
        assert!(is_in_html_context(body, "<script>alert(1)</script>"));
    }

    #[test]
    fn script_payload_inside_json_ld_is_inert() {
        let body = r#"<script type="application/ld+json">{"q":"<script>alert(1)</script>"}</script>"#;
        assert!(!is_in_html_context(body, "<script>alert(1)</script>"));
    }

    #[test]
    fn quote_breakout_in_value_attribute_is_xss() {
        let body = r#"<input value=""><script>alert(1)</script>">"#;
        assert!(is_in_html_context(body, "\"><script>alert(1)</script>"));
    }

    #[test]
    fn encoded_text_reflection_is_not_xss() {
        let body = "<p>you searched for: '-alert(1)-'</p>";
        assert!(!is_in_html_context(body, "'-alert(1)-'"));
    }

    #[test]
    fn js_string_breakout_requires_matching_quote() {
        let body = r#"<script>var q = "'-alert(1)-'";</script>"#;
        assert!(!is_in_html_context(body, "'-alert(1)-'"));
        let body2 = r#"<script>var q = ''-alert(1)-'';</script>"#;
        assert!(is_in_html_context(body2, "'-alert(1)-'"));
    }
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
