use anyhow::Result;
use regex::Regex;
use url::Url;

use super::Scanner;
use crate::client::HttpClient;
use crate::output::{Finding, Severity};

pub struct IdorScanner;

impl IdorScanner {
    pub fn new() -> Self {
        Self
    }
}

fn find_numeric_ids(url: &str) -> Vec<(String, String)> {
    let parsed = match Url::parse(url) {
        Ok(u) => u,
        Err(_) => return Vec::new(),
    };

    let mut ids = Vec::new();

    // IDs in path segments: /api/users/123/profile
    let segments: Vec<&str> = parsed.path().split('/').collect();
    for (i, seg) in segments.iter().enumerate() {
        if seg.parse::<u64>().is_ok() && seg.len() >= 1 && seg.len() <= 12 {
            ids.push(("path".to_string(), format!("segment[{}]={}", i, seg)));
        }
    }

    // IDs in query parameters: ?user_id=123&order=456
    for (key, value) in parsed.query_pairs() {
        if value.parse::<u64>().is_ok() && value.len() >= 1 && value.len() <= 12 {
            ids.push((key.to_string(), value.to_string()));
        }
    }

    ids
}

fn tamper_id(original: &str) -> Vec<String> {
    if let Ok(n) = original.parse::<u64>() {
        let mut variants = Vec::new();
        if n > 1 {
            variants.push((n - 1).to_string());
        }
        variants.push((n + 1).to_string());
        if n > 100 {
            variants.push("1".to_string());
        }
        variants
    } else {
        Vec::new()
    }
}

fn replace_path_segment(url: &str, seg_idx: usize, new_val: &str) -> Option<String> {
    let mut parsed = Url::parse(url).ok()?;
    let segments: Vec<String> = parsed
        .path()
        .split('/')
        .enumerate()
        .map(|(i, s)| {
            if i == seg_idx {
                new_val.to_string()
            } else {
                s.to_string()
            }
        })
        .collect();
    parsed.set_path(&segments.join("/"));
    Some(parsed.to_string())
}

fn replace_query_param(url: &str, param: &str, new_val: &str) -> Option<String> {
    let mut parsed = Url::parse(url).ok()?;
    let pairs: Vec<(String, String)> = parsed
        .query_pairs()
        .map(|(k, v)| {
            if k == param {
                (k.to_string(), new_val.to_string())
            } else {
                (k.to_string(), v.to_string())
            }
        })
        .collect();
    parsed.set_query(None);
    if !pairs.is_empty() {
        let qs: Vec<String> = pairs.iter().map(|(k, v)| format!("{}={}", k, v)).collect();
        parsed.set_query(Some(&qs.join("&")));
    }
    Some(parsed.to_string())
}

fn responses_differ_meaningfully(body_a: &str, body_b: &str, len_a: usize, len_b: usize) -> bool {
    if body_a == body_b {
        return false;
    }
    // Both must have meaningful content
    if len_a < 50 || len_b < 50 {
        return false;
    }
    // Sizes must differ by more than 5% (rules out timestamps, CSRF tokens)
    let diff = if len_a > len_b {
        len_a - len_b
    } else {
        len_b - len_a
    };
    let threshold = len_a.max(len_b) / 20;
    diff > threshold.max(50)
}

fn is_error_or_auth(body: &str, status: u16) -> bool {
    if status == 401 || status == 403 || status == 404 || status >= 500 {
        return true;
    }
    let lower = body.to_lowercase();
    lower.contains("not found")
        || lower.contains("unauthorized")
        || lower.contains("forbidden")
        || lower.contains("does not exist")
        || lower.contains("access denied")
        || lower.contains("invalid id")
        || lower.contains("no such")
}

#[async_trait::async_trait]
impl Scanner for IdorScanner {
    fn name(&self) -> &str {
        "idor"
    }

    async fn scan(&self, client: &HttpClient, url: &str) -> Result<Vec<Finding>> {
        let mut findings = Vec::new();

        let ids = find_numeric_ids(url);
        if ids.is_empty() {
            return Ok(findings);
        }

        // Get original response as baseline
        let original_resp = match client.get(url).await {
            Ok(r) => r,
            Err(_) => return Ok(findings),
        };
        let original_status = original_resp.status().as_u16();
        if original_status != 200 {
            return Ok(findings);
        }
        let original_body = original_resp.text().await.unwrap_or_default();
        let original_len = original_body.len();

        for (param_name, original_val) in &ids {
            let variants = tamper_id(original_val);

            for variant in &variants {
                let tampered_url = if param_name == "path" {
                    // Extract segment index from "segment[N]=val"
                    let re = Regex::new(r"segment\[(\d+)\]").unwrap();
                    if let Some(caps) = re.captures(original_val) {
                        let idx: usize = caps[1].parse().unwrap_or(0);
                        match replace_path_segment(url, idx, variant) {
                            Some(u) => u,
                            None => continue,
                        }
                    } else {
                        continue;
                    }
                } else {
                    match replace_query_param(url, param_name, variant) {
                        Some(u) => u,
                        None => continue,
                    }
                };

                // Skip if tampered URL is same as original
                if tampered_url == url {
                    continue;
                }

                // Check if tampered URL is in scope
                if !client.allows_url(&tampered_url) {
                    continue;
                }

                let resp = match client.get(&tampered_url).await {
                    Ok(r) => r,
                    Err(_) => continue,
                };

                let status = resp.status().as_u16();
                let body = resp.text().await.unwrap_or_default();
                let body_len = body.len();

                // If tampered ID returns a different valid response (not error),
                // we may have found an IDOR
                if status == 200
                    && !is_error_or_auth(&body, status)
                    && responses_differ_meaningfully(&original_body, &body, original_len, body_len)
                {
                    // Confirm: request original again to rule out randomness
                    let confirm = match client.get(url).await {
                        Ok(r) => r,
                        Err(_) => continue,
                    };
                    let confirm_body = confirm.text().await.unwrap_or_default();
                    if !responses_differ_meaningfully(
                        &confirm_body,
                        &body,
                        confirm_body.len(),
                        body_len,
                    ) {
                        continue;
                    }

                    let evidence = format!(
                        "ID {} -> {} returned different data (original {}B vs tampered {}B); possible unauthorized access to another user's resource",
                        original_val, variant, original_len, body_len
                    );

                    findings.push(Finding {
                        finding_type: "idor".to_string(),
                        severity: Severity::High,
                        url: tampered_url,
                        method: Some("GET".to_string()),
                        parameter: Some(if param_name == "path" {
                            format!("path-id:{}", original_val)
                        } else {
                            param_name.clone()
                        }),
                        payload: Some(variant.clone()),
                        evidence: Some(evidence),
                        status_code: Some(status),
                        extra: None,
                    });

                    break; // One confirmed IDOR per parameter is enough
                }
            }
        }

        Ok(findings)
    }
}
