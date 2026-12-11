use anyhow::Result;
use regex::Regex;
use url::Url;

use super::Scanner;
use crate::client::HttpClient;
use crate::output::{Finding, Severity};

pub struct CmdInjectionScanner;

impl CmdInjectionScanner {
    pub fn new() -> Self {
        Self
    }
}

struct CmdProbe {
    payload: &'static str,
    signatures: &'static [&'static str],
    blind: bool,
}

const CMD_PROBES: &[CmdProbe] = &[
    // Classic command injection
    CmdProbe {
        payload: ";id",
        signatures: &["uid=", "gid=", "groups="],
        blind: false,
    },
    CmdProbe {
        payload: "|id",
        signatures: &["uid=", "gid=", "groups="],
        blind: false,
    },
    CmdProbe {
        payload: "$(id)",
        signatures: &["uid=", "gid=", "groups="],
        blind: false,
    },
    CmdProbe {
        payload: "`id`",
        signatures: &["uid=", "gid=", "groups="],
        blind: false,
    },
    CmdProbe {
        payload: ";cat /etc/passwd",
        signatures: &["root:x:", "root:*:", "/bin/bash"],
        blind: false,
    },
    CmdProbe {
        payload: "|cat /etc/passwd",
        signatures: &["root:x:", "root:*:"],
        blind: false,
    },
    // Newline injection
    CmdProbe {
        payload: "%0aid",
        signatures: &["uid=", "gid="],
        blind: false,
    },
    CmdProbe {
        payload: "\nid\n",
        signatures: &["uid=", "gid="],
        blind: false,
    },
    // Windows
    CmdProbe {
        payload: "|dir",
        signatures: &["Volume in drive", "<DIR>", "Directory of"],
        blind: false,
    },
    CmdProbe {
        payload: ";dir",
        signatures: &["Volume in drive", "<DIR>"],
        blind: false,
    },
    // Blind - time-based
    CmdProbe {
        payload: ";sleep 5",
        signatures: &[],
        blind: true,
    },
    CmdProbe {
        payload: "|sleep 5",
        signatures: &[],
        blind: true,
    },
    CmdProbe {
        payload: "$(sleep 5)",
        signatures: &[],
        blind: true,
    },
    CmdProbe {
        payload: "`sleep 5`",
        signatures: &[],
        blind: true,
    },
    CmdProbe {
        payload: "& ping -c 5 127.0.0.1 &",
        signatures: &[],
        blind: true,
    },
];

#[async_trait::async_trait]
impl Scanner for CmdInjectionScanner {
    fn name(&self) -> &str {
        "cmdi"
    }

    async fn scan(&self, client: &HttpClient, url: &str) -> Result<Vec<Finding>> {
        let mut findings = Vec::new();
        let parsed = match Url::parse(url) {
            Ok(u) => u,
            Err(_) => return Ok(findings),
        };

        let params: Vec<(String, String)> = parsed
            .query_pairs()
            .map(|(k, v)| (k.to_string(), v.to_string()))
            .collect();
        if params.is_empty() {
            return Ok(findings);
        }

        // Get THREE baselines to gauge dynamic content on pages like search engines
        let baseline1 = match client.get(url).await {
            Ok(r) => r.text().await.unwrap_or_default(),
            Err(_) => return Ok(findings),
        };
        let baseline2 = match client.get(url).await {
            Ok(r) => r.text().await.unwrap_or_default(),
            Err(_) => baseline1.clone(),
        };
        let baseline3 = match client.get(url).await {
            Ok(r) => r.text().await.unwrap_or_default(),
            Err(_) => baseline1.clone(),
        };

        // Deduplicate param names
        let mut seen_params = std::collections::HashSet::new();
        let unique_params: Vec<&String> = params.iter()
            .map(|(k, _)| k)
            .filter(|k| seen_params.insert(k.to_string()))
            .collect();

        for &param_name in &unique_params {
            // Output-based detection
            for probe in CMD_PROBES.iter().filter(|p| !p.blind) {
                let test_url = replace_param(url, param_name, probe.payload);
                if let Ok(resp) = client.get(&test_url).await {
                    let status = resp.status().as_u16();
                    if let Ok(body) = resp.text().await {
                        for sig in probe.signatures {
                            // Must NOT appear in ANY baseline (dynamic pages change between requests)
                            if body.contains(sig)
                                && !baseline1.contains(sig)
                                && !baseline2.contains(sig)
                                && !baseline3.contains(sig)
                            {
                                // For /etc/passwd sigs, require multiple passwd-format lines
                                if sig.contains("root:") {
                                    let passwd_lines = body.lines()
                                        .filter(|l| {
                                            let parts: Vec<&str> = l.split(':').collect();
                                            parts.len() >= 6
                                                && parts.iter().all(|p| !p.contains('<') && !p.contains('>'))
                                        })
                                        .count();
                                    if passwd_lines < 5 {
                                        continue;
                                    }
                                }
                                // For id command sigs, require the full uid=N(name) gid=N format
                                if *sig == "uid=" || *sig == "gid=" || *sig == "groups=" {
                                    let re = Regex::new(r"uid=\d+\(\w+\)\s+gid=\d+\(\w+\)").unwrap();
                                    if !re.is_match(&body) {
                                        continue;
                                    }
                                }
                                // Double confirm: re-fetch with two different benign values
                                // (search engines return different results each time)
                                let confirm_url1 = replace_param(url, param_name, "huss_safe_test");
                                let confirm_url2 = replace_param(url, param_name, "huss_verify_check");
                                let mut confirm_has_sig = false;
                                for curl in [&confirm_url1, &confirm_url2] {
                                    if let Ok(confirm_resp) = client.get(curl).await {
                                        if let Ok(confirm_body) = confirm_resp.text().await {
                                            if confirm_body.contains(sig) {
                                                confirm_has_sig = true;
                                                break;
                                            }
                                        }
                                    }
                                }
                                if confirm_has_sig {
                                    continue; // sig appears in normal responses — false positive
                                }
                                findings.push(Finding {
                                    finding_type: "command-injection".to_string(),
                                    severity: Severity::Critical,
                                    url: test_url.clone(),
                                    method: Some("GET".to_string()),
                                    parameter: Some(param_name.clone()),
                                    payload: Some(probe.payload.to_string()),
                                    evidence: Some(format!("Command output: '{sig}'")),
                                    status_code: Some(status),
                                    extra: None,
                                });
                                break;
                            }
                        }
                    }
                }
            }

            // Time-based blind detection
            for probe in CMD_PROBES.iter().filter(|p| p.blind) {
                // Control: measure normal request time first
                let control_url = replace_param(url, param_name, "husstest");
                let ctrl_start = std::time::Instant::now();
                let _ = client.get(&control_url).await;
                let ctrl_time = ctrl_start.elapsed();

                let test_url = replace_param(url, param_name, probe.payload);
                let start = std::time::Instant::now();
                if let Ok(_resp) = client.get(&test_url).await {
                    let elapsed = start.elapsed();
                    // Must be 4s+ AND at least 3s slower than control
                    if elapsed.as_secs() >= 4 && elapsed.as_secs_f64() - ctrl_time.as_secs_f64() > 3.0 {
                        // Confirm: control again, then payload again
                        let ctrl2_start = std::time::Instant::now();
                        let _ = client.get(&control_url).await;
                        let ctrl2_time = ctrl2_start.elapsed();

                        let start2 = std::time::Instant::now();
                        let _ = client.get(&test_url).await;
                        let elapsed2 = start2.elapsed();

                        if elapsed2.as_secs() >= 4 && elapsed2.as_secs_f64() - ctrl2_time.as_secs_f64() > 3.0 {
                            findings.push(Finding {
                                finding_type: "command-injection-blind".to_string(),
                                severity: Severity::Critical,
                                url: test_url,
                                method: Some("GET".to_string()),
                                parameter: Some(param_name.clone()),
                                payload: Some(probe.payload.to_string()),
                                evidence: Some(format!(
                                    "Time-based: {:.1}s vs control {:.1}s (x2: {:.1}s vs {:.1}s)",
                                    elapsed.as_secs_f64(),
                                    ctrl_time.as_secs_f64(),
                                    elapsed2.as_secs_f64(),
                                    ctrl2_time.as_secs_f64(),
                                )),
                                status_code: None,
                                extra: None,
                            });
                            break;
                        }
                    }
                }
            }
        }

        Ok(findings)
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
