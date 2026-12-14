use anyhow::Result;

use crate::client::HttpClient;
use crate::output::{Finding, Severity};

pub struct TakeoverChecker {
    client: HttpClient,
    silent: bool,
}

struct Fingerprint {
    cname: &'static [&'static str],
    body: &'static [&'static str],
    service: &'static str,
}

const FINGERPRINTS: &[Fingerprint] = &[
    Fingerprint {
        cname: &[".s3.amazonaws.com", ".s3-website"],
        body: &["NoSuchBucket", "The specified bucket does not exist"],
        service: "AWS S3",
    },
    Fingerprint {
        cname: &[".herokuapp.com"],
        body: &["No such app", "no-such-app"],
        service: "Heroku",
    },
    Fingerprint {
        cname: &[".github.io"],
        body: &["There isn't a GitHub Pages site here"],
        service: "GitHub Pages",
    },
    Fingerprint {
        cname: &[".ghost.io"],
        body: &["The thing you were looking for is no longer here"],
        service: "Ghost",
    },
    Fingerprint {
        cname: &[".azurewebsites.net", ".cloudapp.net", ".azure-api.net", ".azureedge.net"],
        body: &["404 Web Site not found", "Azure Web App - Your web app is running"],
        service: "Azure",
    },
    Fingerprint {
        cname: &[".cloudfront.net"],
        body: &["The request could not be satisfied"],
        service: "CloudFront",
    },
    Fingerprint {
        cname: &[".pantheonsite.io"],
        body: &["404 error unknown site", "The gods are wise"],
        service: "Pantheon",
    },
    Fingerprint {
        cname: &[".shopify.com"],
        body: &["Sorry, this shop is currently unavailable", "Only one step left"],
        service: "Shopify",
    },
    Fingerprint {
        cname: &[".tumblr.com"],
        body: &["There's nothing here", "Whatever you were looking for doesn't currently exist"],
        service: "Tumblr",
    },
    Fingerprint {
        cname: &[".wordpress.com"],
        body: &["Do you want to register"],
        service: "WordPress.com",
    },
    Fingerprint {
        cname: &[".surge.sh"],
        body: &["project not found"],
        service: "Surge.sh",
    },
    Fingerprint {
        cname: &[".bitbucket.io"],
        body: &["Repository not found"],
        service: "Bitbucket",
    },
    Fingerprint {
        cname: &[".netlify.app", ".netlify.com"],
        body: &["Not Found - Request ID"],
        service: "Netlify",
    },
    Fingerprint {
        cname: &[".fly.dev"],
        body: &["404 Not Found"],
        service: "Fly.io",
    },
    Fingerprint {
        cname: &[".vercel.app"],
        body: &["The deployment could not be found"],
        service: "Vercel",
    },
    Fingerprint {
        cname: &[".firebaseapp.com", ".web.app"],
        body: &["Site Not Found"],
        service: "Firebase",
    },
    Fingerprint {
        cname: &[".fastly.net"],
        body: &["Fastly error: unknown domain"],
        service: "Fastly",
    },
    Fingerprint {
        cname: &[".zendesk.com"],
        body: &["Help Center Closed"],
        service: "Zendesk",
    },
    Fingerprint {
        cname: &[".freshdesk.com"],
        body: &["May be this is still fresh"],
        service: "Freshdesk",
    },
];

impl TakeoverChecker {
    pub fn new(client: HttpClient, silent: bool) -> Self {
        Self { client, silent }
    }

    pub async fn check(&self, domains: &[String]) -> Vec<Finding> {
        let mut findings = Vec::new();

        for domain in domains {
            if self.client.budget_exhausted() {
                break;
            }
            if let Ok(result) = self.check_domain(domain).await {
                for f in result {
                    if !self.silent {
                        println!(
                            "[takeover] {} → {} ({})",
                            domain,
                            f.evidence.as_deref().unwrap_or(""),
                            f.payload.as_deref().unwrap_or("")
                        );
                    }
                    findings.push(f);
                }
            }
        }

        findings
    }

    async fn check_domain(&self, domain: &str) -> Result<Vec<Finding>> {
        let mut findings = Vec::new();

        // DNS CNAME lookup
        let cname = match Self::resolve_cname(domain).await {
            Some(c) => c,
            None => return Ok(findings),
        };

        let cname_lower = cname.to_lowercase();

        for fp in FINGERPRINTS {
            let matches_cname = fp.cname.iter().any(|c| cname_lower.contains(c));
            if !matches_cname {
                continue;
            }

            // Try HTTPS first, fall back to HTTP
            let mut checked = false;
            for scheme in &["https", "http"] {
                let url = format!("{scheme}://{domain}");
                match self.client.get(&url).await {
                    Ok(resp) => {
                        checked = true;
                        let status = resp.status().as_u16();
                        let body = resp.text().await.unwrap_or_default();

                        for sig in fp.body {
                            if !body.contains(sig) {
                                continue;
                            }

                            // CloudFront: "The request could not be satisfied" appears
                            // on active distributions too. Only flag if status is 403
                            // AND body says "Generated by cloudfront" (not just S3 403).
                            if fp.service == "CloudFront" {
                                if status != 403 || !body.contains("Generated by cloudfront") {
                                    continue;
                                }
                            }

                            // CloudFront returns this exact 403 for deleted
                            // distributions *and* for live distributions with
                            // WAF/geo restrictions, so it is only a potential
                            // takeover signal.
                            let (finding_type, severity, note) = if fp.service == "CloudFront" {
                                (
                                    "subdomain-takeover-potential",
                                    Severity::High,
                                    " [potential: live distributions also return this 403; confirm the distribution ID is claimable]",
                                )
                            } else {
                                ("subdomain-takeover", Severity::Critical, "")
                            };

                            findings.push(Finding {
                                finding_type: finding_type.to_string(),
                                severity,
                                url: url.clone(),
                                method: None,
                                parameter: None,
                                payload: Some(fp.service.to_string()),
                                evidence: Some(format!(
                                    "CNAME: {cname} — body: '{sig}'{note}"
                                )),
                                status_code: Some(status),
                                extra: None,
                            });
                            return Ok(findings);
                        }
                        break;
                    }
                    Err(_) => continue,
                }
            }

            // Dangling CNAME: neither scheme responded
            if !checked {
                let url = format!("https://{domain}");
                findings.push(Finding {
                    finding_type: "subdomain-takeover-potential".to_string(),
                    severity: Severity::High,
                    url,
                    method: None,
                    parameter: None,
                    payload: Some(fp.service.to_string()),
                    evidence: Some(format!(
                        "Dangling CNAME: {cname} — connection failed"
                    )),
                    status_code: None,
                    extra: None,
                });
                return Ok(findings);
            }
        }

        Ok(findings)
    }

    async fn resolve_cname(domain: &str) -> Option<String> {
        let output = tokio::process::Command::new("dig")
            .args(["+short", "CNAME", domain])
            .output()
            .await
            .ok()?;

        let stdout = String::from_utf8_lossy(&output.stdout);
        let cname = stdout.trim().trim_end_matches('.');
        if cname.is_empty() {
            None
        } else {
            Some(cname.to_string())
        }
    }
}
