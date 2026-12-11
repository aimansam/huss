use std::collections::HashSet;
use std::sync::Arc;

use anyhow::Result;
use tokio::sync::Mutex;

use crate::client::HttpClient;

pub struct SubdomainEnumerator {
    client: HttpClient,
    silent: bool,
}

#[derive(Debug, Clone, serde::Serialize)]
pub struct SubdomainResult {
    pub domain: String,
    pub source: String,
}

impl SubdomainEnumerator {
    pub fn new(client: HttpClient, silent: bool) -> Self {
        Self { client, silent }
    }

    pub async fn enumerate(&self, domain: &str) -> Result<Vec<SubdomainResult>> {
        let seen = Arc::new(Mutex::new(HashSet::<String>::new()));
        let results = Arc::new(Mutex::new(Vec::<SubdomainResult>::new()));

        macro_rules! spawn_source {
            ($name:expr, $method:ident) => {{
                let client = self.client.clone();
                let domain = domain.to_string();
                let seen = seen.clone();
                let results = results.clone();
                let silent = self.silent;

                tokio::spawn(async move {
                    match Self::$method(&client, &domain).await {
                        Ok(subs) => {
                            let mut seen = seen.lock().await;
                            let mut results = results.lock().await;
                            for sub in subs {
                                let sub = sub.trim().to_lowercase();
                                if sub.is_empty() || seen.contains(&sub) {
                                    continue;
                                }
                                if !sub.ends_with(&format!(".{domain}")) && sub != domain {
                                    continue;
                                }
                                seen.insert(sub.clone());
                                if !silent {
                                    println!("{sub}");
                                }
                                results.push(SubdomainResult {
                                    domain: sub,
                                    source: $name.to_string(),
                                });
                            }
                        }
                        Err(e) => {
                            if !silent {
                                eprintln!("[!] {} failed: {e}", $name);
                            }
                        }
                    }
                })
            }};
        }

        let h1 = spawn_source!("crt.sh", crtsh);
        let h2 = spawn_source!("hackertarget", hackertarget);
        let h3 = spawn_source!("alienvault", alienvault);
        let h4 = spawn_source!("urlscan", urlscan);
        let h5 = spawn_source!("rapiddns", rapiddns);
        let h6 = spawn_source!("webarchive", webarchive);
        let h7 = spawn_source!("threatcrowd", threatcrowd);

        let _ = tokio::join!(h1, h2, h3, h4, h5, h6, h7);

        let results = Arc::try_unwrap(results)
            .unwrap_or_else(|a| {
                let guard = a.blocking_lock();
                Mutex::new(guard.clone())
            });
        Ok(results.into_inner())
    }

    async fn crtsh(client: &HttpClient, domain: &str) -> Result<Vec<String>> {
        let url = format!("https://crt.sh/?q=%25.{domain}&output=json");
        let resp = client.get(&url).await?;
        let body = resp.text().await?;

        #[derive(serde::Deserialize)]
        struct Entry {
            name_value: String,
        }

        let entries: Vec<Entry> = serde_json::from_str(&body).unwrap_or_default();
        let mut subs = Vec::new();
        for e in entries {
            for name in e.name_value.split('\n') {
                let name = name.trim_start_matches("*.");
                subs.push(name.to_string());
            }
        }
        Ok(subs)
    }

    async fn hackertarget(client: &HttpClient, domain: &str) -> Result<Vec<String>> {
        let url = format!("https://api.hackertarget.com/hostsearch/?q={domain}");
        let resp = client.get(&url).await?;
        let body = resp.text().await?;

        let subs: Vec<String> = body
            .lines()
            .filter_map(|line| line.split(',').next().map(|s| s.to_string()))
            .collect();
        Ok(subs)
    }

    async fn alienvault(client: &HttpClient, domain: &str) -> Result<Vec<String>> {
        let url =
            format!("https://otx.alienvault.com/api/v1/indicators/domain/{domain}/passive_dns");
        let resp = client.get(&url).await?;
        let body = resp.text().await?;

        #[derive(serde::Deserialize)]
        struct PassiveDns {
            passive_dns: Vec<DnsEntry>,
        }
        #[derive(serde::Deserialize)]
        struct DnsEntry {
            hostname: String,
        }

        let result: PassiveDns = serde_json::from_str(&body).unwrap_or(PassiveDns {
            passive_dns: vec![],
        });
        Ok(result.passive_dns.into_iter().map(|e| e.hostname).collect())
    }

    async fn urlscan(client: &HttpClient, domain: &str) -> Result<Vec<String>> {
        let url = format!("https://urlscan.io/api/v1/search/?q=domain:{domain}&size=1000");
        let resp = client.get(&url).await?;
        let body = resp.text().await?;

        #[derive(serde::Deserialize)]
        struct SearchResult {
            results: Vec<ResultEntry>,
        }
        #[derive(serde::Deserialize)]
        struct ResultEntry {
            page: Page,
        }
        #[derive(serde::Deserialize)]
        struct Page {
            domain: String,
        }

        let result: SearchResult = serde_json::from_str(&body).unwrap_or(SearchResult {
            results: vec![],
        });
        Ok(result.results.into_iter().map(|r| r.page.domain).collect())
    }

    async fn rapiddns(client: &HttpClient, domain: &str) -> Result<Vec<String>> {
        let url = format!("https://rapiddns.io/subdomain/{domain}?full=1");
        let resp = client.get(&url).await?;
        let body = resp.text().await?;

        let re = regex::Regex::new(&format!(r"([a-zA-Z0-9][-a-zA-Z0-9]*\.)*{}", regex::escape(domain)))?;
        let subs: Vec<String> = re.find_iter(&body).map(|m| m.as_str().to_string()).collect();
        Ok(subs)
    }

    async fn webarchive(client: &HttpClient, domain: &str) -> Result<Vec<String>> {
        let url = format!(
            "https://web.archive.org/cdx/search/cdx?url=*.{domain}/*&output=txt&fl=original&collapse=urlkey&limit=5000"
        );
        let resp = client.get(&url).await?;
        let body = resp.text().await?;

        let mut subs = Vec::new();
        for line in body.lines() {
            if let Ok(parsed) = url::Url::parse(line.trim()) {
                if let Some(host) = parsed.host_str() {
                    subs.push(host.to_string());
                }
            }
        }
        Ok(subs)
    }

    async fn threatcrowd(client: &HttpClient, domain: &str) -> Result<Vec<String>> {
        let url = format!("https://www.threatcrowd.org/searchApi/v2/domain/report/?domain={domain}");
        let resp = client.get(&url).await?;
        let body = resp.text().await?;

        #[derive(serde::Deserialize)]
        struct ThreatReport {
            #[serde(default)]
            subdomains: Vec<String>,
        }

        let result: ThreatReport = serde_json::from_str(&body).unwrap_or(ThreatReport {
            subdomains: vec![],
        });
        Ok(result.subdomains)
    }
}
