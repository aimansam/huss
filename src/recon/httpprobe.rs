use anyhow::Result;
use futures::stream::{self, StreamExt};

use crate::client::HttpClient;

pub struct HttpProber {
    client: HttpClient,
    concurrency: usize,
    silent: bool,
}

#[derive(Debug, Clone, serde::Serialize)]
pub struct ProbeResult {
    pub url: String,
    pub status: u16,
    pub content_length: Option<u64>,
    pub title: Option<String>,
    pub server: Option<String>,
    pub technologies: Vec<String>,
    pub redirect: Option<String>,
}

impl HttpProber {
    pub fn new(client: HttpClient, concurrency: usize, silent: bool) -> Self {
        Self {
            client,
            concurrency,
            silent,
        }
    }

    pub async fn probe(&self, hosts: Vec<String>) -> Vec<ProbeResult> {
        let results: Vec<Option<ProbeResult>> = stream::iter(hosts)
            .map(|host| {
                let client = self.client.clone();
                let silent = self.silent;
                async move {
                    let urls = if host.starts_with("http://") || host.starts_with("https://") {
                        vec![host]
                    } else {
                        vec![format!("https://{host}"), format!("http://{host}")]
                    };

                    for url in urls {
                        if !client.allows_url(&url) {
                            continue;
                        }
                        if let Ok(result) = Self::probe_single(&client, &url).await {
                            if !silent {
                                println!(
                                    "{} [{}] [{}]",
                                    result.url,
                                    result.status,
                                    result.title.as_deref().unwrap_or("")
                                );
                            }
                            return Some(result);
                        }
                    }
                    None
                }
            })
            .buffer_unordered(self.concurrency)
            .collect()
            .await;

        results.into_iter().flatten().collect()
    }

    async fn probe_single(client: &HttpClient, url: &str) -> Result<ProbeResult> {
        let resp = client.get(url).await?;
        let status = resp.status().as_u16();
        let headers = resp.headers().clone();
        let content_length = resp.content_length();
        let redirect = headers
            .get("location")
            .and_then(|v| v.to_str().ok())
            .map(|s| s.to_string());

        let server = headers
            .get("server")
            .and_then(|v| v.to_str().ok())
            .map(|s| s.to_string());

        let body = resp.text().await.unwrap_or_default();

        let title = extract_title(&body);
        let technologies = detect_technologies(&headers, &body);

        Ok(ProbeResult {
            url: url.to_string(),
            status,
            content_length,
            title,
            server,
            technologies,
            redirect,
        })
    }
}

fn extract_title(body: &str) -> Option<String> {
    let selector = scraper::Selector::parse("title").ok()?;
    let doc = scraper::Html::parse_document(body);
    let title = doc
        .select(&selector)
        .next()
        .map(|el| el.text().collect::<String>())?;
    let title = title.trim().to_string();
    if title.is_empty() {
        return None;
    }
    Some(if title.len() > 100 {
        let truncated: String = title.chars().take(97).collect();
        format!("{truncated}...")
    } else {
        title
    })
}

fn detect_technologies(headers: &reqwest::header::HeaderMap, body: &str) -> Vec<String> {
    let mut techs = Vec::new();

    if let Some(powered) = headers.get("x-powered-by") {
        if let Ok(v) = powered.to_str() {
            techs.push(v.to_string());
        }
    }

    let sigs: &[(&str, &str)] = &[
        ("wp-content", "WordPress"),
        ("Joomla", "Joomla"),
        ("drupal", "Drupal"),
        ("laravel", "Laravel"),
        ("next-data", "Next.js"),
        ("__nuxt", "Nuxt.js"),
        ("react", "React"),
        ("angular", "Angular"),
        ("vue", "Vue.js"),
        ("django", "Django"),
        ("flask", "Flask"),
        ("express", "Express"),
        ("rails", "Ruby on Rails"),
        ("aspnet", "ASP.NET"),
        ("cloudflare", "Cloudflare"),
    ];

    let body_lower = body.to_lowercase();
    for (sig, name) in sigs {
        if body_lower.contains(&sig.to_lowercase()) {
            techs.push(name.to_string());
        }
    }

    techs.sort();
    techs.dedup();
    techs
}
