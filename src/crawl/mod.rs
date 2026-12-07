use std::collections::HashSet;
use std::sync::Arc;

use anyhow::Result;
use futures::stream::{self, StreamExt};
use tokio::sync::Mutex;
use url::Url;

use crate::client::HttpClient;

pub struct Crawler {
    client: HttpClient,
    concurrency: usize,
    max_depth: usize,
    silent: bool,
}

#[derive(Debug, Clone, serde::Serialize)]
pub struct CrawlResult {
    pub urls: Vec<String>,
    pub forms: Vec<FormInfo>,
    pub params: Vec<ParamInfo>,
    pub js_files: Vec<String>,
    pub endpoints: Vec<String>,
}

#[derive(Debug, Clone, serde::Serialize)]
pub struct FormInfo {
    pub action: String,
    pub method: String,
    pub inputs: Vec<InputInfo>,
}

#[derive(Debug, Clone, serde::Serialize)]
pub struct InputInfo {
    pub name: String,
    pub input_type: String,
    pub value: String,
}

#[derive(Debug, Clone, serde::Serialize)]
pub struct ParamInfo {
    pub url: String,
    pub params: Vec<String>,
}

impl Crawler {
    pub fn new(client: HttpClient, concurrency: usize, max_depth: usize, silent: bool) -> Self {
        Self {
            client,
            concurrency,
            max_depth,
            silent,
        }
    }

    pub async fn crawl(&self, start_url: &str) -> Result<CrawlResult> {
        let base = Url::parse(start_url)?;
        let base_domain = base.host_str().unwrap_or("").to_string();

        let visited = Arc::new(Mutex::new(HashSet::<String>::new()));
        let all_urls = Arc::new(Mutex::new(Vec::<String>::new()));
        let all_forms = Arc::new(Mutex::new(Vec::<FormInfo>::new()));
        let all_params = Arc::new(Mutex::new(Vec::<ParamInfo>::new()));
        let all_js = Arc::new(Mutex::new(HashSet::<String>::new()));
        let all_endpoints = Arc::new(Mutex::new(HashSet::<String>::new()));

        let mut queue = vec![(start_url.to_string(), 0usize)];

        while !queue.is_empty() {
            let batch: Vec<(String, usize)> = queue.drain(..).collect();
            let next_queue = Arc::new(Mutex::new(Vec::<(String, usize)>::new()));

            let results: Vec<()> = stream::iter(batch)
                .map(|(url, depth)| {
                    let client = self.client.clone();
                    let visited = visited.clone();
                    let all_urls = all_urls.clone();
                    let all_forms = all_forms.clone();
                    let all_params = all_params.clone();
                    let all_js = all_js.clone();
                    let all_endpoints = all_endpoints.clone();
                    let next_queue = next_queue.clone();
                    let base_domain = base_domain.clone();
                    let max_depth = self.max_depth;
                    let silent = self.silent;

                    async move {
                        {
                            let mut v = visited.lock().await;
                            if v.contains(&url) {
                                return;
                            }
                            v.insert(url.clone());
                        }

                        if !silent {
                            println!("  {url}");
                        }

                        let resp = match client.get(&url).await {
                            Ok(r) => r,
                            Err(_) => return,
                        };

                        let content_type = resp
                            .headers()
                            .get("content-type")
                            .and_then(|v| v.to_str().ok())
                            .unwrap_or("");

                        if !content_type.contains("text/html") {
                            return;
                        }

                        let body = match resp.text().await {
                            Ok(b) => b,
                            Err(_) => return,
                        };

                        let doc = scraper::Html::parse_document(&body);

                        // Extract links
                        let link_sel = scraper::Selector::parse("a[href]").unwrap();
                        for el in doc.select(&link_sel) {
                            if let Some(href) = el.value().attr("href") {
                                if let Some(abs) = resolve_url(&url, href) {
                                    if is_same_scope(&abs, &base_domain) {
                                        all_urls.lock().await.push(abs.clone());
                                        if depth + 1 <= max_depth {
                                            let clean = abs.split('?').next().unwrap_or(&abs).to_string();
                                            next_queue.lock().await.push((clean, depth + 1));
                                        }
                                    }
                                    // Collect params
                                    if let Ok(parsed) = Url::parse(&abs) {
                                        let params: Vec<String> = parsed
                                            .query_pairs()
                                            .map(|(k, _)| k.to_string())
                                            .collect();
                                        if !params.is_empty() {
                                            all_params.lock().await.push(ParamInfo {
                                                url: abs,
                                                params,
                                            });
                                        }
                                    }
                                }
                            }
                        }

                        // Extract forms
                        let form_sel = scraper::Selector::parse("form").unwrap();
                        let input_sel = scraper::Selector::parse("input, textarea, select").unwrap();
                        for form in doc.select(&form_sel) {
                            let action = form
                                .value()
                                .attr("action")
                                .and_then(|a| resolve_url(&url, a))
                                .unwrap_or_else(|| url.clone());
                            let method = form
                                .value()
                                .attr("method")
                                .unwrap_or("GET")
                                .to_uppercase();

                            let mut inputs = Vec::new();
                            for inp in form.select(&input_sel) {
                                let name = inp
                                    .value()
                                    .attr("name")
                                    .unwrap_or_default()
                                    .to_string();
                                if name.is_empty() {
                                    continue;
                                }
                                inputs.push(InputInfo {
                                    name,
                                    input_type: inp
                                        .value()
                                        .attr("type")
                                        .unwrap_or("text")
                                        .to_string(),
                                    value: inp
                                        .value()
                                        .attr("value")
                                        .unwrap_or_default()
                                        .to_string(),
                                });
                            }

                            all_forms.lock().await.push(FormInfo {
                                action,
                                method,
                                inputs,
                            });
                        }

                        // Extract JS files
                        let script_sel = scraper::Selector::parse("script[src]").unwrap();
                        for el in doc.select(&script_sel) {
                            if let Some(src) = el.value().attr("src") {
                                if let Some(abs) = resolve_url(&url, src) {
                                    all_js.lock().await.insert(abs);
                                }
                            }
                        }

                        // Extract API endpoints from inline scripts
                        let inline_script_sel = scraper::Selector::parse("script").unwrap();
                        let endpoint_re =
                            regex::Regex::new(r#"["'](/api/[a-zA-Z0-9/_\-]+)["']"#).unwrap();
                        for el in doc.select(&inline_script_sel) {
                            let text = el.text().collect::<String>();
                            for cap in endpoint_re.captures_iter(&text) {
                                if let Some(m) = cap.get(1) {
                                    all_endpoints.lock().await.insert(m.as_str().to_string());
                                }
                            }
                        }
                    }
                })
                .buffer_unordered(self.concurrency)
                .collect()
                .await;

            drop(results);

            let nq = Arc::try_unwrap(next_queue).unwrap_or_else(|a| {
                let guard = a.blocking_lock();
                tokio::sync::Mutex::new(guard.clone())
            });
            queue = nq.into_inner();
        }

        let urls = Arc::try_unwrap(all_urls)
            .unwrap_or_else(|a| {
                let g = a.blocking_lock();
                tokio::sync::Mutex::new(g.clone())
            })
            .into_inner();

        let forms = Arc::try_unwrap(all_forms)
            .unwrap_or_else(|a| {
                let g = a.blocking_lock();
                tokio::sync::Mutex::new(g.clone())
            })
            .into_inner();

        let params = Arc::try_unwrap(all_params)
            .unwrap_or_else(|a| {
                let g = a.blocking_lock();
                tokio::sync::Mutex::new(g.clone())
            })
            .into_inner();

        let js_files: Vec<String> = Arc::try_unwrap(all_js)
            .unwrap_or_else(|a| {
                let g = a.blocking_lock();
                tokio::sync::Mutex::new(g.clone())
            })
            .into_inner()
            .into_iter()
            .collect();

        let endpoints: Vec<String> = Arc::try_unwrap(all_endpoints)
            .unwrap_or_else(|a| {
                let g = a.blocking_lock();
                tokio::sync::Mutex::new(g.clone())
            })
            .into_inner()
            .into_iter()
            .collect();

        Ok(CrawlResult {
            urls,
            forms,
            params,
            js_files,
            endpoints,
        })
    }
}

fn resolve_url(base: &str, href: &str) -> Option<String> {
    if href.starts_with("javascript:") || href.starts_with("mailto:") || href.starts_with('#') {
        return None;
    }
    if href.starts_with("http://") || href.starts_with("https://") {
        return Some(href.to_string());
    }
    Url::parse(base)
        .ok()
        .and_then(|b| b.join(href).ok())
        .map(|u| u.to_string())
}

fn is_same_scope(url: &str, base_domain: &str) -> bool {
    Url::parse(url)
        .ok()
        .and_then(|u| u.host_str().map(|h| h.to_string()))
        .map(|h| h == base_domain || h.ends_with(&format!(".{base_domain}")))
        .unwrap_or(false)
}
