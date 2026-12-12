use std::collections::HashMap;
use std::sync::Arc;
use std::time::{Duration, Instant};

use anyhow::Result;
use reqwest::{header, redirect, Client, Proxy, Response};
use tokio::sync::Mutex;
use url::Url;

#[derive(Clone)]
pub struct HttpClient {
    inner: Client,
    limiter: Option<Arc<HostRateLimiter>>,
}

/// Minimum interval between requests to the same host.
///
/// Scanners probe one URL with many parameters/payloads; without a limit a
/// single target can receive hundreds of requests per second, which triggers
/// WAFs and burns the engagement budget.
struct HostRateLimiter {
    interval: Duration,
    next: Mutex<HashMap<String, Instant>>,
}

impl HostRateLimiter {
    fn new(requests_per_second: f64) -> Self {
        let interval = Duration::from_secs_f64((1.0 / requests_per_second).clamp(0.0, 60.0));
        Self {
            interval,
            next: Mutex::new(HashMap::new()),
        }
    }

    async fn wait(&self, url: &str) {
        let host = Url::parse(url)
            .ok()
            .and_then(|u| u.host_str().map(|h| h.to_ascii_lowercase()))
            .unwrap_or_default();
        let sleep_for = {
            let mut next = self.next.lock().await;
            let now = Instant::now();
            let scheduled = next.get(&host).copied().unwrap_or(now).max(now);
            next.insert(host, scheduled + self.interval);
            scheduled.saturating_duration_since(now)
        };
        if !sleep_for.is_zero() {
            tokio::time::sleep(sleep_for).await;
        }
    }
}

pub struct HttpOptions {
    pub timeout: Duration,
    pub follow_redirects: bool,
    pub max_redirects: usize,
    pub proxy: Option<String>,
    pub user_agent: String,
    pub headers: Vec<(String, String)>,
    /// Per-host request rate. `None` or <= 0 disables throttling.
    pub rate_limit_rps: Option<f64>,
}

impl Default for HttpOptions {
    fn default() -> Self {
        Self {
            timeout: Duration::from_secs(10),
            follow_redirects: false,
            max_redirects: 5,
            proxy: None,
            user_agent: "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/120.0.0.0 Safari/537.36".into(),
            headers: Vec::new(),
            rate_limit_rps: Some(5.0),
        }
    }
}

impl HttpClient {
    pub fn new(opts: HttpOptions) -> Result<Self> {
        let mut headers = header::HeaderMap::new();
        for (k, v) in &opts.headers {
            if let (Ok(name), Ok(val)) = (
                header::HeaderName::from_bytes(k.as_bytes()),
                header::HeaderValue::from_str(v),
            ) {
                headers.insert(name, val);
            }
        }

        let redirect_policy = if opts.follow_redirects {
            redirect::Policy::limited(opts.max_redirects)
        } else {
            redirect::Policy::none()
        };

        let mut builder = Client::builder()
            .timeout(opts.timeout)
            .redirect(redirect_policy)
            .user_agent(&opts.user_agent)
            .default_headers(headers)
            .danger_accept_invalid_certs(true)
            .cookie_store(true);

        if let Some(proxy_url) = &opts.proxy {
            builder = builder.proxy(Proxy::all(proxy_url)?);
        }

        let limiter = opts
            .rate_limit_rps
            .filter(|r| r.is_finite() && *r > 0.0)
            .map(|r| Arc::new(HostRateLimiter::new(r)));

        Ok(Self {
            inner: builder.build()?,
            limiter,
        })
    }

    /// Sends a request after applying the per-host rate limit, retrying up to
    /// twice on 429/503 using `Retry-After` when the server provides it.
    async fn send<F>(&self, url: &str, make: F) -> Result<Response>
    where
        F: Fn() -> reqwest::RequestBuilder,
    {
        if let Some(limiter) = &self.limiter {
            limiter.wait(url).await;
        }

        let mut attempt = 0u32;
        loop {
            let resp = make().send().await?;
            let status = resp.status().as_u16();
            if (status == 429 || status == 503) && attempt < 2 {
                let wait = resp
                    .headers()
                    .get(header::RETRY_AFTER)
                    .and_then(|v| v.to_str().ok())
                    .and_then(|v| v.trim().parse::<u64>().ok())
                    .map(Duration::from_secs)
                    .unwrap_or_else(|| Duration::from_millis(500 * u64::from(1u32 << attempt)))
                    .min(Duration::from_secs(30));
                drop(resp);
                tokio::time::sleep(wait).await;
                attempt += 1;
                continue;
            }
            return Ok(resp);
        }
    }

    pub async fn get(&self, url: &str) -> Result<Response> {
        self.send(url, || self.inner.get(url)).await
    }

    pub async fn get_with_headers(
        &self,
        url: &str,
        headers: &[(String, String)],
    ) -> Result<Response> {
        self.send(url, || {
            let mut req = self.inner.get(url);
            for (k, v) in headers {
                req = req.header(k.as_str(), v.as_str());
            }
            req
        })
        .await
    }

    pub async fn post(&self, url: &str, body: &str, content_type: &str) -> Result<Response> {
        self.send(url, || {
            self.inner
                .post(url)
                .header("Content-Type", content_type)
                .body(body.to_string())
        })
        .await
    }

    pub async fn head(&self, url: &str) -> Result<Response> {
        self.send(url, || self.inner.head(url)).await
    }

    pub async fn request(
        &self,
        method: &str,
        url: &str,
        body: Option<String>,
        headers: &[(String, String)],
    ) -> Result<Response> {
        let method = method.parse::<reqwest::Method>()?;
        self.send(url, || {
            let mut req = self.inner.request(method.clone(), url);
            for (k, v) in headers {
                req = req.header(k.as_str(), v.as_str());
            }
            if let Some(b) = body.as_deref() {
                req = req.body(b.to_string());
            }
            req
        })
        .await
    }

    pub fn inner(&self) -> &Client {
        &self.inner
    }
}
