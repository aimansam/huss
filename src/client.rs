use std::collections::HashMap;
use std::sync::{Arc, Mutex as StdMutex};
use std::time::{Duration, Instant};

use anyhow::{bail, Result};
use reqwest::{header, redirect, Client, Proxy, Response};
use tokio::sync::Mutex;
use url::Url;

use crate::scope::ScopeSet;

#[derive(Clone)]
pub struct HttpClient {
    inner: Client,
    limiter: Option<Arc<HostRateLimiter>>,
    /// Set for clients that are allowed to talk to program targets. Every
    /// request, including redirect hops, is checked against this set.
    scope: Option<Arc<ScopeSet>>,
    /// Optional hard request cap shared by all clones of this client.
    budget: Option<Arc<RequestBudget>>,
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

/// Shared hard request cap for one scan scope.
///
/// The counters intentionally count every network attempt, including retries,
/// so a `429`/`503` retry can never silently exceed the operator's budget.
#[derive(Debug)]
pub struct RequestBudget {
    total_limit: Option<usize>,
    per_host_limit: Option<usize>,
    state: StdMutex<BudgetState>,
}

#[derive(Debug, Default)]
struct BudgetState {
    used: usize,
    per_host: HashMap<String, usize>,
    exhausted: bool,
}

impl RequestBudget {
    pub fn new(total_limit: Option<usize>, per_host_limit: Option<usize>) -> Self {
        Self {
            total_limit,
            per_host_limit,
            state: StdMutex::new(BudgetState::default()),
        }
    }

    /// Reserves one request attempt. A zero limit is treated as exhausted.
    pub fn try_acquire(&self, url: &str) -> Result<()> {
        let host = Url::parse(url)
            .ok()
            .and_then(|u| u.host_str().map(|h| h.to_ascii_lowercase()))
            .ok_or_else(|| anyhow::anyhow!("cannot budget a request without a host: {url}"))?;

        let mut state = self.state.lock().unwrap_or_else(|e| e.into_inner());
        let total_exhausted = self.total_limit.is_some_and(|limit| state.used >= limit);
        let host_exhausted = self
            .per_host_limit
            .is_some_and(|limit| state.per_host.get(&host).copied().unwrap_or(0) >= limit);
        if total_exhausted {
            state.exhausted = true;
            bail!(
                "request budget exhausted at {} requests (limit {})",
                state.used,
                self.total_limit.unwrap_or_default()
            );
        }
        if host_exhausted {
            // A per-host cap only blocks that host. Other hosts may still have
            // room under the total budget, so do not mark the whole scan
            // exhausted here.
            bail!(
                "per-host request budget exhausted for {host} at {} requests (limit {})",
                state.per_host.get(&host).copied().unwrap_or(0),
                self.per_host_limit.unwrap_or_default()
            );
        }

        state.used += 1;
        *state.per_host.entry(host).or_insert(0) += 1;
        if self.total_limit.is_some_and(|limit| state.used >= limit) {
            state.exhausted = true;
        }
        Ok(())
    }

    pub fn used(&self) -> usize {
        self.state.lock().unwrap_or_else(|e| e.into_inner()).used
    }

    pub fn is_exhausted(&self) -> bool {
        self.state
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .exhausted
    }
}

#[derive(Clone)]
pub struct HttpOptions {
    pub timeout: Duration,
    pub follow_redirects: bool,
    pub max_redirects: usize,
    pub proxy: Option<String>,
    pub user_agent: String,
    pub headers: Vec<(String, String)>,
    /// Per-host request rate. `None` or <= 0 disables throttling.
    pub rate_limit_rps: Option<f64>,
    /// Opt-in only; target scans should keep certificate verification enabled.
    pub accept_invalid_certs: bool,
    /// Keep cookies for an authenticated manual session. Target scans disable
    /// this so one host's cookies do not leak into another host's requests.
    pub cookie_store: bool,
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
            accept_invalid_certs: false,
            cookie_store: true,
        }
    }
}

impl HttpClient {
    pub fn new(opts: HttpOptions) -> Result<Self> {
        Self::build(opts, None, None)
    }

    /// Builds a client that refuses every request outside `scope`. Used for
    /// all traffic sent to program targets.
    pub fn scoped(opts: HttpOptions, scope: Arc<ScopeSet>) -> Result<Self> {
        Self::build(opts, Some(scope), None)
    }

    /// Scoped client with a shared hard request cap.
    pub fn scoped_with_budget(
        opts: HttpOptions,
        scope: Arc<ScopeSet>,
        budget: Arc<RequestBudget>,
    ) -> Result<Self> {
        Self::build(opts, Some(scope), Some(budget))
    }

    fn build(
        opts: HttpOptions,
        scope: Option<Arc<ScopeSet>>,
        budget: Option<Arc<RequestBudget>>,
    ) -> Result<Self> {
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
            match scope.clone() {
                Some(scope) => {
                    let max_redirects = opts.max_redirects;
                    let redirect_budget = budget.clone();
                    redirect::Policy::custom(move |attempt| {
                        if attempt.previous().len() >= max_redirects {
                            return attempt.error("too many redirects");
                        }
                        if !scope.allows(attempt.url().as_str()) {
                            // Return the 3xx response without contacting the
                            // out-of-scope hop.
                            return attempt.stop();
                        }
                        // A followed redirect is another network request and
                        // must consume the same hard budget as the first hop.
                        if let Some(budget) = &redirect_budget {
                            if let Err(error) = budget.try_acquire(attempt.url().as_str()) {
                                return attempt.error(error);
                            }
                        }
                        attempt.follow()
                    })
                }
                None => redirect::Policy::limited(opts.max_redirects),
            }
        } else {
            redirect::Policy::none()
        };

        let mut builder = Client::builder()
            .timeout(opts.timeout)
            .redirect(redirect_policy)
            .user_agent(&opts.user_agent)
            .default_headers(headers)
            .danger_accept_invalid_certs(opts.accept_invalid_certs)
            .cookie_store(opts.cookie_store);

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
            scope,
            budget,
        })
    }

    /// True when this client is allowed to send a request to `url`.
    pub fn allows_url(&self, url: &str) -> bool {
        self.scope.as_ref().map_or(true, |scope| scope.allows(url))
    }

    pub fn budget_exhausted(&self) -> bool {
        self.budget
            .as_ref()
            .map_or(false, |budget| budget.is_exhausted())
    }

    pub fn budget_used(&self) -> Option<usize> {
        self.budget.as_ref().map(|budget| budget.used())
    }

    fn guard(&self, url: &str) -> Result<()> {
        if let Some(scope) = &self.scope {
            if !scope.allows(url) {
                bail!("refusing out-of-scope request: {url}");
            }
        }
        if let Some(budget) = &self.budget {
            budget.try_acquire(url)?;
        }
        Ok(())
    }

    /// Sends a request after applying the per-host rate limit, retrying up to
    /// twice on 429/503 using `Retry-After` when the server provides it.
    async fn send<F>(&self, url: &str, make: F) -> Result<Response>
    where
        F: Fn() -> reqwest::RequestBuilder,
    {
        self.guard(url)?;
        if let Some(limiter) = &self.limiter {
            limiter.wait(url).await;
        }

        let mut attempt = 0u32;
        loop {
            // Retries are real network attempts and must consume budget too.
            if attempt > 0 {
                self.guard(url)?;
            }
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

#[cfg(test)]
mod tests {
    use super::*;
    use crate::scope::ScopeEntry;

    fn entry(identifier: &str) -> ScopeEntry {
        ScopeEntry {
            handle: "test".to_string(),
            asset_type: "URL".to_string(),
            asset_identifier: identifier.to_string(),
            eligible_for_bounty: true,
            eligible_for_submission: true,
        }
    }

    #[tokio::test]
    async fn scoped_client_rejects_out_of_scope_url_before_network() {
        let scope = Arc::new(ScopeSet::from_entries(&[entry(
            "https://example.com/api/*",
        )]));
        let client = HttpClient::scoped(HttpOptions::default(), scope).unwrap();

        assert!(client.allows_url("https://example.com/api/users"));
        assert!(!client.allows_url("https://example.com/admin"));

        let error = client
            .get("https://evil.example/")
            .await
            .expect_err("out-of-scope request must be rejected");
        assert!(error.to_string().contains("out-of-scope"), "{error}");
    }

    #[tokio::test]
    async fn request_budget_blocks_before_network() {
        let scope = Arc::new(ScopeSet::from_entries(&[entry("https://example.com/*")]));
        let budget = Arc::new(RequestBudget::new(Some(0), None));
        let client =
            HttpClient::scoped_with_budget(HttpOptions::default(), scope, budget.clone()).unwrap();

        let error = client
            .get("https://example.com/")
            .await
            .expect_err("zero budget must reject the request");
        assert!(error.to_string().contains("budget exhausted"), "{error}");
        assert!(budget.is_exhausted());
        assert_eq!(budget.used(), 0);
    }

    #[test]
    fn request_budget_marks_exhausted_when_the_last_request_is_used() {
        let budget = RequestBudget::new(Some(1), None);
        budget
            .try_acquire("https://example.com/")
            .expect("first request fits");
        assert!(budget.is_exhausted());
        assert_eq!(budget.used(), 1);

        let error = budget
            .try_acquire("https://example.com/next")
            .expect_err("the next request must be denied");
        assert!(error.to_string().contains("budget exhausted"), "{error}");
        assert_eq!(budget.used(), 1);
    }

    #[test]
    fn request_budget_enforces_total_and_per_host_limits() {
        let budget = RequestBudget::new(Some(2), Some(1));
        budget
            .try_acquire("https://a.example/")
            .expect("first request fits");
        let per_host = budget
            .try_acquire("https://a.example/again")
            .expect_err("second request to the same host must be denied");
        assert!(per_host.to_string().contains("per-host"), "{per_host}");
        assert!(
            !budget.is_exhausted(),
            "a per-host cap must not stop scans of other hosts"
        );
        budget
            .try_acquire("https://b.example/")
            .expect("other hosts still have total budget");
        assert_eq!(budget.used(), 2);

        let other = RequestBudget::new(Some(2), Some(1));
        other.try_acquire("https://a.example/").unwrap();
        other.try_acquire("https://b.example/").unwrap();
        let total = other
            .try_acquire("https://c.example/")
            .expect_err("third request must exceed the total limit");
        assert!(total.to_string().contains("budget exhausted"), "{total}");
        assert!(other.is_exhausted());
        assert_eq!(other.used(), 2);
    }

    #[tokio::test]
    async fn scoped_redirect_does_not_contact_out_of_scope_hop() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        use tokio::net::TcpListener;

        // One request to the in-scope server returns a redirect to a
        // different host. The second listener must never see a connection.
        let outside = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let outside_port = outside.local_addr().unwrap().port();
        let inside = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let inside_port = inside.local_addr().unwrap().port();
        let redirect_to = format!("http://localhost:{outside_port}/");

        tokio::spawn(async move {
            let (mut socket, _) = inside.accept().await.unwrap();
            let mut request = [0u8; 2048];
            let _ = socket.read(&mut request).await;
            let response = format!(
                "HTTP/1.1 302 Found\r\nLocation: {redirect_to}\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
            );
            let _ = socket.write_all(response.as_bytes()).await;
        });

        let scope = Arc::new(ScopeSet::from_entries(&[entry(&format!(
            "http://127.0.0.1:{inside_port}"
        ))]));
        let budget = Arc::new(RequestBudget::new(Some(10), None));
        let options = HttpOptions {
            follow_redirects: true,
            max_redirects: 5,
            ..HttpOptions::default()
        };
        let client = HttpClient::scoped_with_budget(options, scope, budget.clone()).unwrap();

        let response = client
            .get(&format!("http://127.0.0.1:{inside_port}/"))
            .await
            .expect("in-scope request should succeed");
        assert_eq!(response.status().as_u16(), 302);
        assert_eq!(budget.used(), 1, "redirect hop must not consume budget");

        let contacted = tokio::time::timeout(Duration::from_millis(300), outside.accept()).await;
        assert!(
            contacted.is_err(),
            "redirect policy contacted an out-of-scope host"
        );
    }

    #[tokio::test]
    async fn in_scope_redirect_consumes_budget_and_is_capped() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        use tokio::net::TcpListener;

        let inside = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let inside_port = inside.local_addr().unwrap().port();
        tokio::spawn(async move {
            let (mut socket, _) = inside.accept().await.unwrap();
            let mut request = [0u8; 2048];
            let _ = socket.read(&mut request).await;
            let response = "HTTP/1.1 302 Found\r\nLocation: /next\r\nContent-Length: 0\r\nConnection: close\r\n\r\n";
            let _ = socket.write_all(response.as_bytes()).await;
        });

        let scope = Arc::new(ScopeSet::from_entries(&[entry(&format!(
            "http://127.0.0.1:{inside_port}"
        ))]));
        let budget = Arc::new(RequestBudget::new(Some(1), None));
        let options = HttpOptions {
            follow_redirects: true,
            max_redirects: 5,
            ..HttpOptions::default()
        };
        let client = HttpClient::scoped_with_budget(options, scope, budget.clone()).unwrap();

        let error = client
            .get(&format!("http://127.0.0.1:{inside_port}/"))
            .await
            .expect_err("redirect hop must not exceed a one-request budget");
        let message = format!("{error:#}");
        assert!(message.contains("budget exhausted"), "{message}");
        assert_eq!(budget.used(), 1);
    }
}
