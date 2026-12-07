use std::time::Duration;

use anyhow::Result;
use reqwest::{header, redirect, Client, Proxy, Response};

#[derive(Clone)]
pub struct HttpClient {
    inner: Client,
}

pub struct HttpOptions {
    pub timeout: Duration,
    pub follow_redirects: bool,
    pub max_redirects: usize,
    pub proxy: Option<String>,
    pub user_agent: String,
    pub headers: Vec<(String, String)>,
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

        Ok(Self {
            inner: builder.build()?,
        })
    }

    pub async fn get(&self, url: &str) -> Result<Response> {
        Ok(self.inner.get(url).send().await?)
    }

    pub async fn get_with_headers(
        &self,
        url: &str,
        headers: &[(String, String)],
    ) -> Result<Response> {
        let mut req = self.inner.get(url);
        for (k, v) in headers {
            req = req.header(k.as_str(), v.as_str());
        }
        Ok(req.send().await?)
    }

    pub async fn post(&self, url: &str, body: &str, content_type: &str) -> Result<Response> {
        Ok(self
            .inner
            .post(url)
            .header("Content-Type", content_type)
            .body(body.to_string())
            .send()
            .await?)
    }

    pub async fn head(&self, url: &str) -> Result<Response> {
        Ok(self.inner.head(url).send().await?)
    }

    pub async fn request(
        &self,
        method: &str,
        url: &str,
        body: Option<String>,
        headers: &[(String, String)],
    ) -> Result<Response> {
        let method = method.parse::<reqwest::Method>()?;
        let mut req = self.inner.request(method, url);
        for (k, v) in headers {
            req = req.header(k.as_str(), v.as_str());
        }
        if let Some(b) = body {
            req = req.body(b);
        }
        Ok(req.send().await?)
    }

    pub fn inner(&self) -> &Client {
        &self.inner
    }
}
