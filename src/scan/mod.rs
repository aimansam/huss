mod htmlctx;
mod xss;
mod sqli;
mod ssrf;
mod openredirect;
mod lfi;
mod headers;
mod cors;
mod ssti;
mod cmdi;
mod crlf;
mod hostheader;
mod prototype;
mod secrets;
mod auth;
mod exposure;
mod jsanalyze;

pub use xss::XssScanner;
pub use sqli::SqliScanner;
pub use ssrf::SsrfScanner;
pub use openredirect::OpenRedirectScanner;
pub use lfi::LfiScanner;
pub use headers::HeaderScanner;
pub use cors::CorsScanner;
pub use ssti::SstiScanner;
pub use cmdi::CmdInjectionScanner;
pub use crlf::CrlfScanner;
pub use hostheader::HostHeaderScanner;
pub use prototype::PrototypePollutionScanner;
pub use secrets::SecretsScanner;
pub use auth::AuthScanner;
pub use exposure::ExposureScanner;
pub use jsanalyze::JsAnalyzeScanner;

use std::sync::Arc;

use crate::client::HttpClient;
use crate::output::{Finding, OutputWriter};

pub struct ScanEngine {
    client: HttpClient,
    output: Arc<OutputWriter>,
    concurrency: usize,
}

impl ScanEngine {
    pub fn new(client: HttpClient, output: Arc<OutputWriter>, concurrency: usize) -> Self {
        Self {
            client,
            output,
            concurrency,
        }
    }

    pub async fn scan_url(&self, url: &str) {
        let scanners: Vec<Box<dyn Scanner + Send + Sync>> = vec![
            Box::new(XssScanner::new()),
            Box::new(SstiScanner::new()),
            Box::new(SqliScanner::new()),
            Box::new(CmdInjectionScanner::new()),
            Box::new(SsrfScanner::new()),
            Box::new(LfiScanner::new()),
            Box::new(OpenRedirectScanner::new()),
            Box::new(CrlfScanner::new()),
            Box::new(CorsScanner::new()),
            Box::new(HostHeaderScanner::new()),
            Box::new(PrototypePollutionScanner::new()),
            Box::new(SecretsScanner::new()),
            Box::new(HeaderScanner::new()),
            Box::new(AuthScanner::new()),
            Box::new(ExposureScanner::new()),
            Box::new(JsAnalyzeScanner::new()),
        ];

        for scanner in scanners {
            if let Ok(findings) = scanner.scan(&self.client, url).await {
                for f in findings {
                    self.output.write(f);
                }
            }
        }
    }

    pub async fn scan_urls(&self, urls: Vec<String>) {
        use futures::stream::{self, StreamExt};

        stream::iter(urls)
            .for_each_concurrent(self.concurrency, |url| {
                let client = self.client.clone();
                let output = self.output.clone();
                async move {
                    let engine = ScanEngine::new(client, output, 1);
                    engine.scan_url(&url).await;
                }
            })
            .await;
    }
}

#[async_trait::async_trait]
pub trait Scanner {
    async fn scan(&self, client: &HttpClient, url: &str) -> anyhow::Result<Vec<Finding>>;
    fn name(&self) -> &str;
}
