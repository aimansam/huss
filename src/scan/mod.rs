mod accessbypass;
mod auth;
mod bizlogic;
mod cachepoisoning;
mod cmdi;
mod cors;
mod crlf;
mod exposure;
mod graphqlintrospect;
mod headers;
mod hostheader;
mod htmlctx;
mod idor;
mod jsanalyze;
mod lfi;
mod oauth;
mod openredirect;
mod passwordreset;
mod pathconfusion;
mod privesc;
mod prototype;
mod racecondition;
mod secrets;
mod sqli;
mod ssrf;
mod ssti;
mod twofa;
mod xss;

pub use accessbypass::AccessBypassScanner;
pub use auth::AuthScanner;
pub use bizlogic::BizLogicScanner;
pub use cachepoisoning::CachePoisonScanner;
pub use cmdi::CmdInjectionScanner;
pub use cors::CorsScanner;
pub use crlf::CrlfScanner;
pub use exposure::ExposureScanner;
pub use graphqlintrospect::GraphqlIntrospectScanner;
pub use headers::HeaderScanner;
pub use hostheader::HostHeaderScanner;
pub use idor::IdorScanner;
pub use jsanalyze::JsAnalyzeScanner;
pub use lfi::LfiScanner;
pub use oauth::OauthScanner;
pub use openredirect::OpenRedirectScanner;
pub use passwordreset::PasswordResetScanner;
pub use pathconfusion::PathConfusionScanner;
pub use privesc::PrivescScanner;
pub use prototype::PrototypePollutionScanner;
pub use racecondition::RaceConditionScanner;
pub use secrets::SecretsScanner;
pub use sqli::SqliScanner;
pub use ssrf::SsrfScanner;
pub use ssti::SstiScanner;
pub use twofa::TwofaBypassScanner;
pub use xss::XssScanner;

use std::sync::Arc;

use clap::ValueEnum;

use crate::client::HttpClient;
use crate::output::{Finding, OutputWriter};

/// Scanner policy for a scan. The default for manual scans is `intrusive` to
/// preserve existing behavior; the bounty pipeline defaults to `safe`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
pub enum ScanProfile {
    /// Passive checks only: response headers, CORS, secrets, and JS analysis.
    Safe,
    /// Safe checks plus non-destructive, read-only payload scanners.
    Standard,
    /// Every scanner, including time-based injection, SSRF, forged host
    /// headers, CRLF injection, template injection, and auth abuse.
    Intrusive,
}

impl ScanProfile {
    /// Scanners safe to run against any in-scope URL. These only read the
    /// target response and never submit payloads.
    fn allows(self, scanner: &str) -> bool {
        match self {
            Self::Safe => matches!(
                scanner,
                "headers"
                    | "secrets"
                    | "jsanalyze"
                    | "access-bypass"
                    | "cache-poison"
                    | "graphql-introspect"
                    | "path-confusion"
                    | "idor"
                    | "oauth"
                    | "privesc"
                    | "bizlogic"
                    | "2fa-bypass"
                    | "password-reset"
                    | "race-condition"
            ),
            Self::Standard => !matches!(
                scanner,
                "sqli" | "cmdi" | "ssrf" | "crlf" | "host-header" | "cors" | "auth" | "ssti"
            ),
            Self::Intrusive => true,
        }
    }

    pub fn label(self) -> &'static str {
        match self {
            Self::Safe => "safe",
            Self::Standard => "standard",
            Self::Intrusive => "intrusive",
        }
    }
}

fn boxed<T>(scanner: T) -> Box<dyn Scanner + Send + Sync>
where
    T: Scanner + Send + Sync + 'static,
{
    Box::new(scanner)
}

pub struct ScanEngine {
    client: HttpClient,
    output: Arc<OutputWriter>,
    concurrency: usize,
    profile: ScanProfile,
}

impl ScanEngine {
    pub fn new(
        client: HttpClient,
        output: Arc<OutputWriter>,
        concurrency: usize,
        profile: ScanProfile,
    ) -> Self {
        Self {
            client,
            output,
            concurrency,
            profile,
        }
    }

    pub async fn scan_url(&self, url: &str) {
        let all: Vec<Box<dyn Scanner + Send + Sync>> = vec![
            boxed(XssScanner::new()),
            boxed(SstiScanner::new()),
            boxed(SqliScanner::new()),
            boxed(CmdInjectionScanner::new()),
            boxed(SsrfScanner::new()),
            boxed(LfiScanner::new()),
            boxed(OpenRedirectScanner::new()),
            boxed(CrlfScanner::new()),
            boxed(CorsScanner::new()),
            boxed(HostHeaderScanner::new()),
            boxed(AccessBypassScanner::new()),
            boxed(PrototypePollutionScanner::new()),
            boxed(SecretsScanner::new()),
            boxed(HeaderScanner::new()),
            boxed(AuthScanner::new()),
            boxed(ExposureScanner::new()),
            boxed(JsAnalyzeScanner::new()),
            boxed(CachePoisonScanner::new()),
            boxed(GraphqlIntrospectScanner::new()),
            boxed(PathConfusionScanner::new()),
            boxed(IdorScanner::new()),
            boxed(OauthScanner::new()),
            boxed(PrivescScanner::new()),
            boxed(BizLogicScanner::new()),
            boxed(TwofaBypassScanner::new()),
            boxed(PasswordResetScanner::new()),
            boxed(RaceConditionScanner::new()),
        ];
        let scanners: Vec<_> = all
            .into_iter()
            .filter(|scanner| self.profile.allows(scanner.name()))
            .collect();

        for scanner in scanners {
            if self.client.budget_exhausted() {
                break;
            }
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
                let profile = self.profile;
                async move {
                    if client.budget_exhausted() {
                        return;
                    }
                    let engine = ScanEngine::new(client, output, 1, profile);
                    engine.scan_url(&url).await;
                }
            })
            .await;
    }
}

#[cfg(test)]
mod tests {
    use super::ScanProfile;

    #[test]
    fn safe_profile_stays_passive() {
        for scanner in [
            "headers",
            "secrets",
            "jsanalyze",
            "access-bypass",
            "cache-poison",
            "graphql-introspect",
            "path-confusion",
            "idor",
            "oauth",
            "privesc",
            "bizlogic",
            "2fa-bypass",
            "password-reset",
            "race-condition",
        ] {
            assert!(
                ScanProfile::Safe.allows(scanner),
                "{scanner} should be safe"
            );
        }
        for scanner in ["xss", "sqli", "cmdi", "ssrf", "auth", "ssti", "cors"] {
            assert!(
                !ScanProfile::Safe.allows(scanner),
                "{scanner} must not run in the safe profile"
            );
        }
    }

    #[test]
    fn standard_profile_keeps_get_based_checks_but_not_intrusive_ones() {
        for scanner in [
            "xss",
            "lfi",
            "open-redirect",
            "exposure",
            "prototype-pollution",
            "access-bypass",
        ] {
            assert!(
                ScanProfile::Standard.allows(scanner),
                "{scanner} should run in the standard profile"
            );
        }
        for scanner in [
            "sqli",
            "cmdi",
            "ssrf",
            "crlf",
            "host-header",
            "cors",
            "auth",
            "ssti",
        ] {
            assert!(
                !ScanProfile::Standard.allows(scanner),
                "{scanner} must not run in the standard profile"
            );
        }
    }

    #[test]
    fn intrusive_profile_allows_everything() {
        for scanner in ["headers", "sqli", "cmdi", "ssrf", "auth", "host-header"] {
            assert!(ScanProfile::Intrusive.allows(scanner));
        }
    }
}

#[async_trait::async_trait]
pub trait Scanner {
    async fn scan(&self, client: &HttpClient, url: &str) -> anyhow::Result<Vec<Finding>>;
    fn name(&self) -> &str;
}
