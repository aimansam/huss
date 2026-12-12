use anyhow::Result;
use regex::Regex;

use super::Scanner;
use crate::client::HttpClient;
use crate::output::{Finding, Severity};

pub struct SecretsScanner {
    patterns: Vec<SecretPattern>,
}

struct SecretPattern {
    name: String,
    regex: String,
    severity: Severity,
}

impl SecretsScanner {
    pub fn new() -> Self {
        let raw: Vec<(&str, &str, bool)> = vec![
            // AWS
            ("AWS Access Key", r"AKIA[0-9A-Z]{16}", true),
            ("AWS Secret Key", r#"(?i)aws[_\-]?secret[_\-]?access[_\-]?key\s*[=:]\s*['"]?([A-Za-z0-9/+=]{40})"#, false),
            ("AWS MWS Key", r"amzn\.mws\.[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}", true),

            // Google
            ("Google API Key", r"AIza[0-9A-Za-z\-_]{35}", true),
            ("Google OAuth ID", r"[0-9]+-[0-9A-Za-z_]{32}\.apps\.googleusercontent\.com", false),
            ("Firebase URL", r"https://[a-z0-9-]+\.firebaseio\.com", true),

            // GitHub
            ("GitHub Token", r"gh[pousr]_[A-Za-z0-9_]{36,}", true),
            ("GitHub Classic Token", r"github_pat_[a-zA-Z0-9]{22}_[a-zA-Z0-9]{59}", true),

            // Stripe
            ("Stripe Secret Key", r"sk_live_[0-9a-zA-Z]{24,}", true),
            ("Stripe Publishable Key", r"pk_live_[0-9a-zA-Z]{24,}", false),

            // Slack
            ("Slack Token", r"xox[baprs]-[0-9]{10,13}-[0-9]{10,13}[a-zA-Z0-9-]*", true),
            ("Slack Webhook", r"https://hooks\.slack\.com/services/T[a-zA-Z0-9_]{8,}/B[a-zA-Z0-9_]{8,}/[a-zA-Z0-9_]{24}", true),

            // Twilio
            ("Twilio API Key", r"SK[0-9a-fA-F]{32}", true),

            // Mailgun
            ("Mailgun API Key", r"key-[0-9a-zA-Z]{32}", true),

            // Square
            ("Square Access Token", r"sq0atp-[0-9A-Za-z\-_]{22}", true),
            ("Square OAuth Secret", r"sq0csp-[0-9A-Za-z\-_]{43}", true),

            // PayPal Braintree
            ("PayPal Braintree Token", r"access_token\$production\$[0-9a-z]{16}\$[0-9a-f]{32}", true),

            // Generic secrets
            ("Private Key", r"-----BEGIN (?:RSA |EC |DSA )?PRIVATE KEY-----", true),
            ("Generic API Key", r#"(?i)(?:api[_\-]?key|apikey|api_secret|api_token)\s*[=:]\s*['"]([a-zA-Z0-9\-_]{16,64})['"]"#, false),
            ("Generic Secret", r#"(?i)(?:secret|password|passwd|pwd|token|auth_token|access_token)\s*[=:]\s*['"]([a-zA-Z0-9\-_!@#$%^&*]{8,64})['"]"#, false),
            ("Bearer Token", r"(?i)bearer\s+[a-zA-Z0-9\-_.~+/]+=*", true),
            ("Basic Auth", r"(?i)basic\s+[A-Za-z0-9+/]{10,}={0,2}\b", true),
            ("JWT Token", r"eyJ[A-Za-z0-9_-]*\.eyJ[A-Za-z0-9_-]*\.[A-Za-z0-9_-]*", true),

            // Database
            ("MongoDB URI", r#"mongodb(?:\+srv)?://[^\s<>"']+"#, true),
            ("PostgreSQL URI", r#"postgres(?:ql)?://[^\s<>"']+"#, true),
            ("MySQL URI", r#"mysql://[^\s<>"']+"#, true),
            ("Redis URI", r#"redis://[^\s<>"']+"#, true),

            // SendGrid
            ("SendGrid API Key", r"SG\.[a-zA-Z0-9_-]{22}\.[a-zA-Z0-9_-]{43}", true),

            // Telegram
            ("Telegram Bot Token", r"[0-9]{8,10}:[A-Za-z0-9_]{35}", true),

            // Discord
            ("Discord Bot Token", r"[MN][A-Za-z\d]{23,}\.[\w-]{6}\.[\w-]{27}", true),
            ("Discord Webhook", r"https://discord(?:app)?\.com/api/webhooks/[0-9]+/[A-Za-z0-9_-]+", true),

            // Azure
            ("Azure Storage Key", r"(?i)DefaultEndpointsProtocol=https;AccountName=[^;]+;AccountKey=[A-Za-z0-9+/=]{88};", true),

            // Shopify
            ("Shopify Token", r"shpat_[a-fA-F0-9]{32}", true),
            ("Shopify Secret", r"shpss_[a-fA-F0-9]{32}", true),

            // npm
            ("npm Token", r"npm_[A-Za-z0-9]{36}", true),

            // Hardcoded passwords
            ("Hardcoded Password", r#"(?i)(?:password|passwd|pwd)\s*[=:]\s*['"]([^'"]{8,64})['"]"#, false),
            ("Connection String", r#"(?i)(?:connection[_\-]?string|connstr|dsn)\s*[=:]\s*['"]([^'"]+)['"]"#, false),
        ];

        let patterns = raw
            .into_iter()
            .map(|(name, regex, is_high)| {
                // Heuristic "key: value" patterns match public frontend config
                // (analytics keys, Sentry DSNs, widget tokens) far more often
                // than real secrets, so they are informational only.
                let severity = match name {
                    "Generic API Key"
                    | "Generic Secret"
                    | "Hardcoded Password"
                    | "Connection String" => Severity::Info,
                    _ if is_high => Severity::High,
                    _ => Severity::Medium,
                };
                SecretPattern {
                    name: name.to_string(),
                    regex: regex.to_string(),
                    severity,
                }
            })
            .collect();

        Self { patterns }
    }
}

#[async_trait::async_trait]
impl Scanner for SecretsScanner {
    fn name(&self) -> &str {
        "secrets"
    }

    async fn scan(&self, client: &HttpClient, url: &str) -> Result<Vec<Finding>> {
        let mut findings = Vec::new();

        let resp = match client.get(url).await {
            Ok(r) => r,
            Err(_) => return Ok(findings),
        };

        let status = resp.status().as_u16();
        let body = match resp.text().await {
            Ok(b) => b,
            Err(_) => return Ok(findings),
        };

        if body.len() < 20 {
            return Ok(findings);
        }

        // Secret matches in error/WAF/rate-limit bodies are almost always
        // echoed request data or documentation, not leaks.
        if !(200..300).contains(&status) {
            return Ok(findings);
        }

        for pattern in &self.patterns {
            let re = match Regex::new(&pattern.regex) {
                Ok(r) => r,
                Err(_) => continue,
            };

            for cap in re.captures_iter(&body) {
                let matched = cap.get(1).unwrap_or_else(|| cap.get(0).unwrap());
                let value = matched.as_str();

                // Reflective debug/error pages echo the request URL, which can
                // make the URL itself look like a leaked secret.
                if url.contains(value) {
                    continue;
                }

                if is_false_positive(value) {
                    continue;
                }

                // Public frontend identifiers and DSNs are designed to be
                // embedded in HTML/JS and are not secrets.
                if matches!(
                    pattern.name.as_str(),
                    "Generic API Key"
                        | "Generic Secret"
                        | "Hardcoded Password"
                        | "Connection String"
                ) {
                    if value.starts_with("http")
                        || value.starts_with("client-")
                        || value.starts_with("chat-")
                        || !value.chars().any(|c| c.is_ascii_digit())
                    {
                        continue;
                    }
                    let ctx = context_window(&body, matched.start(), value.len(), 120)
                        .to_lowercase();
                    if ctx.contains("sentry.io")
                        || ctx.contains("algolia")
                        || ctx.contains("cardtoken")
                    {
                        continue;
                    }
                }

                // Skip AWS keys that appear inside pre-signed S3 URLs
                if pattern.name.contains("AWS") && value.starts_with("AKIA") {
                    let ctx = context_window(&body, matched.start(), value.len(), 100);
                    if ctx.contains("X-Amz-Credential") || ctx.contains("x-amz-credential")
                        || ctx.contains("X-Amz-Signature") || ctx.contains("aws4_request")
                    {
                        continue;
                    }
                }

                // Skip Bearer tokens in docs, examples, and client-side session contexts
                if pattern.name == "Bearer Token" {
                    let url_lower = url.to_lowercase();
                    if url_lower.contains("/docs") || url_lower.contains("/developer")
                        || url_lower.contains("/api-reference") || url_lower.contains("/reference")
                        || url_lower.contains("developers.")
                    {
                        continue;
                    }
                    let ctx_lower =
                        context_window(&body, matched.start(), value.len(), 200).to_lowercase();
                    if ctx_lower.contains("example") || ctx_lower.contains("sample")
                        || ctx_lower.contains("code-block") || ctx_lower.contains("<code")
                        || ctx_lower.contains("authorization header")
                        || ctx_lower.contains("curl ") || ctx_lower.contains("\"authorization\"")
                        || ctx_lower.contains("<script") || ctx_lower.contains("window.")
                        || ctx_lower.contains("__initial") || ctx_lower.contains("csrf")
                        || ctx_lower.contains("session") || ctx_lower.contains("config")
                    {
                        continue;
                    }
                }

                // Skip Basic Auth that's just English words (no digits or mixed case)
                if pattern.name == "Basic Auth" {
                    let has_digit = value.chars().any(|c| c.is_ascii_digit());
                    let has_upper = value.chars().any(|c| c.is_ascii_uppercase());
                    let has_plus_slash = value.contains('+') || value.contains('/');
                    if !has_digit && !has_plus_slash {
                        continue;
                    }
                    if !has_upper && !has_plus_slash {
                        continue;
                    }
                }

                // Skip Google browser API keys (AIza*) — these are designed to be
                // client-side and referrer-restricted, not secret
                if value.starts_with("AIza") {
                    continue;
                }

                let redacted = redact(value);

                findings.push(Finding {
                    finding_type: "hardcoded-secret".to_string(),
                    severity: pattern.severity.clone(),
                    url: url.to_string(),
                    method: Some("GET".to_string()),
                    parameter: None,
                    payload: Some(pattern.name.clone()),
                    evidence: Some(format!("{}: {redacted}", pattern.name)),
                    status_code: Some(status),
                    extra: None,
                });
                break;
            }
        }

        Ok(findings)
    }
}

/// Returns `body[pos - radius .. pos + len + radius]`, adjusted to UTF-8
/// character boundaries so slicing can never panic.
fn context_window(body: &str, pos: usize, len: usize, radius: usize) -> &str {
    let mut start = pos.saturating_sub(radius).min(body.len());
    while start > 0 && !body.is_char_boundary(start) {
        start -= 1;
    }
    let mut end = pos.saturating_add(len).saturating_add(radius).min(body.len());
    while end < body.len() && !body.is_char_boundary(end) {
        end += 1;
    }
    &body[start..end]
}

fn redact(value: &str) -> String {
    if value.len() <= 8 {
        return format!("{}****", &value[..2.min(value.len())]);
    }
    let show = 4.min(value.len() / 4);
    format!(
        "{}...{}",
        &value[..show],
        &value[value.len() - show..]
    )
}

fn is_false_positive(value: &str) -> bool {
    let lower = value.to_lowercase();

    if lower.contains("example")
        || lower.contains("placeholder")
        || lower.contains("changeme")
        || lower.contains("your_")
        || lower.contains("xxx")
        || lower.contains("todo")
        || lower.contains("fixme")
        || lower.contains("insert")
        || lower == "password"
        || lower == "secret"
        || lower == "token"
    {
        return true;
    }

    if value.len() > 4 && value.chars().all(|c| c == value.chars().next().unwrap()) {
        return true;
    }

    if value.len() < 6 {
        return true;
    }

    if is_public_jwt(value) {
        return true;
    }

    // Skip database URIs with template variables or placeholders
    if lower.contains("${") || lower.contains("<your") || lower.contains("&lt;your")
        || lower.contains("$pgsql") || lower.contains("$mysql")
        || lower.contains("$mongo") || lower.contains("$redis")
        || lower.contains("{password}") || lower.contains("{user}")
        || lower.contains("$password") || lower.contains("$user")
        || lower.contains("&lt;password") || lower.contains("&lt;user")
        || lower.contains("%24%7b") || lower.contains("<admin_password")
        || lower.contains("&lt;admin")
    {
        return true;
    }

    false
}

fn is_public_jwt(value: &str) -> bool {
    if !value.starts_with("eyJ") {
        return false;
    }
    let parts: Vec<&str> = value.split('.').collect();
    if parts.len() < 2 {
        return false;
    }
    use base64::engine::general_purpose::URL_SAFE_NO_PAD;
    use base64::Engine;
    let payload = match URL_SAFE_NO_PAD.decode(parts[1]) {
        Ok(b) => String::from_utf8_lossy(&b).to_string(),
        Err(_) => return false,
    };
    let p = payload.to_lowercase();
    let public_issuers = [
        "analytics", "ux_analytics", "telemetry", "tracking",
        "segment", "gtm", "google_analytics", "hotjar",
        "mixpanel", "amplitude", "heap", "fullstory",
        "public", "cdn", "static", "assets",
        "otel", "metrics", "consent", "onetrust", "cookie",
        "netlify", "deploy_id", "site_id", "vercel", "heroku",
        "myshopify", "shopify", "buyer_flags", "storefront",
    ];
    for issuer in public_issuers {
        if p.contains(issuer) {
            return true;
        }
    }
    if p.contains("\"iss\"") && !p.contains("\"scope\"") && !p.contains("\"sub\":\"user") {
        if p.contains("\"variants\"") || p.contains("\"page\"") || p.contains("\"locale\"") {
            return true;
        }
    }
    false
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn context_window_handles_multibyte_boundaries() {
        let body = "秘密のトークン: AKIAIOSFODNN7EXAMPLE 終わり";
        let pos = body.find("AKIA").unwrap();
        let w = context_window(body, pos, 4, 100);
        assert!(w.contains("AKIA"));
    }

    #[test]
    fn shopify_buyer_jwt_is_public() {
        let jwt = "eyJhbGciOiJIUzI1NiJ9.eyJpc3MiOiJodHRwczovL3Nob3BpZnkuY29tLzEyMyIsImJ1eWVyX2ZsYWdzIjpbXX0.sig";
        assert!(is_public_jwt(jwt));
    }

    #[test]
    fn ordinary_jwt_is_not_filtered() {
        let jwt = "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiJ1c2VyLTEyMyIsInNjb3BlIjoiYWRtaW4ifQ.sig";
        assert!(!is_public_jwt(jwt));
    }
}
