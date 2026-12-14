use std::collections::HashSet;

use serde::{Deserialize, Serialize};
use url::Url;

/// One `structured_scopes` node from HackerOne.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ScopeEntry {
    pub handle: String,
    pub asset_type: String,
    pub asset_identifier: String,
    pub eligible_for_bounty: bool,
    pub eligible_for_submission: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub enum HostPattern {
    /// Exactly this host, no subdomains.
    Exact(String),
    /// The host itself is not included, only subdomains (`*.example.com`).
    Wildcard(String),
}

impl HostPattern {
    pub fn matches(&self, host: &str) -> bool {
        let host = normalize_host(host);
        match self {
            Self::Exact(exact) => host == *exact,
            Self::Wildcard(suffix) => host != *suffix && host.ends_with(&format!(".{suffix}")),
        }
    }

    pub fn display(&self) -> String {
        match self {
            Self::Exact(host) => host.clone(),
            Self::Wildcard(suffix) => format!("*.{suffix}"),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub enum PathRule {
    /// The whole host is in scope (no path was specified, or only `/*`).
    Any,
    /// Only this exact path is in scope.
    Exact(String),
    /// This path and everything below it are in scope (`/api/*`).
    Prefix(String),
}

impl PathRule {
    pub fn matches(&self, path: &str) -> bool {
        let path = normalize_path(path);
        match self {
            Self::Any => true,
            Self::Exact(want) => path == *want,
            Self::Prefix(prefix) => path == *prefix || path.starts_with(&format!("{prefix}/")),
        }
    }

    pub fn display(&self) -> String {
        match self {
            Self::Any => "any".to_string(),
            Self::Exact(path) => path.clone(),
            Self::Prefix(prefix) => format!("{prefix}/*"),
        }
    }

    pub fn is_any(&self) -> bool {
        matches!(self, Self::Any)
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct WebScope {
    pub host: HostPattern,
    /// `None` when the asset identifier did not name a scheme.
    pub scheme: Option<String>,
    /// Explicit port only; `None` means any port on the host.
    pub port: Option<u16>,
    pub path: PathRule,
}

impl WebScope {
    pub fn matches(&self, url: &Url) -> bool {
        if !matches!(url.scheme(), "http" | "https") {
            return false;
        }
        let Some(host) = url.host_str() else {
            return false;
        };
        if !self.host.matches(host) {
            return false;
        }
        // HackerOne URL assets are host/path grants; http and https are the
        // same asset. The identifier's scheme only determines the crawl seed.
        if let Some(port) = self.port {
            if url.port_or_known_default() != Some(port) {
                return false;
            }
        }
        self.path.matches(url.path())
    }

    /// Concrete crawl seed for exact-host assets. Wildcard assets cannot be
    /// turned into seeds without enumerating subdomains.
    pub fn seed(&self) -> Option<String> {
        let HostPattern::Exact(host) = &self.host else {
            return None;
        };
        let scheme = self.scheme.as_deref().unwrap_or("https");
        let mut seed = format!("{scheme}://{host}");
        if let Some(port) = self.port {
            let default_port =
                (scheme == "http" && port == 80) || (scheme == "https" && port == 443);
            if !default_port {
                seed.push_str(&format!(":{port}"));
            }
        }
        match &self.path {
            PathRule::Any => {}
            PathRule::Exact(path) | PathRule::Prefix(path) => seed.push_str(path),
        }
        Some(seed)
    }
}

#[derive(Debug, Clone)]
pub enum ParsedAsset {
    Web(WebScope),
    Unsupported { kind: String, reason: String },
}

impl ParsedAsset {
    fn unsupported(kind: &str, reason: impl Into<String>) -> Self {
        Self::Unsupported {
            kind: kind.to_ascii_lowercase(),
            reason: reason.into(),
        }
    }
}

#[derive(Debug, Clone, Serialize, PartialEq, Eq, Hash)]
pub struct EnumerationRoot {
    pub suffix: String,
    pub scheme: Option<String>,
    pub port: Option<u16>,
    /// `None` for "any path".
    pub path: Option<String>,
    pub path_is_prefix: bool,
}

#[derive(Debug, Clone, Serialize, Default)]
pub struct ScopeStats {
    pub total_entries: usize,
    pub allow_web: usize,
    pub allow_wildcard: usize,
    pub allow_host: usize,
    pub deny: usize,
    pub skipped_no_bounty: usize,
    pub unsupported: usize,
    pub seeds: usize,
    pub enumeration_roots: usize,
    pub path_scoped: usize,
    pub wildcard_only: bool,
    pub zero_seeds: bool,
}

/// Audit view of one raw HackerOne scope entry, written into `plan.json`.
#[derive(Debug, Clone, Serialize)]
pub struct ScopeView {
    pub asset_type: String,
    pub identifier: String,
    pub eligible_for_bounty: bool,
    pub eligible_for_submission: bool,
    pub kind: String,
    pub host: Option<String>,
    pub scheme: Option<String>,
    pub port: Option<u16>,
    pub path: String,
    pub reason: Option<String>,
}

pub struct ScopeSet {
    allow: Vec<WebScope>,
    deny: Vec<WebScope>,
    /// In scope for submission but not for bounty; must also override a broad
    /// bounty-eligible wildcard that happens to cover it.
    exclude_no_bounty: Vec<WebScope>,
    entries: usize,
    skipped_no_bounty: usize,
    unsupported: usize,
}

impl ScopeSet {
    /// Builds the allow/deny set from HackerOne's structured scopes.
    ///
    /// `eligible_for_submission: false` entries are explicit denials and win
    /// over any overlapping allow entry. `eligible_for_bounty: false` entries
    /// are in scope but excluded from this bounty-only sweep, so they are
    /// counted and also override a broader bounty-eligible wildcard.
    pub fn from_entries(entries: &[ScopeEntry]) -> Self {
        let mut set = Self {
            allow: Vec::new(),
            deny: Vec::new(),
            exclude_no_bounty: Vec::new(),
            entries: entries.len(),
            skipped_no_bounty: 0,
            unsupported: 0,
        };
        let mut seen_allow = HashSet::new();
        let mut seen_deny = HashSet::new();
        let mut seen_no_bounty = HashSet::new();

        for entry in entries {
            match parse_entry(entry) {
                ParsedAsset::Web(scope) => {
                    if !entry.eligible_for_submission {
                        if seen_deny.insert(scope.clone()) {
                            set.deny.push(scope);
                        }
                    } else if entry.eligible_for_bounty {
                        if seen_allow.insert(scope.clone()) {
                            set.allow.push(scope);
                        }
                    } else {
                        set.skipped_no_bounty += 1;
                        if seen_no_bounty.insert(scope.clone()) {
                            set.exclude_no_bounty.push(scope);
                        }
                    }
                }
                ParsedAsset::Unsupported { .. } => set.unsupported += 1,
            }
        }

        set
    }

    pub fn allows(&self, url: &str) -> bool {
        let Ok(url) = Url::parse(url) else {
            return false;
        };
        if !matches!(url.scheme(), "http" | "https") {
            return false;
        }
        // Servers normalize percent-encoded separators and dot segments at
        // different stages. A URL such as /api/%2e%2e%2fadmin looks like it is
        // under /api/ to the URL parser but can resolve to /admin on the
        // target, so reject ambiguous paths instead of widening scope.
        if path_escapes_scope(url.path()) {
            return false;
        }
        if self
            .deny
            .iter()
            .chain(self.exclude_no_bounty.iter())
            .any(|denied| denied.matches(&url))
        {
            return false;
        }
        self.allow.iter().any(|allowed| allowed.matches(&url))
    }

    /// Host-level check for subdomain enumeration. Path rules are not
    /// considered; only wildcard/exact host grants.
    pub fn allows_host(&self, host: &str) -> bool {
        if self
            .deny
            .iter()
            .chain(self.exclude_no_bounty.iter())
            .any(|denied| denied.host.matches(host))
        {
            return false;
        }
        self.allow.iter().any(|allowed| allowed.host.matches(host))
    }

    /// Concrete crawl seeds. Seeds covered by a deny rule are removed so the
    /// crawler can never be handed an out-of-scope URL.
    pub fn seeds(&self) -> Vec<String> {
        let mut seen = HashSet::new();
        let mut seeds = Vec::new();
        for scope in &self.allow {
            let Some(seed) = scope.seed() else {
                continue;
            };
            if !self.allows(&seed) {
                continue;
            }
            if seen.insert(seed.clone()) {
                seeds.push(seed);
            }
        }
        seeds.sort();
        seeds
    }

    pub fn wildcard_scopes(&self) -> impl Iterator<Item = &WebScope> {
        self.allow
            .iter()
            .filter(|scope| matches!(&scope.host, HostPattern::Wildcard(_)))
    }

    pub fn enumeration_roots(&self) -> Vec<EnumerationRoot> {
        let mut seen = HashSet::new();
        let mut roots = Vec::new();
        for scope in self.wildcard_scopes() {
            let HostPattern::Wildcard(suffix) = &scope.host else {
                continue;
            };
            if self.suffix_fully_denied(suffix, &scope.path) {
                continue;
            }
            let (path, path_is_prefix) = match &scope.path {
                PathRule::Any => (None, false),
                PathRule::Exact(path) => (Some(path.clone()), false),
                PathRule::Prefix(path) => (Some(path.clone()), true),
            };
            let root = EnumerationRoot {
                suffix: suffix.clone(),
                scheme: scope.scheme.clone(),
                port: scope.port,
                path,
                path_is_prefix,
            };
            if seen.insert(root.clone()) {
                roots.push(root);
            }
        }
        roots.sort_by(|a, b| {
            (&a.suffix, &a.scheme, a.port, &a.path).cmp(&(&b.suffix, &b.scheme, b.port, &b.path))
        });
        roots
    }

    pub fn stats(&self) -> ScopeStats {
        let allow_wildcard = self
            .allow
            .iter()
            .filter(|scope| matches!(&scope.host, HostPattern::Wildcard(_)))
            .count();
        let path_scoped = self
            .allow
            .iter()
            .filter(|scope| !scope.path.is_any())
            .count();
        let seeds = self.seeds().len();
        let roots = self.enumeration_roots().len();
        ScopeStats {
            total_entries: self.entries,
            allow_web: self.allow.len(),
            allow_wildcard,
            allow_host: self.allow.len().saturating_sub(allow_wildcard),
            deny: self.deny.len(),
            skipped_no_bounty: self.skipped_no_bounty,
            unsupported: self.unsupported,
            seeds,
            enumeration_roots: roots,
            path_scoped,
            wildcard_only: seeds == 0 && roots > 0,
            zero_seeds: seeds == 0 && roots == 0,
        }
    }

    /// A deny wildcard that covers the whole enumeration root. An exact deny
    /// host only blocks the apex, not the subdomains we would enumerate.
    fn suffix_fully_denied(&self, suffix: &str, allowed_path: &PathRule) -> bool {
        self.deny
            .iter()
            .chain(self.exclude_no_bounty.iter())
            .any(|denied| match &denied.host {
                HostPattern::Wildcard(denied_suffix) => {
                    let host_covers =
                        suffix == denied_suffix || suffix.ends_with(&format!(".{denied_suffix}"));
                    host_covers && path_covers(&denied.path, allowed_path)
                }
                HostPattern::Exact(_) => false,
            })
    }
}

/// True when every path granted by `allowed` is also blocked by `denied`.
fn path_covers(denied: &PathRule, allowed: &PathRule) -> bool {
    match denied {
        PathRule::Any => true,
        PathRule::Exact(denied_path) => match allowed {
            PathRule::Exact(allowed_path) => denied_path == allowed_path,
            _ => false,
        },
        PathRule::Prefix(denied_prefix) => match allowed {
            PathRule::Any => false,
            PathRule::Exact(allowed_path) | PathRule::Prefix(allowed_path) => {
                allowed_path == denied_prefix
                    || allowed_path.starts_with(&format!("{denied_prefix}/"))
            }
        },
    }
}

pub fn describe_entry(entry: &ScopeEntry) -> ScopeView {
    match parse_entry(entry) {
        ParsedAsset::Web(scope) => {
            let kind = if matches!(&scope.host, HostPattern::Wildcard(_)) {
                "wildcard"
            } else if entry.asset_type.eq_ignore_ascii_case("DOMAIN") {
                "domain"
            } else {
                "url"
            };
            ScopeView {
                asset_type: entry.asset_type.clone(),
                identifier: entry.asset_identifier.clone(),
                eligible_for_bounty: entry.eligible_for_bounty,
                eligible_for_submission: entry.eligible_for_submission,
                kind: kind.to_string(),
                host: Some(scope.host.display()),
                scheme: scope.scheme.clone(),
                port: scope.port,
                path: scope.path.display(),
                reason: None,
            }
        }
        ParsedAsset::Unsupported { kind, reason } => ScopeView {
            asset_type: entry.asset_type.clone(),
            identifier: entry.asset_identifier.clone(),
            eligible_for_bounty: entry.eligible_for_bounty,
            eligible_for_submission: entry.eligible_for_submission,
            kind,
            host: None,
            scheme: None,
            port: None,
            path: String::new(),
            reason: Some(reason),
        },
    }
}

pub fn parse_entry(entry: &ScopeEntry) -> ParsedAsset {
    let kind = entry.asset_type.trim().to_ascii_uppercase();
    match kind.as_str() {
        "URL" | "API" => parse_web_identifier(&entry.asset_identifier, false),
        "WILDCARD" => parse_web_identifier(&entry.asset_identifier, true),
        "DOMAIN" => parse_domain(&entry.asset_identifier),
        _ => ParsedAsset::unsupported(&kind, format!("asset type {kind} is not a web target")),
    }
}

fn parse_web_identifier(raw: &str, force_wildcard: bool) -> ParsedAsset {
    let raw = raw.trim();
    if raw.is_empty() || raw.chars().any(char::is_whitespace) {
        return ParsedAsset::unsupported("web", "empty or whitespace-containing identifier");
    }
    let host_part = identifier_host(raw);
    if force_wildcard || host_part.starts_with("*.") {
        parse_wildcard(raw)
    } else {
        parse_exact_web(raw)
    }
}

fn parse_exact_web(raw: &str) -> ParsedAsset {
    let had_scheme = has_http_scheme(raw);
    let candidate = if had_scheme {
        raw.to_string()
    } else {
        format!("https://{raw}")
    };
    let Ok(url) = Url::parse(&candidate) else {
        return ParsedAsset::unsupported("url", "invalid URL");
    };
    if !matches!(url.scheme(), "http" | "https") {
        return ParsedAsset::unsupported(url.scheme(), "only http(s) is supported");
    }
    let Some(host) = url.host_str() else {
        return ParsedAsset::unsupported("url", "missing host");
    };
    let host = normalize_host(host);
    if host.is_empty() || host.contains('*') {
        return ParsedAsset::unsupported("url", "invalid host");
    }
    let path = match parse_path(url.path()) {
        Ok(path) => path,
        Err(reason) => return ParsedAsset::unsupported("url", reason),
    };
    let scheme = if had_scheme {
        Some(url.scheme().to_ascii_lowercase())
    } else {
        None
    };
    ParsedAsset::Web(WebScope {
        host: HostPattern::Exact(host),
        scheme,
        port: explicit_port_from_raw(raw),
        path,
    })
}

fn parse_domain(raw: &str) -> ParsedAsset {
    let raw = raw.trim();
    if raw.is_empty() || raw.chars().any(char::is_whitespace) {
        return ParsedAsset::unsupported("domain", "empty or whitespace-containing identifier");
    }
    if identifier_host(raw).starts_with("*.") {
        return parse_wildcard(raw);
    }
    let had_scheme = has_http_scheme(raw);
    let candidate = if had_scheme {
        raw.to_string()
    } else {
        format!("https://{raw}")
    };
    let Ok(url) = Url::parse(&candidate) else {
        return ParsedAsset::unsupported("domain", "invalid domain");
    };
    let Some(host) = url.host_str() else {
        return ParsedAsset::unsupported("domain", "missing host");
    };
    let host = normalize_host(host);
    if host.is_empty() || host.contains('*') {
        return ParsedAsset::unsupported("domain", "invalid host");
    }
    if url.path() != "/" && !url.path().is_empty() {
        return ParsedAsset::unsupported("domain", "domain asset with a path; use asset_type URL");
    }
    ParsedAsset::Web(WebScope {
        host: HostPattern::Exact(host),
        scheme: None,
        port: explicit_port_from_raw(raw),
        path: PathRule::Any,
    })
}

fn parse_wildcard(raw: &str) -> ParsedAsset {
    let mut rest = raw;
    let mut scheme = None;
    if let Some((scheme_part, remainder)) = raw.split_once("://") {
        let scheme_part = scheme_part.to_ascii_lowercase();
        if scheme_part != "http" && scheme_part != "https" {
            return ParsedAsset::unsupported(&scheme_part, "only http(s) is supported");
        }
        scheme = Some(scheme_part);
        rest = remainder;
    }
    let split_at = rest.find(['/', '?', '#']).unwrap_or(rest.len());
    let authority = &rest[..split_at];
    let path_raw = &rest[split_at..];
    if authority.is_empty() || authority.contains('@') {
        return ParsedAsset::unsupported("wildcard", "invalid authority");
    }
    let Some((host_part, port)) = split_host_port(authority) else {
        return ParsedAsset::unsupported("wildcard", "invalid host:port");
    };
    let host_part = host_part.trim_end_matches('.');
    let suffix = host_part.strip_prefix("*.").unwrap_or(host_part);
    if suffix.is_empty() || suffix.contains('*') || !suffix.contains('.') {
        return ParsedAsset::unsupported("wildcard", "wildcard must look like *.example.com");
    }
    let path = match parse_path(path_raw) {
        Ok(path) => path,
        Err(reason) => return ParsedAsset::unsupported("wildcard", reason),
    };
    ParsedAsset::Web(WebScope {
        host: HostPattern::Wildcard(normalize_host(suffix)),
        scheme,
        port,
        path,
    })
}

fn parse_path(raw: &str) -> Result<PathRule, String> {
    let path = raw.split(['?', '#']).next().unwrap_or("").trim();
    if path.is_empty() || path == "/" || path == "*" || path == "/*" {
        return Ok(PathRule::Any);
    }
    if let Some(prefix) = path.strip_suffix("/*") {
        let prefix = normalize_path(prefix);
        return Ok(if prefix == "/" {
            PathRule::Any
        } else {
            PathRule::Prefix(prefix)
        });
    }
    if path.contains('*') {
        return Err("wildcards are only supported as a trailing /*".to_string());
    }
    Ok(PathRule::Exact(normalize_path(path)))
}

fn identifier_host(raw: &str) -> &str {
    let rest = raw.split_once("://").map(|(_, rest)| rest).unwrap_or(raw);
    rest.split(['/', '?', '#']).next().unwrap_or(rest)
}

fn has_http_scheme(raw: &str) -> bool {
    raw.split_once("://")
        .map(|(scheme, _)| {
            scheme.eq_ignore_ascii_case("http") || scheme.eq_ignore_ascii_case("https")
        })
        .unwrap_or(false)
}

fn explicit_port_from_raw(raw: &str) -> Option<u16> {
    let rest = raw.split_once("://").map(|(_, rest)| rest).unwrap_or(raw);
    let authority = rest.split(['/', '?', '#']).next().unwrap_or(rest);
    let authority = authority.rsplit('@').next().unwrap_or(authority);
    split_host_port(authority).and_then(|(_, port)| port)
}

fn split_host_port(authority: &str) -> Option<(&str, Option<u16>)> {
    if authority.starts_with('[') {
        // IPv6 literals are not supported by the scope matcher yet.
        return None;
    }
    match authority.rsplit_once(':') {
        Some((host, port)) if !port.is_empty() && port.chars().all(|c| c.is_ascii_digit()) => {
            Some((host, Some(port.parse().ok()?)))
        }
        Some(_) => None,
        None => Some((authority, None)),
    }
}

fn normalize_host(host: &str) -> String {
    host.trim().trim_end_matches('.').to_ascii_lowercase()
}

fn normalize_path(path: &str) -> String {
    let mut normalized = if path.starts_with('/') {
        path.to_string()
    } else {
        format!("/{path}")
    };
    while normalized.len() > 1 && normalized.ends_with('/') {
        normalized.pop();
    }
    normalized
}

/// Rejects paths whose percent-decoded form contains a dot traversal segment.
///
/// `Url` normalizes plain `..` segments but leaves encoded separators (for
/// example `%2f` or `%5c`) in place, so `/api/%2e%2e%2fadmin` can pass a
/// `/api/*` prefix check while the target resolves it to `/admin`. Decode up to
/// three layers (common proxy/framework double decoding) and fail closed when
/// an encoded path is malformed.
fn path_escapes_scope(path: &str) -> bool {
    let mut decoded = path.to_string();
    for _ in 0..3 {
        if !decoded.contains('%') {
            break;
        }
        let Ok(next) = urlencoding::decode(&decoded) else {
            return true;
        };
        let next = next.into_owned();
        if next == decoded {
            break;
        }
        decoded = next;
    }

    decoded
        .split(['/', '\\'])
        .any(|segment| matches!(segment, "." | "..") || segment.starts_with("..;"))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn entry(asset_type: &str, identifier: &str) -> ScopeEntry {
        ScopeEntry {
            handle: "test".to_string(),
            asset_type: asset_type.to_string(),
            asset_identifier: identifier.to_string(),
            eligible_for_bounty: true,
            eligible_for_submission: true,
        }
    }

    fn denied(asset_type: &str, identifier: &str) -> ScopeEntry {
        let mut entry = entry(asset_type, identifier);
        entry.eligible_for_bounty = false;
        entry.eligible_for_submission = false;
        entry
    }

    fn set(items: &[(&str, &str)]) -> ScopeSet {
        let entries: Vec<_> = items
            .iter()
            .map(|(asset_type, identifier)| entry(asset_type, identifier))
            .collect();
        ScopeSet::from_entries(&entries)
    }

    #[test]
    fn exact_host_allows_any_path_but_not_subdomains() {
        let scopes = set(&[("URL", "https://api.example.com")]);
        assert!(scopes.allows("https://api.example.com"));
        assert!(scopes.allows("https://api.example.com/v1/users?x=1"));
        assert!(scopes.allows("http://api.example.com/"));
        assert!(!scopes.allows("https://www.api.example.com"));
        assert!(!scopes.allows("https://api.example.com.evil.com"));
        assert!(!scopes.allows("https://notexample.com"));
    }

    #[test]
    fn exact_path_is_fail_closed() {
        let scopes = set(&[("URL", "https://example.com/api")]);
        assert!(scopes.allows("https://example.com/api"));
        assert!(scopes.allows("https://example.com/api?x=1"));
        assert!(scopes.allows("https://example.com/api/"));
        assert!(!scopes.allows("https://example.com/"));
        assert!(!scopes.allows("https://example.com/api/users"));
        assert!(!scopes.allows("https://example.com/apix"));
    }

    #[test]
    fn non_slash_path_wildcard_is_unsupported() {
        let scopes = set(&[("URL", "https://example.com/api*")]);
        assert_eq!(scopes.stats().unsupported, 1);
        assert_eq!(scopes.stats().allow_web, 0);
        assert!(!scopes.allows("https://example.com/api"));
    }

    #[test]
    fn path_prefix_allows_only_the_subtree() {
        let scopes = set(&[("URL", "https://example.com/api/*")]);
        assert!(scopes.allows("https://example.com/api"));
        assert!(scopes.allows("https://example.com/api/users"));
        assert!(scopes.allows("https://example.com/api/v1?x=1"));
        assert!(!scopes.allows("https://example.com/"));
        assert!(!scopes.allows("https://example.com/other"));
        assert!(!scopes.allows("https://example.com/apix"));
    }

    #[test]
    fn encoded_traversal_cannot_escape_a_path_scope() {
        let scopes = set(&[("URL", "https://example.com/api/*")]);
        for url in [
            "https://example.com/api/%2e%2e/admin",
            "https://example.com/api/%2E%2E%2Fadmin",
            "https://example.com/api/..%2fadmin",
            "https://example.com/api/..%5cadmin",
            "https://example.com/api/%252e%252e%252fadmin",
            "https://example.com/api/..;/admin",
        ] {
            assert!(!scopes.allows(url), "{url} must not escape /api/");
        }
        assert!(scopes.allows("https://example.com/api/users%2F1"));
    }

    #[test]
    fn wildcard_never_includes_the_apex() {
        let scopes = set(&[("WILDCARD", "*.example.com")]);
        assert!(scopes.allows("https://a.example.com"));
        assert!(scopes.allows("https://a.b.example.com"));
        assert!(scopes.allows_host("a.example.com"));
        assert!(!scopes.allows("https://example.com"));
        assert!(!scopes.allows_host("example.com"));
        assert!(!scopes.allows("https://notexample.com"));
        assert!(!scopes.allows("https://example.com.evil.com"));
    }

    #[test]
    fn wildcard_with_path_applies_the_path_rule() {
        let scopes = set(&[("WILDCARD", "https://*.example.com/api/*")]);
        assert!(scopes.allows("https://a.example.com/api/x"));
        assert!(!scopes.allows("https://a.example.com/"));
        assert!(!scopes.allows("https://example.com/api/x"));
    }

    #[test]
    fn domain_asset_is_apex_only() {
        let scopes = set(&[("DOMAIN", "example.com")]);
        assert!(scopes.allows("https://example.com/anything"));
        assert!(scopes.allows("http://example.com/"));
        assert!(!scopes.allows("https://www.example.com"));
        assert_eq!(scopes.stats().allow_host, 1);
    }

    #[test]
    fn deny_wins_over_allow() {
        let entries = vec![
            entry("URL", "https://example.com/*"),
            denied("URL", "https://example.com/admin/*"),
        ];
        let scopes = ScopeSet::from_entries(&entries);
        assert!(scopes.allows("https://example.com/public"));
        assert!(!scopes.allows("https://example.com/admin"));
        assert!(!scopes.allows("https://example.com/admin/users"));
        assert_eq!(scopes.stats().deny, 1);
    }

    #[test]
    fn denied_seed_is_removed() {
        let entries = vec![
            entry("URL", "https://example.com/*"),
            denied("URL", "https://example.com/*"),
        ];
        let scopes = ScopeSet::from_entries(&entries);
        assert!(scopes.seeds().is_empty());
        assert!(scopes.stats().zero_seeds);
    }

    #[test]
    fn explicit_port_is_exact_and_preserved_in_seed() {
        let scopes = set(&[("URL", "https://example.com:8443/api/*")]);
        assert!(scopes.allows("https://example.com:8443/api/x"));
        assert!(!scopes.allows("https://example.com/api/x"));
        assert!(!scopes.allows("https://example.com:9443/api/x"));
        assert_eq!(scopes.seeds(), vec!["https://example.com:8443/api"]);
    }

    #[test]
    fn absent_port_allows_any_port() {
        let scopes = set(&[("URL", "https://example.com")]);
        assert!(scopes.allows("https://example.com:8443/x"));
        assert!(scopes.allows("https://example.com:9443/x"));
    }

    #[test]
    fn submission_false_denies_even_if_bounty_is_true() {
        let mut scope = entry("URL", "https://example.com/admin");
        scope.eligible_for_submission = false;
        let scopes = ScopeSet::from_entries(&[scope]);
        assert!(!scopes.allows("https://example.com/admin"));
        assert_eq!(scopes.stats().deny, 1);
        assert_eq!(scopes.stats().allow_web, 0);
    }

    #[test]
    fn bounty_false_is_skipped_not_allowed() {
        let mut scope = entry("URL", "https://example.com");
        scope.eligible_for_bounty = false;
        let scopes = ScopeSet::from_entries(&[scope]);
        assert!(!scopes.allows("https://example.com"));
        assert_eq!(scopes.stats().skipped_no_bounty, 1);
        assert_eq!(scopes.stats().allow_web, 0);
        assert_eq!(scopes.stats().deny, 0);
    }

    #[test]
    fn no_bounty_host_overrides_a_broad_bounty_wildcard() {
        let mut free = entry("URL", "https://free.example.com");
        free.eligible_for_bounty = false;
        let scopes = ScopeSet::from_entries(&[entry("WILDCARD", "*.example.com"), free]);
        assert!(scopes.allows("https://paid.example.com"));
        assert!(!scopes.allows("https://free.example.com"));
        assert!(scopes.allows_host("paid.example.com"));
        assert!(!scopes.allows_host("free.example.com"));
        assert_eq!(scopes.stats().skipped_no_bounty, 1);
    }

    #[test]
    fn unsupported_assets_are_counted() {
        let entries = vec![
            entry("IP_ADDRESS", "203.0.113.10"),
            entry("CIDR", "203.0.113.0/24"),
            entry("SMART_CONTRACT", "0xdeadbeef"),
            entry("MOBILE_APP", "com.example.app"),
        ];
        let scopes = ScopeSet::from_entries(&entries);
        assert_eq!(scopes.stats().unsupported, 4);
        assert!(scopes.seeds().is_empty());
        assert!(scopes.stats().zero_seeds);
    }

    #[test]
    fn wildcard_suffix_without_a_dot_is_rejected() {
        let scopes = set(&[("WILDCARD", "*.com")]);
        assert_eq!(scopes.stats().unsupported, 1);
    }

    #[test]
    fn seeds_preserve_scheme_path_and_are_deduped() {
        let scopes = set(&[
            ("URL", "http://example.com/api/*"),
            ("URL", "http://example.com/api/*"),
            ("URL", "https://example.com/"),
        ]);
        assert_eq!(
            scopes.seeds(),
            vec!["http://example.com/api", "https://example.com"]
        );
        assert_eq!(scopes.stats().seeds, 2);
    }

    #[test]
    fn wildcard_only_program_has_roots_but_no_seeds() {
        let scopes = set(&[("WILDCARD", "*.example.com")]);
        let stats = scopes.stats();
        assert!(!stats.zero_seeds);
        assert!(stats.wildcard_only);
        assert_eq!(stats.seeds, 0);
        assert_eq!(stats.enumeration_roots, 1);
        let roots = scopes.enumeration_roots();
        assert_eq!(roots[0].suffix, "example.com");
        assert_eq!(roots[0].path, None);
    }

    #[test]
    fn wildcard_root_denied_by_the_same_deny_is_dropped() {
        let entries = vec![
            entry("WILDCARD", "*.example.com"),
            denied("WILDCARD", "*.example.com"),
        ];
        let scopes = ScopeSet::from_entries(&entries);
        assert!(scopes.enumeration_roots().is_empty());
        assert!(scopes.stats().zero_seeds);
    }

    #[test]
    fn path_scoped_deny_does_not_drop_the_whole_wildcard_root() {
        let entries = vec![
            entry("WILDCARD", "*.example.com"),
            denied("WILDCARD", "*.example.com/admin/*"),
        ];
        let roots = ScopeSet::from_entries(&entries).enumeration_roots();
        assert_eq!(roots.len(), 1);
        assert_eq!(roots[0].path, None);
    }

    #[test]
    fn path_scoped_deny_drops_a_fully_covered_root() {
        let entries = vec![
            entry("WILDCARD", "*.example.com/admin/*"),
            denied("WILDCARD", "*.example.com/admin/*"),
        ];
        let scopes = ScopeSet::from_entries(&entries);
        assert!(scopes.enumeration_roots().is_empty());
        assert!(scopes.stats().zero_seeds);
    }

    #[test]
    fn empty_scope_list_is_zero_seeds() {
        let stats = ScopeSet::from_entries(&[]).stats();
        assert!(stats.zero_seeds);
        assert!(!stats.wildcard_only);
        assert_eq!(stats.total_entries, 0);
    }

    #[test]
    fn query_and_fragment_are_ignored() {
        let scopes = set(&[("URL", "https://example.com/api?token=x#frag")]);
        assert!(scopes.allows("https://example.com/api"));
        assert!(!scopes.allows("https://example.com/api/other"));
        assert_eq!(scopes.seeds(), vec!["https://example.com/api"]);
    }

    #[test]
    fn identifiers_are_case_insensitive_and_trimmed() {
        let scopes = set(&[("URL", "  HTTPS://API.Example.COM  ")]);
        assert!(scopes.allows("https://api.example.com/x"));
        assert_eq!(scopes.seeds(), vec!["https://api.example.com"]);
    }

    #[test]
    fn every_seed_is_allowed_by_its_scope_set() {
        let cases = vec![
            vec![("URL", "https://example.com/api/*")],
            vec![("URL", "https://example.com")],
            vec![("DOMAIN", "example.org")],
            vec![("URL", "https://example.com:8443/api/*")],
            vec![("WILDCARD", "*.example.net")],
            vec![
                ("URL", "https://example.com/*"),
                ("URL", "https://example.org/api/*"),
            ],
        ];
        for items in cases {
            let scopes = set(&items);
            for seed in scopes.seeds() {
                assert!(scopes.allows(&seed), "seed {seed} is not allowed");
            }
        }
    }

    #[test]
    fn plan_views_classify_assets() {
        let wildcard = describe_entry(&entry("WILDCARD", "*.example.com"));
        assert_eq!(wildcard.kind, "wildcard");
        assert_eq!(wildcard.host.as_deref(), Some("*.example.com"));
        assert_eq!(wildcard.path, "any");

        let domain = describe_entry(&entry("DOMAIN", "example.com"));
        assert_eq!(domain.kind, "domain");
        assert_eq!(domain.host.as_deref(), Some("example.com"));

        let scoped = describe_entry(&entry("URL", "https://example.com/api/*"));
        assert_eq!(scoped.kind, "url");
        assert_eq!(scoped.path, "/api/*");

        let unsupported = describe_entry(&entry("IP_ADDRESS", "203.0.113.10"));
        assert_eq!(unsupported.kind, "ip_address");
        assert!(unsupported.reason.is_some());
        assert!(unsupported.host.is_none());
    }
}
