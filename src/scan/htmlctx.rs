//! Lightweight HTML context tracking.
//!
//! Scanners need to know whether a reflected string lands in an executable
//! context. Substring heuristics ("is there a `href=` within N bytes before
//! the reflection?") produce false positives: a query value echoed inside a
//! link such as `<a href="/search?q=javascript:alert(1)">` is not executable.
//! This module walks the document once and reports the real context at a byte
//! offset. Only ASCII markup syntax is interpreted.

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ScriptKind {
    JavaScript,
    Json,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Context {
    /// Normal character data. A payload starting with `<` can open a tag.
    Text,
    /// Inside `<!-- ... -->`.
    Comment,
    /// Inside a tag but not inside an attribute value.
    Tag,
    /// Inside an attribute value.
    Attribute {
        /// Lower-cased name of the element owning the attribute.
        tag: String,
        /// Lower-cased attribute name.
        name: String,
        /// Value text between the opening quote (or `=`) and the offset.
        value_prefix: String,
        /// Quote character used by the attribute, if any.
        quote: Option<char>,
    },
    /// Raw text inside `<script>`.
    Script {
        kind: ScriptKind,
        /// Script text between the opening tag and the offset.
        text_prefix: String,
    },
    /// Raw text inside `<textarea>` / `<title>` (escapable raw text).
    Rcdata,
    /// Raw text inside `<style>`.
    Style,
}

/// Returns the HTML context at `index` (a byte offset into `body`).
pub fn context_at(body: &str, index: usize) -> Context {
    let bytes = body.as_bytes();
    let n = bytes.len();
    let target = index.min(n);
    let mut i = 0usize;

    while i < n {
        if target == i {
            return Context::Text;
        }

        if bytes[i] != b'<' {
            match body[i..].find('<') {
                Some(off) => {
                    if target < i + off {
                        return Context::Text;
                    }
                    i += off;
                }
                None => return Context::Text,
            }
            continue;
        }

        // Comments.
        if bytes[i..].starts_with(b"<!--") {
            let end = body[i + 4..].find("-->").map(|o| i + 4 + o + 3).unwrap_or(n);
            if target < end {
                return Context::Comment;
            }
            i = end;
            continue;
        }

        // Doctype / processing instructions: skip to '>'.
        if matches!(bytes.get(i + 1), Some(b'!') | Some(b'?')) {
            let end = body[i + 1..].find('>').map(|o| i + 1 + o + 1).unwrap_or(n);
            if target < end {
                return Context::Tag;
            }
            i = end;
            continue;
        }

        // End tags.
        if bytes.get(i + 1) == Some(&b'/') {
            let end = body[i + 2..].find('>').map(|o| i + 2 + o + 1).unwrap_or(n);
            if target < end {
                return Context::Tag;
            }
            i = end;
            continue;
        }

        // A lone '<' is text.
        if !bytes
            .get(i + 1)
            .map(|c| c.is_ascii_alphabetic())
            .unwrap_or(false)
        {
            i += 1;
            continue;
        }

        // Start tag.
        let mut j = i + 1;
        while j < n && (bytes[j].is_ascii_alphanumeric() || bytes[j] == b'-' || bytes[j] == b':')
        {
            j += 1;
        }
        let tag_name = body[i + 1..j].to_ascii_lowercase();
        if target < j {
            return Context::Tag;
        }

        let is_script = tag_name == "script";
        let mut type_attr: Option<String> = None;

        loop {
            while j < n && bytes[j].is_ascii_whitespace() {
                j += 1;
            }
            if j >= n {
                break;
            }
            if target == j {
                return Context::Tag;
            }
            if bytes[j] == b'>' {
                j += 1;
                break;
            }
            if bytes[j] == b'/' {
                j += 1;
                continue;
            }

            // Attribute name.
            let attr_start = j;
            while j < n
                && !bytes[j].is_ascii_whitespace()
                && bytes[j] != b'='
                && bytes[j] != b'>'
                && bytes[j] != b'/'
            {
                j += 1;
            }
            let attr_name = body[attr_start..j].to_ascii_lowercase();
            if target < j {
                return Context::Tag;
            }

            while j < n && bytes[j].is_ascii_whitespace() {
                j += 1;
            }
            if j < n && bytes[j] == b'=' {
                j += 1;
                while j < n && bytes[j].is_ascii_whitespace() {
                    j += 1;
                }
                if j < n && (bytes[j] == b'"' || bytes[j] == b'\'') {
                    let quote = bytes[j] as char;
                    let value_start = j + 1;
                    let mut k = value_start;
                    while k < n && bytes[k] != bytes[j] {
                        k += 1;
                    }
                    if target >= value_start && target <= k {
                        let prefix_end = target.min(k);
                        return Context::Attribute {
                            tag: tag_name.clone(),
                            name: attr_name,
                            value_prefix: body[value_start..prefix_end].to_string(),
                            quote: Some(quote),
                        };
                    }
                    if target >= attr_start && target <= k {
                        return Context::Tag;
                    }
                    if is_script && attr_name == "type" {
                        type_attr = Some(body[value_start..k].to_ascii_lowercase());
                    }
                    j = if k < n { k + 1 } else { n };
                } else {
                    let value_start = j;
                    let mut k = j;
                    while k < n && !bytes[k].is_ascii_whitespace() && bytes[k] != b'>' {
                        k += 1;
                    }
                    if target >= value_start && target <= k {
                        let prefix_end = target.min(k);
                        return Context::Attribute {
                            tag: tag_name.clone(),
                            name: attr_name,
                            value_prefix: body[value_start..prefix_end].to_string(),
                            quote: None,
                        };
                    }
                    if target >= attr_start && target <= k {
                        return Context::Tag;
                    }
                    if is_script && attr_name == "type" {
                        type_attr = Some(body[value_start..k].to_ascii_lowercase());
                    }
                    j = k;
                }
            } else if target <= j {
                return Context::Tag;
            }
        }

        if target < j {
            return Context::Tag;
        }

        // Raw text elements.
        if matches!(tag_name.as_str(), "script" | "style" | "textarea" | "title") {
            let close_pat = format!("</{tag_name}");
            let close = find_ascii_ci(&body[j..], &close_pat)
                .map(|o| j + o)
                .unwrap_or(n);
            if target < close {
                return match tag_name.as_str() {
                    "script" => Context::Script {
                        kind: classify_script_type(type_attr.as_deref()),
                        text_prefix: body[j..target].to_string(),
                    },
                    "style" => Context::Style,
                    _ => Context::Rcdata,
                };
            }
            i = close;
            continue;
        }

        i = j;
    }

    Context::Text
}

fn classify_script_type(script_type: Option<&str>) -> ScriptKind {
    match script_type {
        Some(t) if t.contains("json") || t.contains("template") || t.contains("text/x-") => {
            ScriptKind::Json
        }
        _ => ScriptKind::JavaScript,
    }
}

/// A reflection in a place where a browser or mail client would follow it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Actionable {
    /// Form submission target (`<form action>` / `formaction`).
    FormAction { tag: String },
    /// Absolute URL in `href`/`src`.
    AbsoluteUrl { tag: String, attribute: String },
}

/// Finds the first *actionable* reflection of `marker` in `body`.
///
/// Metadata (`meta`, `link> canonical`, `og:url`, `dns-prefetch`) and relative
/// links are ignored; those routinely embed the request Host without security
/// impact.
pub fn actionable_reflection(body: &str, marker: &str) -> Option<Actionable> {
    for (idx, _) in body.match_indices(marker) {
        if let Context::Attribute {
            tag,
            name,
            value_prefix,
            ..
        } = context_at(body, idx)
        {
            if tag == "meta" || tag == "link" {
                continue;
            }
            let value = value_prefix.trim_start().to_ascii_lowercase();
            if name == "formaction" || (tag == "form" && name == "action") {
                return Some(Actionable::FormAction { tag });
            }
            let absolute = value.starts_with("http://")
                || value.starts_with("https://")
                || value.starts_with("//");
            if absolute && matches!(name.as_str(), "href" | "src" | "xlink:href") {
                return Some(Actionable::AbsoluteUrl {
                    tag,
                    attribute: name,
                });
            }
        }
    }
    None
}

/// Rounds `index` down to the nearest UTF-8 character boundary.
pub fn floor_boundary(body: &str, index: usize) -> usize {
    let mut i = index.min(body.len());
    while i > 0 && !body.is_char_boundary(i) {
        i -= 1;
    }
    i
}

/// Rounds `index` up to the nearest UTF-8 character boundary.
pub fn ceil_boundary(body: &str, index: usize) -> usize {
    let mut i = index.min(body.len());
    while i < body.len() && !body.is_char_boundary(i) {
        i += 1;
    }
    i
}

fn find_ascii_ci(haystack: &str, needle_lower: &str) -> Option<usize> {
    let h = haystack.as_bytes();
    let needle = needle_lower.as_bytes();
    if needle.is_empty() || h.len() < needle.len() {
        return None;
    }
    h.windows(needle.len())
        .position(|w| w.eq_ignore_ascii_case(needle))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ctx_before(body: &str, marker: &str) -> Context {
        let idx = body.find(marker).expect("marker missing");
        context_at(body, idx)
    }

    #[test]
    fn plain_text_reflection() {
        let body = "<html><body><p>search: NEEDLE</p></body></html>";
        assert_eq!(ctx_before(body, "NEEDLE"), Context::Text);
    }

    #[test]
    fn quoted_attribute_value() {
        let body = r#"<input type="text" value="NEEDLE">"#;
        match ctx_before(body, "NEEDLE") {
            Context::Attribute {
                name,
                value_prefix,
                quote,
                ..
            } => {
                assert_eq!(name, "value");
                assert_eq!(value_prefix, "");
                assert_eq!(quote, Some('"'));
            }
            other => panic!("unexpected context: {other:?}"),
        }
    }

    #[test]
    fn url_query_value_has_path_prefix() {
        let body = r#"<a href="/search?q=NEEDLE">go</a>"#;
        match ctx_before(body, "NEEDLE") {
            Context::Attribute {
                tag,
                name,
                value_prefix,
                quote,
            } => {
                assert_eq!(tag, "a");
                assert_eq!(name, "href");
                assert_eq!(value_prefix, "/search?q=");
                assert_eq!(quote, Some('"'));
            }
            other => panic!("unexpected context: {other:?}"),
        }
    }

    #[test]
    fn script_json_detected() {
        let body = r#"<script type="application/ld+json">{"q":"NEEDLE"}</script>"#;
        match ctx_before(body, "NEEDLE") {
            Context::Script { kind, .. } => assert_eq!(kind, ScriptKind::Json),
            other => panic!("unexpected context: {other:?}"),
        }
    }

    #[test]
    fn script_js_detected() {
        let body = r#"<script>var q = "NEEDLE";</script>"#;
        match ctx_before(body, "NEEDLE") {
            Context::Script { kind, text_prefix } => {
                assert_eq!(kind, ScriptKind::JavaScript);
                assert_eq!(text_prefix, "var q = \"");
            }
            other => panic!("unexpected context: {other:?}"),
        }
    }

    #[test]
    fn comment_and_textarea_are_not_executable() {
        assert_eq!(ctx_before("<!-- NEEDLE -->", "NEEDLE"), Context::Comment);
        assert_eq!(
            ctx_before("<textarea>NEEDLE</textarea>", "NEEDLE"),
            Context::Rcdata
        );
    }

    #[test]
    fn unicode_before_marker_is_safe() {
        let body = "<p>案内 NEEDLE</p>";
        assert_eq!(ctx_before(body, "NEEDLE"), Context::Text);
    }

    #[test]
    fn boolean_attribute_reflection_is_tag_context() {
        let body = r#"<input disabled NEEDLE>"#;
        assert_eq!(ctx_before(body, "NEEDLE"), Context::Tag);
    }
}

#[cfg(test)]
mod actionable_tests {
    use super::*;

    #[test]
    fn canonical_link_is_not_actionable() {
        let body = r#"<link rel="canonical" href="https://evil.huss.test/password/reset">"#;
        assert_eq!(actionable_reflection(body, "evil.huss.test"), None);
    }

    #[test]
    fn relative_link_is_not_actionable() {
        let body = r#"<a href="/evil.huss.test">x</a>"#;
        assert_eq!(actionable_reflection(body, "evil.huss.test"), None);
    }

    #[test]
    fn absolute_link_is_actionable() {
        let body = r#"<a href="https://evil.huss.test/reset">x</a>"#;
        assert!(matches!(
            actionable_reflection(body, "evil.huss.test"),
            Some(Actionable::AbsoluteUrl { .. })
        ));
    }

    #[test]
    fn form_action_is_actionable() {
        let body = r#"<form action="https://evil.huss.test/reset" method="post">"#;
        assert!(matches!(
            actionable_reflection(body, "evil.huss.test"),
            Some(Actionable::FormAction { .. })
        ));
    }
}
