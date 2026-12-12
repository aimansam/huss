use colored::Colorize;
use serde::Serialize;
use std::collections::{HashMap, HashSet};
use std::fs::{File, OpenOptions};
use std::io::Write;
use std::sync::Mutex;

#[derive(Debug, Clone, Serialize, serde::Deserialize)]
pub struct Finding {
    #[serde(rename = "type")]
    pub finding_type: String,
    pub severity: Severity,
    pub url: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub method: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub parameter: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub payload: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub evidence: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub status_code: Option<u16>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub extra: Option<HashMap<String, String>>,
}

#[derive(Debug, Clone, Serialize, serde::Deserialize, PartialEq, Eq, PartialOrd, Ord)]
#[serde(rename_all = "lowercase")]
pub enum Severity {
    Critical,
    High,
    Medium,
    Low,
    Info,
}

impl Severity {
    pub fn from_str(s: &str) -> Option<Self> {
        match s.to_lowercase().as_str() {
            "critical" | "crit" | "c" => Some(Severity::Critical),
            "high" | "h" => Some(Severity::High),
            "medium" | "med" | "m" => Some(Severity::Medium),
            "low" | "l" => Some(Severity::Low),
            "info" | "i" => Some(Severity::Info),
            _ => None,
        }
    }
}

impl std::fmt::Display for Severity {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Severity::Critical => write!(f, "critical"),
            Severity::High => write!(f, "high"),
            Severity::Medium => write!(f, "medium"),
            Severity::Low => write!(f, "low"),
            Severity::Info => write!(f, "info"),
        }
    }
}

pub struct OutputWriter {
    file: Mutex<Option<File>>,
    format: String,
    no_color: bool,
    ai_mode: bool,
    min_severity: Option<Severity>,
    findings: Mutex<Vec<Finding>>,
    seen: Mutex<HashSet<String>>,
    program: Mutex<Option<String>>,
}

impl OutputWriter {
    pub fn new(
        path: Option<&str>,
        format: &str,
        no_color: bool,
        ai_mode: bool,
        min_severity: Option<Severity>,
    ) -> anyhow::Result<Self> {
        Self::create(path, format, no_color, ai_mode, min_severity, false)
    }

    /// Resumable variant: appends to an existing JSONL file and preloads the
    /// dedup set so re-running a program does not duplicate findings.
    pub fn resume(
        path: Option<&str>,
        format: &str,
        no_color: bool,
        ai_mode: bool,
        min_severity: Option<Severity>,
    ) -> anyhow::Result<Self> {
        Self::create(path, format, no_color, ai_mode, min_severity, true)
    }

    fn create(
        path: Option<&str>,
        format: &str,
        no_color: bool,
        ai_mode: bool,
        min_severity: Option<Severity>,
        append: bool,
    ) -> anyhow::Result<Self> {
        let mut seen = HashSet::new();
        let mut findings = Vec::new();

        let file = if let Some(p) = path {
            let exists = std::path::Path::new(p).exists();
            if append && exists {
                if let Ok(content) = std::fs::read_to_string(p) {
                    for line in content.lines() {
                        if let Ok(f) = serde_json::from_str::<Finding>(line) {
                            seen.insert(Self::dedup_key(&f));
                            findings.push(f);
                        }
                    }
                }
                Some(OpenOptions::new().create(true).append(true).open(p)?)
            } else {
                Some(File::create(p)?)
            }
        } else {
            None
        };

        Ok(Self {
            file: Mutex::new(file),
            format: format.to_string(),
            no_color: no_color || ai_mode,
            ai_mode,
            min_severity,
            findings: Mutex::new(findings),
            seen: Mutex::new(seen),
            program: Mutex::new(None),
        })
    }

    pub fn is_ai(&self) -> bool {
        self.ai_mode
    }

    /// Tags every subsequent finding with the program handle.
    pub fn set_program(&self, program: Option<String>) {
        if let Ok(mut p) = self.program.lock() {
            *p = program;
        }
    }

    fn dedup_key(f: &Finding) -> String {
        let parsed = url::Url::parse(&f.url).ok();
        let host = parsed
            .as_ref()
            .and_then(|u| u.host_str().map(|h| h.to_string()))
            .unwrap_or_default();
        let path = parsed.as_ref().map(|u| u.path()).unwrap_or("");
        format!(
            "{}|{}|{}|{}|{}",
            f.finding_type,
            host,
            path,
            f.parameter.as_deref().unwrap_or(""),
            f.payload.as_deref().unwrap_or("")
        )
    }

    pub fn write(&self, mut f: Finding) {
        if let Some(ref min) = self.min_severity {
            if f.severity > *min {
                return;
            }
        }

        if let Ok(p) = self.program.lock() {
            if let Some(program) = p.as_ref() {
                f.extra
                    .get_or_insert_with(HashMap::new)
                    .insert("program".to_string(), program.clone());
            }
        }

        let key = Self::dedup_key(&f);
        if let Ok(mut seen) = self.seen.lock() {
            if !seen.insert(key) {
                return;
            }
        }

        if !self.ai_mode {
            let line = self.format_finding(&f);
            println!("{line}");
        }

        if let Ok(mut file) = self.file.lock() {
            if let Some(ref mut file) = *file {
                match self.format.as_str() {
                    "json" | "jsonl" => {
                        if let Ok(data) = serde_json::to_string(&f) {
                            let _ = writeln!(file, "{data}");
                        }
                    }
                    _ => {
                        let _ = writeln!(file, "[{}] [{}] {}", f.severity, f.finding_type, f.url);
                    }
                }
            }
        }

        if let Ok(mut findings) = self.findings.lock() {
            findings.push(f);
        }
    }

    pub fn info(&self, msg: &str) {
        if self.ai_mode {
            return;
        }
        if self.no_color {
            eprintln!("[*] {msg}");
        } else {
            eprintln!("{} {msg}", "[*]".cyan());
        }
    }

    pub fn success(&self, msg: &str) {
        if self.ai_mode {
            return;
        }
        if self.no_color {
            eprintln!("[+] {msg}");
        } else {
            eprintln!("{} {msg}", "[+]".green());
        }
    }

    pub fn warn(&self, msg: &str) {
        if self.ai_mode {
            return;
        }
        if self.no_color {
            eprintln!("[!] {msg}");
        } else {
            eprintln!("{} {msg}", "[!]".yellow());
        }
    }

    pub fn error(&self, msg: &str) {
        if self.ai_mode {
            return;
        }
        if self.no_color {
            eprintln!("[-] {msg}");
        } else {
            eprintln!("{} {msg}", "[-]".red());
        }
    }

    fn format_finding(&self, f: &Finding) -> String {
        if self.no_color {
            let mut line = format!("[{}] [{}] {}", f.severity, f.finding_type, f.url);
            if let Some(ref p) = f.parameter {
                line.push_str(&format!(" [param: {p}]"));
            }
            if let Some(ref p) = f.payload {
                line.push_str(&format!(" [payload: {p}]"));
            }
            return line;
        }

        let sev = match f.severity {
            Severity::Critical => format!("[{}]", "critical".red().bold()),
            Severity::High => format!("[{}]", "high".red()),
            Severity::Medium => format!("[{}]", "medium".yellow()),
            Severity::Low => format!("[{}]", "low".blue()),
            Severity::Info => format!("[{}]", "info".cyan()),
        };

        let typ = format!("[{}]", f.finding_type.purple());
        let mut line = format!("{sev} {typ} {}", f.url);

        if let Some(ref p) = f.parameter {
            line.push_str(&format!(" {}", format!("[param: {p}]").yellow()));
        }
        if let Some(ref p) = f.payload {
            line.push_str(&format!(" {}", format!("[payload: {p}]").cyan()));
        }
        if let Some(ref e) = f.evidence {
            line.push_str(&format!(" {}", format!("[evidence: {e}]").green()));
        }

        line
    }

    pub fn emit_ai_report(&self) {
        if !self.ai_mode {
            return;
        }

        let findings = self.findings.lock().unwrap();

        let mut severity_counts: HashMap<String, usize> = HashMap::new();
        let mut type_counts: HashMap<String, usize> = HashMap::new();

        for f in findings.iter() {
            *severity_counts
                .entry(f.severity.to_string())
                .or_insert(0) += 1;
            *type_counts.entry(f.finding_type.clone()).or_insert(0) += 1;
        }

        // Build compact findings — deduplicate by (type, url, param), keep first
        let mut seen = std::collections::HashSet::new();
        let mut deduped: Vec<&Finding> = Vec::new();
        for f in findings.iter() {
            let key = format!(
                "{}|{}|{}",
                f.finding_type,
                f.url,
                f.parameter.as_deref().unwrap_or("")
            );
            if seen.insert(key) {
                deduped.push(f);
            }
        }

        // Sort by severity (critical first)
        deduped.sort_by(|a, b| a.severity.cmp(&b.severity));

        // Build compact AI output
        #[derive(Serialize)]
        struct AiReport<'a> {
            total: usize,
            severity: HashMap<String, usize>,
            types: HashMap<String, usize>,
            findings: Vec<AiFinding<'a>>,
        }

        #[derive(Serialize)]
        struct AiFinding<'a> {
            #[serde(rename = "s")]
            severity: &'a str,
            #[serde(rename = "t")]
            finding_type: &'a str,
            #[serde(rename = "u")]
            url: &'a str,
            #[serde(rename = "p", skip_serializing_if = "Option::is_none")]
            parameter: Option<&'a str>,
            #[serde(rename = "v", skip_serializing_if = "Option::is_none")]
            payload: Option<&'a str>,
            #[serde(rename = "e", skip_serializing_if = "Option::is_none")]
            evidence: Option<&'a str>,
        }

        let ai_findings: Vec<AiFinding> = deduped
            .iter()
            .filter(|f| f.severity != Severity::Info)
            .map(|f| AiFinding {
                severity: match f.severity {
                    Severity::Critical => "C",
                    Severity::High => "H",
                    Severity::Medium => "M",
                    Severity::Low => "L",
                    Severity::Info => "I",
                },
                finding_type: &f.finding_type,
                url: &f.url,
                parameter: f.parameter.as_deref(),
                payload: f.payload.as_deref(),
                evidence: f.evidence.as_deref(),
            })
            .collect();

        let report = AiReport {
            total: findings.len(),
            severity: severity_counts,
            types: type_counts,
            findings: ai_findings,
        };

        println!("{}", serde_json::to_string(&report).unwrap_or_default());

        // Also write to file if specified
        if let Ok(mut file) = self.file.lock() {
            if let Some(ref mut f) = *file {
                let _ = f.write_all(
                    serde_json::to_string_pretty(&report)
                        .unwrap_or_default()
                        .as_bytes(),
                );
            }
        }
    }

    pub fn close(&self) -> anyhow::Result<()> {
        if self.ai_mode {
            self.emit_ai_report();
            return Ok(());
        }

        if self.format == "json" {
            if let Ok(findings) = self.findings.lock() {
                if let Ok(mut file) = self.file.lock() {
                    if let Some(ref mut f) = *file {
                        let data = serde_json::to_string_pretty(&*findings)?;
                        f.set_len(0)?;
                        use std::io::Seek;
                        f.seek(std::io::SeekFrom::Start(0))?;
                        f.write_all(data.as_bytes())?;
                    }
                }
            }
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn finding(url: &str, param: &str) -> Finding {
        Finding {
            finding_type: "xss-reflected".to_string(),
            severity: Severity::High,
            url: url.to_string(),
            method: Some("GET".to_string()),
            parameter: Some(param.to_string()),
            payload: Some("javascript:alert(1)".to_string()),
            evidence: None,
            status_code: Some(200),
            extra: None,
        }
    }

    #[test]
    fn dedup_key_separates_paths_and_params() {
        let a = OutputWriter::dedup_key(&finding("https://x.test/a?q=1", "q"));
        let b = OutputWriter::dedup_key(&finding("https://x.test/a?q=2", "q"));
        let c = OutputWriter::dedup_key(&finding("https://x.test/b?q=1", "q"));
        assert_eq!(a, b, "same endpoint and parameter should dedupe");
        assert_ne!(a, c, "different paths must not dedupe");
    }

    #[test]
    fn resume_appends_without_duplicates_and_tags_program() {
        let path = std::env::temp_dir().join(format!("huss_resume_{}.jsonl", std::process::id()));
        let _ = std::fs::remove_file(&path);
        let path_str = path.to_str().unwrap();

        {
            let w = OutputWriter::resume(Some(path_str), "jsonl", true, true, None).unwrap();
            w.set_program(Some("demo".to_string()));
            w.write(finding("https://x.test/a?q=1", "q"));
            w.write(finding("https://x.test/a?q=1", "q"));
        }
        let first = std::fs::read_to_string(&path).unwrap();
        assert_eq!(first.lines().count(), 1, "duplicate write must be suppressed");
        assert!(first.contains("\"program\":\"demo\""));

        {
            let w = OutputWriter::resume(Some(path_str), "jsonl", true, true, None).unwrap();
            w.write(finding("https://x.test/a?q=1", "q"));
            w.write(finding("https://x.test/a?q=1", "r"));
        }
        let second = std::fs::read_to_string(&path).unwrap();
        assert_eq!(second.lines().count(), 2, "resume must skip preloaded finding only");

        let _ = std::fs::remove_file(&path);
    }
}
