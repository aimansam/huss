use colored::Colorize;
use serde::Serialize;
use std::fs::File;
use std::io::Write;
use std::sync::Mutex;

#[derive(Debug, Clone, Serialize)]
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
    pub extra: Option<std::collections::HashMap<String, String>>,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum Severity {
    Critical,
    High,
    Medium,
    Low,
    Info,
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
    findings: Mutex<Vec<Finding>>,
}

impl OutputWriter {
    pub fn new(path: Option<&str>, format: &str, no_color: bool) -> anyhow::Result<Self> {
        let file = if let Some(p) = path {
            Some(File::create(p)?)
        } else {
            None
        };

        Ok(Self {
            file: Mutex::new(file),
            format: format.to_string(),
            no_color,
            findings: Mutex::new(Vec::new()),
        })
    }

    pub fn write(&self, f: Finding) {
        let line = self.format_finding(&f);
        println!("{line}");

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
        if self.no_color {
            println!("[*] {msg}");
        } else {
            println!("{} {msg}", "[*]".cyan());
        }
    }

    pub fn success(&self, msg: &str) {
        if self.no_color {
            println!("[+] {msg}");
        } else {
            println!("{} {msg}", "[+]".green());
        }
    }

    pub fn warn(&self, msg: &str) {
        if self.no_color {
            eprintln!("[!] {msg}");
        } else {
            eprintln!("{} {msg}", "[!]".yellow());
        }
    }

    pub fn error(&self, msg: &str) {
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

    pub fn close(&self) -> anyhow::Result<()> {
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
