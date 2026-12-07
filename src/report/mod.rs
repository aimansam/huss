mod templates;

use serde::{Deserialize, Serialize};
use templates::VulnTemplate;

use crate::output::{Finding, Severity};

#[derive(Debug, Serialize)]
pub struct BountyReport {
    pub findings: Vec<ReportFinding>,
    pub summary: ReportSummary,
}

#[derive(Debug, Serialize)]
pub struct ReportSummary {
    pub target: String,
    pub total_findings: usize,
    pub critical: usize,
    pub high: usize,
    pub medium: usize,
    pub low: usize,
}

#[derive(Debug, Serialize)]
pub struct ReportFinding {
    pub title: String,
    pub severity: String,
    pub cvss: String,
    pub cvss_score: f32,
    pub cwe: String,
    pub cwe_id: String,
    pub url: String,
    pub parameter: Option<String>,
    pub description: String,
    pub impact: String,
    pub steps_to_reproduce: Vec<String>,
    pub proof_of_concept: String,
    pub remediation: String,
    pub references: Vec<String>,
}

pub struct ReportGenerator {
    target: String,
}

impl ReportGenerator {
    pub fn new(target: &str) -> Self {
        Self {
            target: target.to_string(),
        }
    }

    pub fn generate(&self, findings: &[Finding]) -> BountyReport {
        let mut report_findings = Vec::new();
        let mut seen = std::collections::HashSet::new();

        for f in findings {
            if matches!(f.severity, Severity::Info) {
                continue;
            }

            let key = format!(
                "{}|{}|{}",
                f.finding_type,
                f.url,
                f.parameter.as_deref().unwrap_or("")
            );
            if !seen.insert(key) {
                continue;
            }

            if let Some(template) = VulnTemplate::for_type(&f.finding_type) {
                report_findings.push(self.build_finding(f, &template));
            }
        }

        report_findings.sort_by(|a, b| {
            b.cvss_score
                .partial_cmp(&a.cvss_score)
                .unwrap_or(std::cmp::Ordering::Equal)
        });

        let summary = ReportSummary {
            target: self.target.clone(),
            total_findings: report_findings.len(),
            critical: report_findings
                .iter()
                .filter(|f| f.severity == "critical")
                .count(),
            high: report_findings
                .iter()
                .filter(|f| f.severity == "high")
                .count(),
            medium: report_findings
                .iter()
                .filter(|f| f.severity == "medium")
                .count(),
            low: report_findings
                .iter()
                .filter(|f| f.severity == "low")
                .count(),
        };

        BountyReport {
            findings: report_findings,
            summary,
        }
    }

    fn build_finding(&self, f: &Finding, template: &VulnTemplate) -> ReportFinding {
        let param_str = f
            .parameter
            .as_deref()
            .map(|p| format!(" via `{p}` parameter"))
            .unwrap_or_default();

        let title = format!(
            "{} on {}{}",
            template.title,
            extract_host(&f.url),
            param_str
        );

        let description = template
            .description
            .replace("{url}", &f.url)
            .replace("{param}", f.parameter.as_deref().unwrap_or("N/A"))
            .replace("{payload}", f.payload.as_deref().unwrap_or("N/A"))
            .replace("{evidence}", f.evidence.as_deref().unwrap_or("N/A"))
            .replace("{target}", &self.target);

        let impact = template
            .impact
            .replace("{target}", &self.target)
            .replace("{param}", f.parameter.as_deref().unwrap_or("the parameter"));

        let mut steps = vec![format!(
            "Navigate to: `{}`",
            f.url.split('?').next().unwrap_or(&f.url)
        )];

        if let Some(ref param) = f.parameter {
            if let Some(ref payload) = f.payload {
                steps.push(format!("Inject the following payload into the `{param}` parameter:"));
                steps.push(format!("```\n{payload}\n```"));
            }
        }

        if let Some(ref method) = f.method {
            steps.push(format!("Send the request using `{method}` method"));
        }

        steps.push("Observe the response for the vulnerability indicator".to_string());

        if let Some(ref evidence) = f.evidence {
            steps.push(format!("Evidence in response: `{evidence}`"));
        }

        let poc = build_poc(f);

        ReportFinding {
            title,
            severity: f.severity.to_string(),
            cvss: template.cvss_vector.to_string(),
            cvss_score: template.cvss_score,
            cwe: template.cwe_name.to_string(),
            cwe_id: template.cwe_id.to_string(),
            url: f.url.clone(),
            parameter: f.parameter.clone(),
            description,
            impact,
            steps_to_reproduce: steps,
            proof_of_concept: poc,
            remediation: template.remediation.to_string(),
            references: template.references.iter().map(|s| s.to_string()).collect(),
        }
    }

    pub fn to_markdown(&self, report: &BountyReport) -> String {
        let mut md = String::new();

        md.push_str(&format!("# Bug Bounty Report — {}\n\n", report.summary.target));
        md.push_str(&format!(
            "**Findings:** {} total — {} critical, {} high, {} medium, {} low\n\n",
            report.summary.total_findings,
            report.summary.critical,
            report.summary.high,
            report.summary.medium,
            report.summary.low
        ));
        md.push_str("---\n\n");

        for (i, f) in report.findings.iter().enumerate() {
            md.push_str(&format!("## {}. {}\n\n", i + 1, f.title));
            md.push_str(&format!(
                "| Field | Value |\n|-------|-------|\n| **Severity** | {} |\n| **CVSS** | {} ({}) |\n| **CWE** | {} ({}) |\n| **URL** | `{}` |\n",
                f.severity.to_uppercase(),
                f.cvss_score,
                f.cvss,
                f.cwe,
                f.cwe_id,
                f.url
            ));
            if let Some(ref p) = f.parameter {
                md.push_str(&format!("| **Parameter** | `{p}` |\n"));
            }
            md.push_str("\n");

            md.push_str("### Description\n\n");
            md.push_str(&f.description);
            md.push_str("\n\n");

            md.push_str("### Impact\n\n");
            md.push_str(&f.impact);
            md.push_str("\n\n");

            md.push_str("### Steps to Reproduce\n\n");
            for (j, step) in f.steps_to_reproduce.iter().enumerate() {
                if step.starts_with("```") {
                    md.push_str(step);
                    md.push('\n');
                } else {
                    md.push_str(&format!("{}. {}\n", j + 1, step));
                }
            }
            md.push('\n');

            md.push_str("### Proof of Concept\n\n");
            md.push_str(&f.proof_of_concept);
            md.push_str("\n\n");

            md.push_str("### Remediation\n\n");
            md.push_str(&f.remediation);
            md.push_str("\n\n");

            if !f.references.is_empty() {
                md.push_str("### References\n\n");
                for r in &f.references {
                    md.push_str(&format!("- {r}\n"));
                }
                md.push('\n');
            }

            md.push_str("---\n\n");
        }

        md
    }
}

fn extract_host(url: &str) -> String {
    url::Url::parse(url)
        .ok()
        .and_then(|u| u.host_str().map(|h| h.to_string()))
        .unwrap_or_else(|| url.to_string())
}

fn build_poc(f: &Finding) -> String {
    let method = f.method.as_deref().unwrap_or("GET");
    let mut poc = format!("```http\n{method} {} HTTP/1.1\n", f.url);
    poc.push_str(&format!(
        "Host: {}\n",
        extract_host(&f.url)
    ));
    poc.push_str("User-Agent: Mozilla/5.0\n");
    poc.push_str("```\n\n");

    poc.push_str(&format!("**curl command:**\n```bash\ncurl -ik '{}'", f.url));
    if method != "GET" {
        poc.push_str(&format!(" -X {method}"));
    }
    poc.push_str("\n```");

    poc
}
