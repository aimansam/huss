use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};

use anyhow::Result;
use futures::stream::{self, StreamExt};
use indicatif::{ProgressBar, ProgressStyle};

use crate::client::HttpClient;
use crate::output::{Finding, OutputWriter, Severity};

pub struct DirFuzzer {
    client: HttpClient,
    output: Arc<OutputWriter>,
    concurrency: usize,
    wordlist: Vec<String>,
    extensions: Vec<String>,
    filter_status: Vec<u16>,
    silent: bool,
}

impl DirFuzzer {
    pub fn new(
        client: HttpClient,
        output: Arc<OutputWriter>,
        concurrency: usize,
        wordlist: Vec<String>,
        extensions: Vec<String>,
        filter_status: Vec<u16>,
        silent: bool,
    ) -> Self {
        Self {
            client,
            output,
            concurrency,
            wordlist,
            extensions,
            filter_status,
            silent,
        }
    }

    pub async fn fuzz(&self, base_url: &str) -> Result<Vec<Finding>> {
        let base = base_url.trim_end_matches('/');
        let found = Arc::new(tokio::sync::Mutex::new(Vec::<Finding>::new()));
        let counter = Arc::new(AtomicUsize::new(0));

        let mut paths: Vec<String> = Vec::new();
        for word in &self.wordlist {
            let word = word.trim();
            if word.is_empty() || word.starts_with('#') {
                continue;
            }
            paths.push(format!("{base}/{word}"));
            for ext in &self.extensions {
                paths.push(format!("{base}/{word}.{ext}"));
            }
        }

        let total = paths.len();
        let pb = if !self.silent {
            let pb = ProgressBar::new(total as u64);
            pb.set_style(
                ProgressStyle::default_bar()
                    .template("[{elapsed_precise}] [{bar:40}] {pos}/{len} ({per_sec}) {msg}")
                    .unwrap()
                    .progress_chars("=> "),
            );
            Some(pb)
        } else {
            None
        };

        let filter = self.filter_status.clone();

        stream::iter(paths)
            .for_each_concurrent(self.concurrency, |url| {
                let client = self.client.clone();
                let found = found.clone();
                let output = self.output.clone();
                let counter = counter.clone();
                let pb = pb.clone();
                let filter = filter.clone();

                async move {
                    counter.fetch_add(1, Ordering::Relaxed);

                    if let Ok(resp) = client.get(&url).await {
                        let status = resp.status().as_u16();
                        let content_length = resp.content_length().unwrap_or(0);

                        if !filter.contains(&status) && status != 404 {
                            let finding = Finding {
                                finding_type: "directory".to_string(),
                                severity: match status {
                                    200 => Severity::Info,
                                    301 | 302 => Severity::Info,
                                    401 | 403 => Severity::Low,
                                    500..=599 => Severity::Medium,
                                    _ => Severity::Info,
                                },
                                url: url.clone(),
                                method: Some("GET".to_string()),
                                parameter: None,
                                payload: None,
                                evidence: Some(format!("Status: {status}, Size: {content_length}")),
                                status_code: Some(status),
                                extra: None,
                            };
                            output.write(finding.clone());
                            found.lock().await.push(finding);
                        }
                    }

                    if let Some(ref pb) = pb {
                        pb.inc(1);
                    }
                }
            })
            .await;

        if let Some(pb) = pb {
            pb.finish_with_message("done");
        }

        let found = Arc::try_unwrap(found)
            .unwrap_or_else(|a| {
                let g = a.blocking_lock();
                tokio::sync::Mutex::new(g.clone())
            });
        Ok(found.into_inner())
    }
}

pub const BUILTIN_WORDLIST: &[&str] = &[
    "admin", "login", "dashboard", "api", "config", "backup",
    "test", "dev", "staging", "debug", "info", "status",
    ".git", ".git/HEAD", ".git/config", ".env", ".htaccess",
    "wp-admin", "wp-login.php", "wp-config.php", "wp-content",
    "robots.txt", "sitemap.xml", "crossdomain.xml", "security.txt",
    ".well-known/security.txt", "server-status", "server-info",
    "phpinfo.php", "info.php", "test.php",
    "console", "actuator", "actuator/health", "actuator/env",
    "swagger", "swagger-ui", "swagger-ui.html", "api-docs",
    "graphql", "graphiql", "playground",
    "elmah.axd", "trace.axd",
    "web.config", "config.json", "config.yml", "config.yaml",
    "package.json", "composer.json", "Gemfile",
    ".DS_Store", "Thumbs.db",
    "backup.zip", "backup.tar.gz", "backup.sql", "db.sql", "dump.sql",
    "admin.php", "administrator", "panel", "cpanel", "phpmyadmin",
    ".svn", ".svn/entries", ".hg", ".bzr",
    "cgi-bin", "cgi-bin/test-cgi",
    "README.md", "CHANGELOG.md", "LICENSE",
    "node_modules", "vendor",
    "uploads", "upload", "files", "images", "assets", "static",
    "tmp", "temp", "cache", "logs", "log",
    "old", "bak", "orig", "copy", "archive",
    "install", "setup", "init",
];
