# huss

Fast web penetration testing toolkit for bug bounty hunters. Single binary, modular, built in Rust.

## Install

```bash
# From source
cargo install --path .

# Or
make install
```

## Usage

```
huss [OPTIONS] <COMMAND>
```

### Subdomains

Passive subdomain enumeration from multiple sources (crt.sh, hackertarget, alienvault, urlscan).

```bash
huss subs -d target.com
huss subs -d target.com -o subs.txt
huss subs -d target.com --format json -o subs.json
```

### HTTP Probe

Probe hosts for live HTTP services. Detects status, title, server, technologies.

```bash
huss probe -l hosts.txt
huss probe -t target.com
cat hosts.txt | huss probe
```

### Subdomain Takeover

Check subdomains for takeover vulnerabilities. Detects dangling CNAMEs for 20+ services (S3, Heroku, GitHub Pages, Azure, Netlify, Vercel, etc).

```bash
huss takeover -l subdomains.txt
huss takeover -d sub.target.com
huss subs -d target.com -s | huss takeover -l -
```

### Crawl

Spider a target. Extracts URLs, forms, parameters, JS files, and API endpoints.

```bash
huss crawl -u https://target.com
huss crawl -u https://target.com -d 5
```

### Scan

Scan URLs for vulnerabilities across 13 modules.

```bash
huss scan -u "https://target.com/page?id=1"
huss scan -l urls.txt -t 20
cat urls.txt | huss scan -u -
```

### Fuzz

Directory and file discovery with built-in or custom wordlist.

```bash
huss fuzz -u https://target.com
huss fuzz -u https://target.com -w /path/to/wordlist.txt
huss fuzz -u https://target.com -e php,asp,jsp,bak
```

### Auto

Full pipeline: subdomain enumeration → takeover check → HTTP probe → crawl → vulnerability scan.

```bash
huss auto -d target.com
huss auto -d target.com --depth 3 -t 20 -o report.json --format json
```

### Bounty (HackerOne)

Pull HackerOne scopes and run the recon → probe → takeover → crawl → scan pipeline. Live scanning is scope-gated in the HTTP client: requests, redirect hops, crawler links, form actions, and scanner payloads that fall outside the program's eligible web scope are refused. Target HTTP traffic also has a hard request budget and runtime cap.

```bash
# Scope plan only: talks to HackerOne, never sends traffic to program targets
huss bounty -p shopify --plan-only --plan-out shopify-plan.json

# Plan every bounty program without touching targets
huss bounty -p all --plan-only --plan-out plan.json

# One program, live scan with explicit budget (safe scanners by default)
huss bounty -p shopify --out results/ --max-requests 2000 --max-runtime 900

# Opt into non-destructive read-only payload scanners, or every scanner
huss bounty -p shopify --profile standard --out results/
huss bounty -p shopify --profile intrusive --out results/

# Scope-only: no subdomain enumeration, probe the exact in-scope URLs
huss bounty -p shopify --no-subs --out results/
```

`--out` is a directory: each program gets `<handle>.jsonl` plus a
`<handle>.jsonl.done` marker when it completes. Re-running skips completed
programs and appends to partial files without duplicating findings. Every
finding carries the program handle in `extra.program`.

Live `-p all` is intentionally refused. Bulk mode still needs one aggregate
budget across programs; use `-p all --plan-only` to review all programs first,
then run programs individually.

Bounty-specific safety flags:

| Flag | Description |
|------|-------------|
| `--plan-only` | Fetch and classify scopes; never create a target client |
| `--plan-out` | Path for the JSON scope plan (default: `plan.json`) |
| `--max-requests` | Hard cap on target requests for the program (default: 2000, 0 = unlimited) |
| `--max-requests-per-host` | Hard cap per target host (default: 500, 0 = unlimited) |
| `--max-runtime` | Abort the live pipeline after N seconds (default: 900, 0 = no limit) |
| `--profile` | Scanner policy: `safe` (passive only, bounty default), `standard` (read-only payload scanners), `intrusive` (all scanners) |

### Report

Generate bug bounty reports from scan results. Outputs markdown or JSON with CVSS 3.1 scores, CWE mapping, impact analysis, PoC, and remediation.

```bash
huss report -i findings.json -o report.md
huss report -i findings.json --format json -o report.json
cat findings.json | huss report -i -
```

## Global Options

| Flag | Description |
|------|-------------|
| `-t, --threads` | Concurrent threads (default: 10) |
| `--timeout` | Request timeout in seconds (default: 10) |
| `--rate-limit` | Per-host request rate limit in requests/second (default: 5, 0 disables) |
| `--proxy` | HTTP proxy, e.g. `http://127.0.0.1:8080` |
| `--user-agent` | Custom User-Agent |
| `-H, --header` | Custom header (`key:value`), repeatable |
| `-L, --follow-redirects` | Follow HTTP redirects |
| `--insecure` | Disable TLS certificate verification (off by default; avoid for target scans) |
| `-o, --output` | Output file |
| `--format` | Output format: `text`, `json`, `jsonl` |
| `-s, --silent` | Suppress informational output |
| `--no-color` | Disable colored output |
| `--min-severity` | Minimum severity: `critical`, `high`, `medium`, `low`, `info` |
| `-b, --bounty` | Bounty mode — only high+ severity (shortcut for `--min-severity high`) |
| `--profile` | Scanner policy: `safe`, `standard`, or `intrusive` (manual scans default to `intrusive`; bounty defaults to `safe`) |

## Scan Modules

| Module | Checks |
|--------|--------|
| **XSS** | Reflected XSS via parameter reflection probes |
| **SSTI** | Server-side template injection — Jinja2, Twig, Freemarker, ERB, Smarty, Velocity, Handlebars, Spring EL + RCE confirmation |
| **SQLi** | Error-based, boolean-based blind |
| **Command Injection** | Output-based + time-based blind (Linux/Windows) |
| **SSRF** | Internal service access, AWS/GCP metadata |
| **LFI** | Path traversal, PHP wrappers, double encoding |
| **Open Redirect** | Header-based, meta refresh, JS redirect |
| **CRLF** | Header injection, cookie injection, response splitting |
| **CORS** | Origin reflection, wildcard, credentials leak |
| **Host Header** | Host injection, password reset poisoning, X-Forwarded-Host, access bypass via IP spoofing headers |
| **Prototype Pollution** | `__proto__` / `constructor.prototype` via query params, DOM sink detection |
| **Secrets** | Hardcoded credentials, API keys, tokens, private keys, DB URIs (40+ patterns) |
| **Headers** | Missing security headers, info disclosure, insecure cookies |

### Recon Modules

| Module | Checks |
|--------|--------|
| **Subdomain Enum** | crt.sh, hackertarget, alienvault, urlscan |
| **HTTP Probe** | Live detection, title, server, tech fingerprint (15+ frameworks) |
| **Subdomain Takeover** | Dangling CNAME detection for 20+ services (S3, Heroku, GitHub Pages, Azure, CloudFront, Netlify, Vercel, Firebase, Fastly, Shopify, etc) |

## Proxy Through Burp

```bash
huss scan -u "https://target.com/page?id=1" --proxy http://127.0.0.1:8080
```

## Pipeline Examples

```bash
# Full recon → scan
huss auto -d target.com -o report.json --format json

# Subs → probe → scan
huss subs -d target.com -s | huss probe -s | huss scan -u - -o findings.json --format json

# Subs → takeover check
huss subs -d target.com -s | huss takeover -l -

# Fuzz then scan discovered paths
huss fuzz -u https://target.com -s --format jsonl -o paths.jsonl
```

## Architecture

```
src/
├── main.rs              # CLI entry, subcommand dispatch
├── client.rs            # HTTP client (reqwest, TLS, proxy, cookies)
├── output/mod.rs        # Finding output (text, JSON, JSONL)
├── recon/
│   ├── subdomain.rs     # Passive subdomain enumeration
│   ├── httpprobe.rs     # HTTP probing + tech detection
│   └── takeover.rs      # Subdomain takeover detection
├── crawl/mod.rs         # Web crawler (forms, params, JS, endpoints)
├── scan/
│   ├── xss.rs           # Reflected XSS scanner
│   ├── ssti.rs          # Template injection (multi-engine + RCE)
│   ├── sqli.rs          # SQL injection scanner
│   ├── cmdi.rs          # OS command injection scanner
│   ├── ssrf.rs          # SSRF scanner
│   ├── lfi.rs           # LFI / path traversal scanner
│   ├── openredirect.rs  # Open redirect scanner
│   ├── crlf.rs          # CRLF injection scanner
│   ├── cors.rs          # CORS misconfiguration scanner
│   ├── hostheader.rs    # Host header injection + access bypass
│   ├── prototype.rs     # Prototype pollution scanner
│   ├── secrets.rs       # Hardcoded secrets/credentials scanner
│   └── headers.rs       # Security header analysis
├── report/
│   ├── mod.rs           # Bug bounty report generator
│   └── templates.rs     # Vuln templates (CWE, CVSS, remediation)
└── fuzz/mod.rs          # Directory / file fuzzer
```

Adding a new scanner: implement the `Scanner` trait in `src/scan/`, register it in `src/scan/mod.rs`.

## License

MIT
