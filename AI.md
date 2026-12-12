# huss — AI Agent Integration Guide

You are an AI agent using `huss`, a web penetration testing CLI for authorized bug bounty programs. This document teaches you how to use the tool effectively within context window constraints.

## Quick Reference

```
huss [--ai] [--proxy URL] [-t THREADS] [--timeout SECS] [--rate-limit RPS] <COMMAND>
```

**Always use `--ai` flag.** It outputs compact JSON to stdout with no banners, colors, progress bars, or noise. Findings are deduplicated, sorted by severity, and info-level findings are filtered out.

## Commands

### 1. Subdomain Enumeration

```bash
huss --ai subs -d target.com
```

**Output:**
```json
{"total":42,"domains":["sub1.target.com","sub2.target.com",...]}
```

### 2. HTTP Probing

```bash
huss --ai probe -l hosts.txt
# or pipe from subs
huss subs -d target.com -s | huss --ai probe
```

**Output:**
```json
{"total":15,"hosts":[{"url":"https://sub.target.com","status":200,"title":"Dashboard","tech":["React","Cloudflare"]},...]}
```

### 3. Subdomain Takeover

```bash
huss --ai takeover -l subdomains.txt
```

Checks CNAME records against 20+ service fingerprints (S3, Heroku, GitHub Pages, Azure, Netlify, Vercel, Firebase, etc).

### 4. Crawling

```bash
huss --ai crawl -u https://target.com -d 3
```

**Output:**
```json
{"urls":150,"forms":5,"js_files":23,"endpoints":8,"parameterized_urls":["https://target.com/search?q=test",...],"form_targets":[{"action":"/login","method":"POST","params":["username","password"]}],"api_endpoints":["/api/users","/api/data"]}
```

**Key for you:** `parameterized_urls` are your scan targets. `form_targets` tell you POST endpoints with parameter names. `api_endpoints` are extracted from inline JS.

### 5. Vulnerability Scanning

```bash
huss --ai scan -u "https://target.com/page?id=1"
huss --ai scan -l urls.txt
```

**Output:**
```json
{"total":7,"severity":{"critical":1,"high":2,"medium":3,"low":1},"types":{"ssti":1,"sqli-error":2,"cors-misconfiguration":3,"crlf-injection":1},"findings":[{"s":"C","t":"ssti","u":"https://target.com/page?id={{7*7}}","p":"id","v":"{{7*7}}","e":"Template engine: jinja2 — evaluated to '49'"},{"s":"H","t":"sqli-error","u":"...","p":"id","v":"'","e":"SQL error signature: SQL syntax"},...]}
```

**Fields:** `s`=severity (C/H/M/L), `t`=type, `u`=url, `p`=parameter, `v`=payload used, `e`=evidence.

### 6. Directory Fuzzing

```bash
huss --ai fuzz -u https://target.com
huss --ai fuzz -u https://target.com -w /path/to/wordlist.txt -e php,bak,sql
```

### 7. Full Auto Pipeline

```bash
huss --ai auto -d target.com
```

Runs: subdomain enum → takeover check → HTTP probe → crawl → vuln scan. Single JSON output at the end with all findings.

### 8. Bug Bounty Report Generation

```bash
huss report -i findings.json -o report.md
huss report -i findings.json --format json -o report.json
# Pipe from AI scan output
huss --ai scan -l urls.txt | huss report -i - -o report.md
```

**Output (JSON):**
```json
{"summary":{"target":"target.com","total_findings":5,"critical":1,"high":2,"medium":2},"findings":[{"title":"SSTI (Remote Code Execution)","severity":"Critical","cvss_vector":"CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:H","cvss_score":10.0,"cwe_id":"CWE-1336","url":"...","description":"...","impact":"...","steps_to_reproduce":["..."],"proof_of_concept":"...","remediation":"..."}]}
```

**Key for you:** Feed scan JSON output directly into `report` to get structured bounty reports with CVSS scores, CWE mapping, impact, PoC (curl commands), and remediation — ready to submit.

## Scan Modules (13 total)

| Type in output | What it finds | Bounty value |
|----------------|--------------|-------------|
| `ssti` / `ssti-rce` | Server-side template injection + RCE | Critical |
| `command-injection` / `command-injection-blind` | OS command injection | Critical |
| `subdomain-takeover` | Dangling CNAME takeover | Critical |
| `sqli-error` / `sqli-boolean` | SQL injection | High-Critical |
| `ssrf` | Server-side request forgery | High-Critical |
| `lfi` | Local file inclusion / path traversal | High-Critical |
| `xss-reflected` | Reflected cross-site scripting | Medium-High |
| `open-redirect` | Open URL redirect | Medium |
| `crlf-injection` / `crlf-cookie-injection` | HTTP response splitting | Medium-High |
| `host-header-injection` / `access-bypass` | Host header poisoning, ACL bypass | High |
| `cors-misconfiguration` | CORS origin reflection + credentials | Medium-High |
| `prototype-pollution` / `prototype-pollution-dom` | JS prototype pollution | High |
| `hardcoded-secret` | API keys, tokens, credentials, DB URIs, private keys (40+ patterns) | High-Medium |
| `missing-header` / `insecure-cookie` / `info-disclosure` | Security header issues | Low-Info |

## Recommended AI Workflow

### Step 1: Recon
```bash
huss --ai subs -d target.com -o subs.json
```
Parse `domains` array from output.

### Step 2: Identify live hosts
```bash
huss --ai probe -l subs.txt
```
Focus on hosts with status 200. Note technologies for targeted scanning.

### Step 3: Check quick wins
```bash
huss --ai takeover -l subs.txt
```
Subdomain takeover = instant critical finding.

### Step 4: Crawl live targets
```bash
huss --ai crawl -u https://target.com -d 3
```
Extract `parameterized_urls` — these are your scan targets.

### Step 5: Scan for vulnerabilities
```bash
huss --ai scan -l parameterized_urls.txt
```
Parse the findings JSON. Focus on severity C and H first.

### Step 6: Generate bounty report
```bash
huss report -i report.json -o bounty_report.md
```
Parse the markdown. Each finding has CVSS score, CWE, PoC, impact, and remediation — ready to submit to the bounty program.

### Step 7: Or just run everything
```bash
huss --ai auto -d target.com -o report.json
```

## Interpreting Results

The `--ai` output is a single JSON object with:

- `total` — total raw findings (before dedup)
- `severity` — count by severity level
- `types` — count by finding type
- `findings` — deduplicated findings array, sorted critical-first, info filtered out

Each finding:
- `s` — severity: `C`ritical, `H`igh, `M`edium, `L`ow
- `t` — finding type (matches table above)
- `u` — the URL that triggered the finding (includes payload in query)
- `p` — vulnerable parameter name (if applicable)
- `v` — payload that was used
- `e` — evidence (what proved the vulnerability exists)

## Decision Rules for AI

1. **Critical findings (C):** Always report immediately. These are SSTI-RCE, command injection, subdomain takeover, SSRF to cloud metadata.
2. **High findings (H):** Report with evidence. SQLi, XSS, LFI, host header injection, CORS with credentials.
3. **Medium findings (M):** Report if confirmed. Open redirect, CORS wildcard, CRLF.
4. **Low findings (L):** Batch report. Missing headers, cookie flags.
5. **Duplicates:** The `--ai` output is already deduplicated by (type, url, parameter).
6. **False positives:** Check the `e` (evidence) field. If evidence is a known error string from the target's normal behavior, it's likely a false positive.

## Flags Cheat Sheet

| Flag | Use when |
|------|----------|
| `--ai` | Always. Compact JSON output. |
| `-b` / `--bounty` | High+ severity only — skip noise, focus on payouts |
| `--min-severity high` | Same as `-b`, or use `medium`, `critical` |
| `--proxy http://127.0.0.1:8080` | Route through Burp for manual verification |
| `-t 20` | Increase threads for large targets |
| `--timeout 15` | Slow targets |
| `--rate-limit 2` | Polite scanning; avoids 429s and WAF bans (default 5 rps/host) |
| `-o report.json` | Save to file |
| `-L` | Follow redirects (useful for probe/crawl) |
| `-H "Authorization: Bearer TOKEN"` | Authenticated scanning |
| `-H "Cookie: session=abc"` | Session-based auth |

## Context Window Tips

- `--ai` mode filters out info-level findings and deduplicates — output is typically 10-50x smaller than normal mode
- For large targets, run commands separately instead of `auto` to process results incrementally
- Pipe `subs` output directly: `huss subs -d target.com -s` outputs one domain per line, suitable for piping
- Use `-o file.json` to save and read only what you need
