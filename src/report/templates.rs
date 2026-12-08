pub struct VulnTemplate {
    pub title: &'static str,
    pub cwe_id: &'static str,
    pub cwe_name: &'static str,
    pub cvss_vector: &'static str,
    pub cvss_score: f32,
    pub description: &'static str,
    pub impact: &'static str,
    pub remediation: &'static str,
    pub references: &'static [&'static str],
}

impl VulnTemplate {
    pub fn for_type(finding_type: &str) -> Option<Self> {
        match finding_type {
            "xss-reflected" => Some(Self {
                title: "Reflected Cross-Site Scripting (XSS)",
                cwe_id: "CWE-79",
                cwe_name: "Improper Neutralization of Input During Web Page Generation",
                cvss_vector: "CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:C/C:L/I:L/A:N",
                cvss_score: 6.1,
                description: "A reflected cross-site scripting vulnerability was identified at `{url}`. The `{param}` parameter reflects user input directly into the HTML response without proper sanitization. The payload `{payload}` was rendered unescaped, allowing execution of arbitrary JavaScript in the victim's browser context.",
                impact: "An attacker can craft a malicious URL that, when clicked by an authenticated user of {target}, will execute arbitrary JavaScript in their browser session. This can lead to session hijacking, credential theft, phishing, defacement, or performing actions on behalf of the victim.",
                remediation: "- Encode all user-supplied input before reflecting it in HTML responses using context-appropriate encoding (HTML entity encoding for HTML body, JavaScript encoding for script contexts, URL encoding for URL contexts)\n- Implement a Content Security Policy (CSP) header to mitigate the impact of any XSS\n- Use frameworks that automatically escape output by default",
                references: &[
                    "https://owasp.org/www-community/attacks/xss/",
                    "https://cheatsheetseries.owasp.org/cheatsheets/Cross_Site_Scripting_Prevention_Cheat_Sheet.html",
                ],
            }),

            "ssti" | "ssti-potential" => Some(Self {
                title: "Server-Side Template Injection (SSTI)",
                cwe_id: "CWE-1336",
                cwe_name: "Improper Neutralization of Special Elements Used in a Template Engine",
                cvss_vector: "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
                cvss_score: 9.8,
                description: "A server-side template injection vulnerability was identified at `{url}`. The `{param}` parameter is embedded into a server-side template without sanitization. The payload `{payload}` was evaluated by the template engine. Evidence: {evidence}.",
                impact: "An attacker can inject arbitrary template directives to execute code on the server. This typically leads to full Remote Code Execution (RCE), allowing the attacker to read sensitive files, access databases, pivot to internal networks, and fully compromise the server.",
                remediation: "- Never pass user input directly into template strings\n- Use a sandboxed template environment if dynamic templates are required\n- Use a logic-less template engine where possible\n- Implement strict input validation and allowlisting for any values that must enter templates",
                references: &[
                    "https://portswigger.net/research/server-side-template-injection",
                    "https://owasp.org/www-project-web-security-testing-guide/latest/4-Web_Application_Security_Testing/07-Input_Validation_Testing/18-Testing_for_Server-side_Template_Injection",
                ],
            }),

            "ssti-rce" => Some(Self {
                title: "Server-Side Template Injection with Remote Code Execution",
                cwe_id: "CWE-1336",
                cwe_name: "Improper Neutralization of Special Elements Used in a Template Engine",
                cvss_vector: "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:H",
                cvss_score: 10.0,
                description: "A critical server-side template injection vulnerability with confirmed Remote Code Execution was identified at `{url}`. The `{param}` parameter allows template injection that can access runtime objects capable of executing system commands. Evidence: {evidence}.",
                impact: "Full server compromise. An attacker can execute arbitrary operating system commands, read/write any file on the server, access environment variables and secrets, pivot to internal services, and establish persistent access.",
                remediation: "- Immediately restrict access to the affected endpoint\n- Never embed user input into server-side templates\n- Migrate to a logic-less template engine\n- Implement WAF rules to block template injection patterns as an interim measure",
                references: &[
                    "https://portswigger.net/research/server-side-template-injection",
                    "https://book.hacktricks.wiki/en/pentesting-web/ssti-server-side-template-injection/index.html",
                ],
            }),

            "sqli-error" | "sqli-boolean" => Some(Self {
                title: "SQL Injection",
                cwe_id: "CWE-89",
                cwe_name: "Improper Neutralization of Special Elements used in an SQL Command",
                cvss_vector: "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
                cvss_score: 9.8,
                description: "A SQL injection vulnerability was identified at `{url}`. The `{param}` parameter is vulnerable to SQL injection. The payload `{payload}` caused the application to return a database error or exhibit behavior indicating direct SQL query manipulation. Evidence: {evidence}.",
                impact: "An attacker can read, modify, or delete data in the application database. Depending on the database configuration, this may also allow reading files from the server filesystem, executing operating system commands, or escalating to full server compromise.",
                remediation: "- Use parameterized queries (prepared statements) for all database interactions\n- Apply the principle of least privilege to database accounts\n- Implement input validation as a defense-in-depth measure\n- Use a Web Application Firewall (WAF) as an additional layer",
                references: &[
                    "https://owasp.org/www-community/attacks/SQL_Injection",
                    "https://cheatsheetseries.owasp.org/cheatsheets/SQL_Injection_Prevention_Cheat_Sheet.html",
                ],
            }),

            "command-injection" | "command-injection-blind" => Some(Self {
                title: "OS Command Injection",
                cwe_id: "CWE-78",
                cwe_name: "Improper Neutralization of Special Elements used in an OS Command",
                cvss_vector: "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
                cvss_score: 9.8,
                description: "An OS command injection vulnerability was identified at `{url}`. The `{param}` parameter allows injection of operating system commands. The payload `{payload}` resulted in command execution on the server. Evidence: {evidence}.",
                impact: "Full server compromise. An attacker can execute arbitrary operating system commands with the privileges of the web application, read sensitive files, modify data, install backdoors, pivot to internal networks, and establish persistent access.",
                remediation: "- Avoid calling OS commands directly from application code\n- If OS commands are necessary, use allowlisting for permitted values — never pass user input into command strings\n- Use language-native libraries instead of shell commands\n- Implement strict input validation rejecting special characters (;|`$\\n)",
                references: &[
                    "https://owasp.org/www-community/attacks/Command_Injection",
                    "https://cheatsheetseries.owasp.org/cheatsheets/OS_Command_Injection_Defense_Cheat_Sheet.html",
                ],
            }),

            "ssrf" => Some(Self {
                title: "Server-Side Request Forgery (SSRF)",
                cwe_id: "CWE-918",
                cwe_name: "Server-Side Request Forgery",
                cvss_vector: "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:L/A:N",
                cvss_score: 9.1,
                description: "A server-side request forgery vulnerability was identified at `{url}`. The `{param}` parameter accepts URLs/hostnames that the server fetches. By supplying `{payload}`, the server made a request to an internal resource. Evidence: {evidence}.",
                impact: "An attacker can make the server issue requests to internal services that are not directly accessible from the internet. This can expose cloud metadata endpoints (AWS/GCP credentials), internal APIs, admin panels, and other services behind the firewall. In cloud environments, this often leads to full account compromise via metadata credential theft.",
                remediation: "- Implement a strict allowlist of permitted domains/IPs for outbound requests\n- Block requests to private/internal IP ranges (127.0.0.0/8, 10.0.0.0/8, 169.254.169.254, 172.16.0.0/12, 192.168.0.0/16)\n- Use a dedicated egress proxy for outbound requests\n- Disable unnecessary URL schemes (file://, gopher://, dict://)\n- Apply IMDSv2 on AWS instances to mitigate metadata SSRF",
                references: &[
                    "https://owasp.org/www-community/attacks/Server_Side_Request_Forgery",
                    "https://cheatsheetseries.owasp.org/cheatsheets/Server_Side_Request_Forgery_Prevention_Cheat_Sheet.html",
                ],
            }),

            "lfi" => Some(Self {
                title: "Local File Inclusion / Path Traversal",
                cwe_id: "CWE-22",
                cwe_name: "Improper Limitation of a Pathname to a Restricted Directory",
                cvss_vector: "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N",
                cvss_score: 7.5,
                description: "A local file inclusion / path traversal vulnerability was identified at `{url}`. The `{param}` parameter allows reading arbitrary files from the server filesystem. The payload `{payload}` retrieved sensitive file contents. Evidence: {evidence}.",
                impact: "An attacker can read sensitive files from the server including configuration files with database credentials, SSH keys, application source code, /etc/passwd, and potentially /etc/shadow. This information disclosure can be chained with other vulnerabilities to achieve full server compromise.",
                remediation: "- Validate and sanitize file paths — reject input containing `..`, `%2e`, null bytes\n- Use a whitelist of allowed file names rather than accepting arbitrary paths\n- Chroot or jail the application to prevent traversal outside the web root\n- Set restrictive file permissions on the server\n- Use realpath() or canonical path resolution and verify the result is within the allowed directory",
                references: &[
                    "https://owasp.org/www-project-web-security-testing-guide/latest/4-Web_Application_Security_Testing/05-Authorization_Testing/01-Testing_Directory_Traversal_File_Include",
                    "https://cheatsheetseries.owasp.org/cheatsheets/Input_Validation_Cheat_Sheet.html",
                ],
            }),

            "open-redirect" => Some(Self {
                title: "Open Redirect",
                cwe_id: "CWE-601",
                cwe_name: "URL Redirection to Untrusted Site",
                cvss_vector: "CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:C/C:L/I:L/A:N",
                cvss_score: 6.1,
                description: "An open redirect vulnerability was identified at `{url}`. The `{param}` parameter accepts arbitrary URLs for redirection. The payload `{payload}` caused the application to redirect to an external domain. Evidence: {evidence}.",
                impact: "An attacker can craft URLs on the trusted domain that redirect victims to malicious sites. This is commonly used in phishing attacks to steal credentials, as victims see the legitimate domain in the initial URL. It can also be chained with OAuth flows to steal authorization tokens.",
                remediation: "- Validate redirect URLs against a strict allowlist of permitted domains\n- Use relative URLs for redirects where possible\n- If absolute URLs are needed, verify the host component before redirecting\n- Display an interstitial warning page for external redirects",
                references: &[
                    "https://cheatsheetseries.owasp.org/cheatsheets/Unvalidated_Redirects_and_Forwards_Cheat_Sheet.html",
                    "https://cwe.mitre.org/data/definitions/601.html",
                ],
            }),

            "crlf-injection" | "crlf-cookie-injection" | "crlf-redirect" => Some(Self {
                title: "CRLF Injection / HTTP Response Splitting",
                cwe_id: "CWE-113",
                cwe_name: "Improper Neutralization of CRLF Sequences in HTTP Headers",
                cvss_vector: "CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:C/C:L/I:L/A:N",
                cvss_score: 6.1,
                description: "A CRLF injection vulnerability was identified at `{url}`. By injecting carriage return and line feed characters via `{payload}`, arbitrary HTTP headers can be injected into the response. Evidence: {evidence}.",
                impact: "An attacker can inject arbitrary HTTP response headers, enabling session fixation via Set-Cookie injection, XSS through injected content, cache poisoning, and response splitting attacks that can affect other users through shared caches.",
                remediation: "- Strip or reject CR (\\r, %0d) and LF (\\n, %0a) characters from all user input that is reflected in HTTP headers\n- Use framework-provided methods for setting headers and redirects that automatically encode output\n- Implement strict input validation for redirect URLs and cookie values",
                references: &[
                    "https://owasp.org/www-community/vulnerabilities/CRLF_Injection",
                    "https://cwe.mitre.org/data/definitions/113.html",
                ],
            }),

            "cors-misconfiguration" => Some(Self {
                title: "CORS Misconfiguration",
                cwe_id: "CWE-942",
                cwe_name: "Permissive Cross-domain Policy with Untrusted Domains",
                cvss_vector: "CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:U/C:H/I:L/A:N",
                cvss_score: 7.1,
                description: "A CORS misconfiguration was identified at `{url}`. The server reflects arbitrary Origin headers in the Access-Control-Allow-Origin response header. Evidence: {evidence}.",
                impact: "An attacker can host a malicious website that makes cross-origin requests to the vulnerable endpoint. If credentials are included (Access-Control-Allow-Credentials: true), the attacker can read sensitive data from authenticated API responses, effectively stealing user data, session information, or performing actions on behalf of logged-in users.",
                remediation: "- Implement a strict allowlist of trusted origins instead of reflecting the Origin header\n- Never combine `Access-Control-Allow-Origin: *` with `Access-Control-Allow-Credentials: true`\n- Validate the Origin header server-side against the allowlist before reflecting it\n- Consider whether CORS is actually needed for each endpoint",
                references: &[
                    "https://portswigger.net/web-security/cors",
                    "https://cheatsheetseries.owasp.org/cheatsheets/HTML5_Security_Cheat_Sheet.html#cors",
                ],
            }),

            "host-header-injection" | "host-header-redirect" => Some(Self {
                title: "Host Header Injection",
                cwe_id: "CWE-644",
                cwe_name: "Improper Neutralization of HTTP Headers for Scripting Syntax",
                cvss_vector: "CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:U/C:H/I:L/A:N",
                cvss_score: 7.1,
                description: "A host header injection vulnerability was identified at `{url}`. The application uses the Host header value in its response without validation. By sending a crafted Host header, the attacker-controlled value was reflected in the response body or redirect location. Evidence: {evidence}.",
                impact: "An attacker can exploit this for password reset poisoning (injecting their domain into reset links), web cache poisoning, and in some cases, server-side request forgery. Password reset poisoning is particularly impactful as it allows account takeover.",
                remediation: "- Hardcode the application's hostname in the configuration rather than relying on the Host header\n- Validate the Host header against a whitelist of expected values\n- Ignore X-Forwarded-Host unless behind a trusted reverse proxy\n- Use absolute URLs with the configured hostname for password reset links and redirects",
                references: &[
                    "https://portswigger.net/web-security/host-header",
                    "https://www.skeletonscribe.net/2013/05/practical-http-host-header-attacks.html",
                ],
            }),

            "access-bypass" => Some(Self {
                title: "Access Control Bypass via IP Spoofing Headers",
                cwe_id: "CWE-290",
                cwe_name: "Authentication Bypass by Spoofing",
                cvss_vector: "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:L/A:N",
                cvss_score: 8.2,
                description: "An access control bypass was identified at `{url}`. By injecting the `{param}` header with value `{payload}`, a previously restricted resource (HTTP 401/403) became accessible. Evidence: {evidence}.",
                impact: "An attacker can bypass IP-based access controls to reach restricted endpoints such as admin panels, internal APIs, debug interfaces, and monitoring dashboards. This may expose sensitive data or administrative functionality.",
                remediation: "- Do not trust client-supplied headers (X-Forwarded-For, X-Real-IP) for access control decisions\n- Configure the reverse proxy/load balancer to overwrite (not append to) these headers\n- Implement proper authentication and authorization that does not rely on IP address\n- If IP restrictions are needed, enforce them at the network/firewall level, not the application level",
                references: &[
                    "https://owasp.org/www-project-web-security-testing-guide/latest/4-Web_Application_Security_Testing/04-Authentication_Testing/06-Testing_for_Browser_Cache_Weaknesses",
                    "https://cwe.mitre.org/data/definitions/290.html",
                ],
            }),

            "prototype-pollution" | "prototype-pollution-dom" => Some(Self {
                title: "Prototype Pollution",
                cwe_id: "CWE-1321",
                cwe_name: "Improperly Controlled Modification of Object Prototype Attributes",
                cvss_vector: "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:H/A:L",
                cvss_score: 8.6,
                description: "A prototype pollution vulnerability was identified at `{url}`. By injecting `{payload}` via query parameters, the application's JavaScript Object prototype can be modified. Evidence: {evidence}.",
                impact: "An attacker can modify the behavior of the application's JavaScript objects, potentially leading to XSS, authentication bypass, denial of service, or remote code execution depending on how the application uses inherited properties. In Node.js applications, prototype pollution can lead to RCE.",
                remediation: "- Freeze Object.prototype using Object.freeze()\n- Use Map instead of plain objects for key-value storage\n- Validate and sanitize keys in object merge/extend operations — reject `__proto__`, `constructor`, `prototype`\n- Use libraries that are not vulnerable to prototype pollution (lodash >=4.17.12)\n- Use `Object.create(null)` for dictionary-like objects",
                references: &[
                    "https://portswigger.net/web-security/prototype-pollution",
                    "https://learn.snyk.io/lesson/prototype-pollution/",
                ],
            }),

            "subdomain-takeover" | "subdomain-takeover-potential" => Some(Self {
                title: "Subdomain Takeover",
                cwe_id: "CWE-200",
                cwe_name: "Exposure of Sensitive Information to an Unauthorized Actor",
                cvss_vector: "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:L/I:H/A:N",
                cvss_score: 9.3,
                description: "A subdomain takeover vulnerability was identified at `{url}`. The domain has a dangling CNAME record pointing to a third-party service that is no longer provisioned. Evidence: {evidence}.",
                impact: "An attacker can claim the abandoned resource on the third-party service and serve arbitrary content under the victim's domain. This enables phishing with a trusted domain, stealing cookies set on the parent domain, bypassing CSP and CORS policies, sending emails from the domain (if MX records are affected), and undermining user trust.",
                remediation: "- Remove the dangling DNS CNAME record immediately\n- Audit all DNS records regularly for stale entries\n- Deprovision DNS records before decommissioning third-party services\n- Monitor subdomain DNS for unauthorized changes\n- Consider using CNAME verification where the service provider supports it",
                references: &[
                    "https://owasp.org/www-project-web-security-testing-guide/latest/4-Web_Application_Security_Testing/02-Configuration_and_Deployment_Management_Testing/10-Test_for_Subdomain_Takeover",
                    "https://github.com/EdOverflow/can-i-take-over-xyz",
                ],
            }),

            "missing-header" => Some(Self {
                title: "Missing Security Header",
                cwe_id: "CWE-693",
                cwe_name: "Protection Mechanism Failure",
                cvss_vector: "CVSS:3.1/AV:N/AC:H/PR:N/UI:R/S:U/C:L/I:L/A:N",
                cvss_score: 4.2,
                description: "The endpoint `{url}` is missing a recommended security header. {evidence}. While not directly exploitable on its own, missing security headers weaken the application's defense-in-depth posture.",
                impact: "Missing security headers increase the attack surface for other vulnerabilities. For example, missing CSP makes XSS exploitation easier, missing HSTS allows SSL stripping attacks, and missing X-Frame-Options enables clickjacking.",
                remediation: "Add the following security headers to all responses:\n- `Strict-Transport-Security: max-age=31536000; includeSubDomains`\n- `Content-Security-Policy: default-src 'self'`\n- `X-Content-Type-Options: nosniff`\n- `X-Frame-Options: DENY`\n- `Referrer-Policy: strict-origin-when-cross-origin`\n- `Permissions-Policy: geolocation=(), camera=(), microphone=()`",
                references: &[
                    "https://cheatsheetseries.owasp.org/cheatsheets/HTTP_Headers_Cheat_Sheet.html",
                    "https://owasp.org/www-project-secure-headers/",
                ],
            }),

            "insecure-cookie" => Some(Self {
                title: "Insecure Cookie Configuration",
                cwe_id: "CWE-614",
                cwe_name: "Sensitive Cookie in HTTPS Session Without 'Secure' Attribute",
                cvss_vector: "CVSS:3.1/AV:N/AC:H/PR:N/UI:R/S:U/C:L/I:L/A:N",
                cvss_score: 4.2,
                description: "An insecure cookie configuration was identified at `{url}`. {evidence}. Cookies without proper security flags are more susceptible to interception and theft.",
                impact: "Cookies missing the Secure flag can be transmitted over unencrypted HTTP connections. Missing HttpOnly flag allows JavaScript access, making session hijacking via XSS trivial. Missing SameSite flag leaves cookies vulnerable to CSRF attacks.",
                remediation: "Set all security-sensitive cookies with:\n- `Secure` — only transmitted over HTTPS\n- `HttpOnly` — not accessible via JavaScript\n- `SameSite=Strict` or `SameSite=Lax` — CSRF protection\n- Appropriate `Path` and `Domain` scope",
                references: &[
                    "https://cheatsheetseries.owasp.org/cheatsheets/Session_Management_Cheat_Sheet.html#cookies",
                    "https://owasp.org/www-community/controls/SecureCookieAttribute",
                ],
            }),

            "info-disclosure" => Some(Self {
                title: "Information Disclosure via HTTP Headers",
                cwe_id: "CWE-200",
                cwe_name: "Exposure of Sensitive Information to an Unauthorized Actor",
                cvss_vector: "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:N/A:N",
                cvss_score: 5.3,
                description: "The server at `{url}` discloses technology information through HTTP headers. {evidence}. This information helps attackers fingerprint the technology stack and find version-specific vulnerabilities.",
                impact: "An attacker can use the disclosed technology and version information to identify known vulnerabilities specific to the software version in use, enabling more targeted attacks.",
                remediation: "- Remove or suppress version-revealing headers: `Server`, `X-Powered-By`, `X-AspNet-Version`\n- Configure the web server to send minimal headers\n- Use a reverse proxy to strip information-revealing headers",
                references: &[
                    "https://owasp.org/www-project-web-security-testing-guide/latest/4-Web_Application_Security_Testing/01-Information_Gathering/08-Fingerprint_Web_Application_Framework",
                ],
            }),

            "directory" => Some(Self {
                title: "Sensitive Path Discovered",
                cwe_id: "CWE-538",
                cwe_name: "Insertion of Sensitive Information into Externally-Accessible File or Directory",
                cvss_vector: "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:N/A:N",
                cvss_score: 5.3,
                description: "A potentially sensitive path was discovered at `{url}`. {evidence}. This endpoint may expose administrative interfaces, configuration files, backup data, or development artifacts.",
                impact: "Exposed paths can reveal sensitive information, provide access to administrative functionality, or leak source code and configuration data that aids further attacks.",
                remediation: "- Restrict access to sensitive paths using authentication and authorization\n- Remove development/debug files and endpoints from production\n- Configure the web server to deny access to sensitive paths\n- Use `.htaccess` or equivalent to block access to dot-files and backup files",
                references: &[
                    "https://owasp.org/www-project-web-security-testing-guide/latest/4-Web_Application_Security_Testing/02-Configuration_and_Deployment_Management_Testing/04-Review_Old_Backup_and_Unreferenced_Files_for_Sensitive_Information",
                ],
            }),

            "hardcoded-secret" => Some(Self {
                title: "Hardcoded Credentials / Exposed Secret",
                cwe_id: "CWE-798",
                cwe_name: "Use of Hard-coded Credentials",
                cvss_vector: "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
                cvss_score: 9.8,
                description: "Hardcoded credentials or a secret token were found exposed in the response at `{url}`. {evidence}. This secret is accessible to anyone who can reach this endpoint and may grant unauthorized access to external services, APIs, or infrastructure.",
                impact: "An attacker can use the exposed credentials to access the associated service or infrastructure. Depending on the type of secret, this can lead to: unauthorized access to cloud infrastructure (AWS, GCP, Azure), data exfiltration from databases, sending messages/emails as the organization, financial fraud via payment API keys, lateral movement through internal systems, or full account takeover of third-party services.",
                remediation: "- Immediately rotate the exposed credential\n- Remove all hardcoded secrets from source code and responses\n- Use environment variables or a secrets management service (AWS Secrets Manager, HashiCorp Vault, etc.)\n- Implement pre-commit hooks to detect secrets before they are committed (e.g., git-secrets, trufflehog)\n- Audit git history for previously committed secrets and rotate those as well\n- Review access logs for the affected service to check for unauthorized use",
                references: &[
                    "https://owasp.org/www-community/vulnerabilities/Use_of_hard-coded_password",
                    "https://cwe.mitre.org/data/definitions/798.html",
                    "https://cheatsheetseries.owasp.org/cheatsheets/Secrets_Management_Cheat_Sheet.html",
                ],
            }),

            "oauth-redirect-bypass" => Some(Self {
                title: "OAuth Redirect URI Bypass — Account Takeover",
                cwe_id: "CWE-601",
                cwe_name: "URL Redirection to Untrusted Site (OAuth)",
                cvss_vector: "CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:C/C:H/I:H/A:N",
                cvss_score: 9.3,
                description: "The OAuth authorization endpoint at `{url}` accepts an attacker-controlled `{param}` value. The payload `{payload}` caused the authorization server to redirect the user (along with their authorization code or access token) to an attacker-controlled domain. Evidence: {evidence}.",
                impact: "An attacker can steal OAuth authorization codes or access tokens by tricking a victim into initiating an OAuth flow with a poisoned redirect_uri. The stolen token grants the attacker full access to the victim's account — this is a one-click account takeover. The attack can be delivered via phishing link, malicious ad, or embedded iframe.",
                remediation: "- Implement strict exact-match validation for redirect_uri against pre-registered values\n- Do not allow partial matching, subdomain matching, or path variations\n- Reject redirect_uri values containing special characters (@, %40, .., //, \\)\n- Require HTTPS for all registered redirect URIs\n- Use PKCE (Proof Key for Code Exchange) to prevent authorization code interception",
                references: &[
                    "https://portswigger.net/web-security/oauth",
                    "https://datatracker.ietf.org/doc/html/rfc6819#section-4.1",
                    "https://cheatsheetseries.owasp.org/cheatsheets/OAuth_Cheat_Sheet.html",
                ],
            }),

            "oauth-missing-state" => Some(Self {
                title: "OAuth CSRF — Missing State Parameter",
                cwe_id: "CWE-352",
                cwe_name: "Cross-Site Request Forgery in OAuth Flow",
                cvss_vector: "CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:U/C:H/I:H/A:N",
                cvss_score: 8.1,
                description: "The OAuth authorization endpoint at `{url}` processes authorization requests without a `state` parameter. Evidence: {evidence}.",
                impact: "An attacker can perform a login CSRF attack: they initiate an OAuth flow with their own account, capture the authorization code, then trick the victim into completing the flow. The victim's session is now linked to the attacker's account — the attacker can later log in and access everything the victim stored. This is a silent account takeover that requires no credentials.",
                remediation: "- Require a cryptographically random `state` parameter in all OAuth authorization requests\n- Validate the state parameter on the callback endpoint before exchanging the code\n- Bind the state to the user's session to prevent replay\n- Reject authorization responses with missing or invalid state",
                references: &[
                    "https://datatracker.ietf.org/doc/html/rfc6749#section-10.12",
                    "https://portswigger.net/web-security/oauth#flawed-csrf-protection",
                ],
            }),

            "oauth-implicit-flow" => Some(Self {
                title: "OAuth Implicit Grant — Token Exposure",
                cwe_id: "CWE-522",
                cwe_name: "Insufficiently Protected Credentials",
                cvss_vector: "CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:C/C:H/I:L/A:N",
                cvss_score: 8.7,
                description: "The OAuth endpoint at `{url}` supports the implicit grant flow (response_type=token), which returns access tokens directly in the URL fragment. Evidence: {evidence}.",
                impact: "Access tokens in URL fragments are exposed through browser history, Referer headers, proxy logs, and can be stolen via open redirects or XSS on the callback page. The OAuth Security Best Current Practice (BCP) explicitly recommends against implicit grant. An attacker who captures the token has full access to the victim's account.",
                remediation: "- Disable the implicit grant flow (response_type=token) entirely\n- Use the authorization code flow with PKCE instead\n- If implicit flow must be supported temporarily, set short token lifetimes and restrict scopes\n- Ensure callback pages do not leak tokens via Referer (use Referrer-Policy: no-referrer)",
                references: &[
                    "https://datatracker.ietf.org/doc/html/draft-ietf-oauth-security-topics#section-2.1.2",
                    "https://oauth.net/2/grant-types/implicit/",
                ],
            }),

            "oauth-dynamic-registration" => Some(Self {
                title: "Open OAuth Dynamic Client Registration",
                cwe_id: "CWE-287",
                cwe_name: "Improper Authentication",
                cvss_vector: "CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:C/C:H/I:H/A:N",
                cvss_score: 9.3,
                description: "The OpenID Configuration at `{url}` exposes an open client registration endpoint. An attacker can register a malicious OAuth client with an arbitrary redirect_uri without authentication.",
                impact: "An attacker registers a new OAuth client with their own redirect_uri, then initiates an OAuth flow targeting a victim. The victim authorizes what appears to be a legitimate request, but the authorization code/token is sent to the attacker's server. This bypasses all redirect_uri validation on existing clients and enables account takeover.",
                remediation: "- Restrict the dynamic client registration endpoint to authenticated administrators\n- Require manual approval for new client registrations\n- If open registration is required, enforce strict redirect_uri validation and manual review\n- Monitor for suspicious client registrations",
                references: &[
                    "https://portswigger.net/web-security/oauth/openid#dynamic-client-registration",
                    "https://datatracker.ietf.org/doc/html/rfc7591",
                ],
            }),

            "oauth-jwt-confusion" => Some(Self {
                title: "JWT Algorithm Confusion",
                cwe_id: "CWE-327",
                cwe_name: "Use of a Broken or Risky Cryptographic Algorithm",
                cvss_vector: "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:N",
                cvss_score: 9.1,
                description: "The JWKS endpoint exposes both symmetric and asymmetric keys, indicating potential algorithm confusion vulnerability. An attacker may be able to forge valid JWTs by using the public RSA key as an HMAC secret.",
                impact: "An attacker can forge arbitrary JWT tokens, impersonating any user including administrators. This leads to complete authentication bypass and account takeover across the entire application.",
                remediation: "- Explicitly specify and enforce the expected algorithm on the server side — never trust the `alg` header in the JWT\n- Use separate keys for different algorithms\n- Remove symmetric algorithm support if only asymmetric is intended\n- Use a JWT library that is not vulnerable to algorithm confusion",
                references: &[
                    "https://portswigger.net/web-security/jwt/algorithm-confusion",
                    "https://auth0.com/blog/critical-vulnerabilities-in-json-web-token-libraries/",
                ],
            }),

            "password-reset-poisoning" => Some(Self {
                title: "Password Reset Poisoning — Account Takeover",
                cwe_id: "CWE-640",
                cwe_name: "Weak Password Recovery Mechanism for Forgotten Password",
                cvss_vector: "CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:U/C:H/I:H/A:N",
                cvss_score: 8.1,
                description: "The password reset endpoint at `{url}` uses the `{param}` header value when generating reset links. By injecting `{payload}`, the generated password reset link will point to the attacker's domain instead of the legitimate site. Evidence: {evidence}.",
                impact: "An attacker submits a password reset for the victim's email with a poisoned Host header. The victim receives a legitimate-looking reset email but the link points to the attacker's server. When the victim clicks the link, the attacker captures the password reset token and uses it to set a new password — full account takeover with zero authentication required.",
                remediation: "- Hardcode the application URL in configuration — never derive it from the Host header\n- Ignore X-Forwarded-Host for URL generation unless behind a trusted proxy\n- Validate the Host header against expected values on startup\n- Use a framework that generates absolute URLs from configuration, not request headers",
                references: &[
                    "https://portswigger.net/web-security/host-header/exploiting/password-reset-poisoning",
                    "https://www.skeletonscribe.net/2013/05/practical-http-host-header-attacks.html",
                ],
            }),

            "user-enumeration" => Some(Self {
                title: "User Enumeration via Login Response Differences",
                cwe_id: "CWE-204",
                cwe_name: "Observable Response Discrepancy",
                cvss_vector: "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:N/A:N",
                cvss_score: 5.3,
                description: "The login endpoint at `{url}` returns different responses for valid and invalid usernames, allowing an attacker to enumerate registered accounts. Evidence: {evidence}.",
                impact: "An attacker can compile a list of valid usernames/email addresses, which significantly improves the success rate of credential stuffing, password spraying, and targeted phishing attacks. Combined with common password lists, this often leads to account compromise.",
                remediation: "- Return identical response status, body, and timing for both valid and invalid credentials\n- Use a generic error message like 'Invalid credentials' for all login failures\n- Implement rate limiting and account lockout to slow enumeration attempts\n- Add CAPTCHA after repeated failed attempts",
                references: &[
                    "https://owasp.org/www-project-web-security-testing-guide/latest/4-Web_Application_Security_Testing/03-Identity_Management_Testing/04-Testing_for_Account_Enumeration_and_Guessable_User_Account",
                    "https://cwe.mitre.org/data/definitions/204.html",
                ],
            }),

            _ => None,
        }
    }
}
