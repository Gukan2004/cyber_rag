# Consolidated Web Scan Report

## Executive Summary

- Scan folder: `C:\Users\gukan\Desktop\New project\workbench_data\jobs\38a95870ecb7\uploaded_reports`
- Assets covered: 10.247.67.116:3000, 10.247.67.116:3306, 10.247.67.116:8080
- Total deduplicated findings in main table: 31
- Severity distribution: Critical 1, High 4, Medium 21, Low 5
- Top 3 issues:
  - Confirmed SQL injection with data extraction on 10.247.67.116 (Critical 9.8)
  - Publicly exposed file: /package-lock.json on 10.247.67.116:8080 (High 8.4)
  - Publicly exposed file: /package.json on 10.247.67.116:8080 (High 8.4)

## Asset Inventory

### 10.247.67.116:3000
- Services: http
- Technologies: Express
- Titles: Error
- Notable paths: /
- Notes: HTML5, UncommonHeaders[access-control-allow-origin,content-security-policy,x-content-type-options], X-Powered-By[Express]; Node.js Express framework; Supported methods: GET HEAD POST OPTIONS DELETE PUT TRACE; X-Content-Type-Options: nosniff present

### 10.247.67.116:3306
- Services: mysql
- Technologies: MySQL
- Titles: None captured
- Notable paths: None captured
- Notes: "Version:","Transport: tcp"

### 10.247.67.116:8080
- Services: http-proxy
- Technologies: None captured
- Titles: Sample Project
- Notable paths: /, /login, /contact, /menu, /reservations, /blog, /robots.txt, /package.json, /package-lock.json, /readme.md, /src/app.js, /src/main.tsx
- Notes: HTML5, Meta-Author[Lovable], Open-Graph-Protocol[website], Script[module]; Supported methods: GET HEAD POST OPTIONS DELETE PUT TRACE

## Deduplicated Findings

| Risk | Title | Asset | Confidence | Reported By | Status |
| --- | --- | --- | --- | --- | --- |
| Critical (9.8) | Confirmed SQL injection with data extraction | 10.247.67.116 | 0.99 | sqlmap | Confirmed |
| High (8.4) | Publicly exposed file: /package-lock.json | 10.247.67.116:8080 | 0.98 | dirsearch, nuclei | Confirmed |
| High (8.4) | Publicly exposed file: /package.json | 10.247.67.116:8080 | 0.98 | dirsearch, nikto, nuclei | Confirmed |
| High (8.2) | Publicly exposed file: /src/app.js | 10.247.67.116:8080 | 0.93 | dirsearch | Confirmed |
| High (8.2) | Publicly exposed file: /tsconfig.json | 10.247.67.116:8080 | 0.93 | dirsearch | Confirmed |
| Medium (6.8) | TRACE method exposed | 10.247.67.116:3000 | 0.95 | nmap, wapiti | Confirmed |
| Medium (6.7) | Development environment indicators exposed | 10.247.67.116:3000 | 0.78 | nuclei | Likely |
| Medium (6.6) | TRACE method exposed | 10.247.67.116:8080 | 0.65 | nmap | Needs review |
| Medium (6.4) | Wildcard CORS policy observed | 10.247.67.116:3000 | 0.85 | nmap, whatweb, zap | Likely |
| Medium (6.0) | DELETE method exposed | 10.247.67.116:3000 | 0.73 | nmap, wapiti | Needs review |
| Medium (6.0) | Missing X-Frame-Options header | 10.247.67.116:3000 | 0.87 | nikto, nuclei | Likely |
| Medium (6.0) | PUT method exposed | 10.247.67.116:3000 | 0.73 | nmap, wapiti | Needs review |
| Medium (6.0) | DELETE method exposed | 10.247.67.116:8080 | 0.73 | nmap, wapiti | Needs review |
| Medium (6.0) | Missing Content-Security-Policy header | 10.247.67.116:8080 | 0.83 | nuclei, zap | Likely |
| Medium (6.0) | Missing X-Frame-Options header | 10.247.67.116:8080 | 0.87 | nikto, nuclei, zap | Likely |
| Medium (6.0) | PUT method exposed | 10.247.67.116:8080 | 0.73 | nmap, wapiti | Needs review |
| Medium (5.4) | Missing Permissions-Policy header | 10.247.67.116:3000 | 0.83 | nuclei, zap | Likely |
| Medium (5.4) | Missing Permissions-Policy header | 10.247.67.116:8080 | 0.83 | nuclei, zap | Likely |
| Medium (5.4) | Missing X-Content-Type-Options header | 10.247.67.116:8080 | 0.87 | nikto, nuclei, zap | Likely |
| Medium (5.2) | Missing X-Content-Type-Options header | 10.247.67.116:3000 | 0.82 | nikto | Likely |
| Medium (5.2) | Publicly exposed metadata file: /.gitignore | 10.247.67.116:8080 | 0.72 | nikto | Needs review |
| Medium (4.8) | Publicly exposed metadata file: /readme.md | 10.247.67.116:8080 | 0.97 | dirsearch, nikto, nuclei | Confirmed |
| Medium (4.7) | CSP fallback directives are incomplete | 10.247.67.116:3000 | 0.72 | zap | Needs review |
| Medium (4.4) | Missing Content-Type header | 10.247.67.116:8080 | 0.78 | nuclei | Likely |
| Medium (4.1) | Missing Referrer-Policy header | 10.247.67.116:3000 | 0.78 | nuclei | Likely |
| Medium (4.1) | Missing Referrer-Policy header | 10.247.67.116:8080 | 0.78 | nuclei | Likely |
| Low (2.8) | Repository metadata paths are web-accessible but blocked | 10.247.67.116:8080 | 0.76 | dirsearch | Likely |
| Low (2.2) | Cacheable content warning | 10.247.67.116:3000 | 0.58 | zap | Needs review |
| Low (2.0) | Potential backup or certificate artifacts discovered | 10.247.67.116:8080 | 0.28 | nikto | Candidate |
| Low (1.8) | Server leaks framework via "X-Powered-By" | 10.247.67.116:3000 | 0.87 | nikto, nmap, whatweb, zap | Likely |
| Low (1.1) | robots.txt is publicly reachable | 10.247.67.116:8080 | 0.99 | dirsearch, nikto, nuclei | Confirmed |

## Detailed Findings

### 1. Confirmed SQL injection with data extraction

- Risk: Critical (9.8)
- Asset: 10.247.67.116
- Location: JSON username ((custom) POST)
- Confidence: 0.99
- Reported by: sqlmap
- Status: Confirmed

**Summary**  
sqlmap reported a confirmed injection issue on parameter JSON username ((custom) POST) and 3 row(s) from insecure_login_db.users.

**Why It Matters**  
Attackers can manipulate database queries, extract data, and potentially pivot deeper into the application.

**Remediation**  
Use parameterized queries everywhere, validate server-side inputs, and store passwords as strong salted hashes instead of plaintext.

**Evidence**
- Parameter: JSON username ((custom) POST)
- Web technology: Express
- DBMS: MySQL >= 5.0.12
- Database/Table: insecure_login_db.users
- Rows returned: 3
- Credential rows were dumped, but usernames and passwords are redacted in this report.

**Source References**
- `sqlmap`: sqlmap.txt:1 - sqlmap resumed injection point

### 2. Publicly exposed file: /package-lock.json

- Risk: High (8.4)
- Asset: 10.247.67.116:8080
- Location: /package-lock.json
- Confidence: 0.98
- Reported by: dirsearch, nuclei
- Status: Confirmed

**Summary**  
dirsearch confirmed that /package-lock.json is directly reachable on 10.247.67.116:8080.

**Why It Matters**  
Publicly reachable source or build artifacts can expose internal logic, routes, dependencies, and deployment details.

**Remediation**  
Remove these files from the deployed web root or block direct access to them through the web server or application routing layer.

**Evidence**
- [package-json] [http] [info] http://10.247.67.116:8080/package-lock.json
- [01:02:43] 200 -  292KB - http://10.247.67.116:8080/package-lock.json

**Source References**
- `nuclei`: nuclei.txt:26 - [package-json] [http] [info] http://10.247.67.116:8080/package-lock.json
- `dirsearch`: dirsearch.txt:33 - [01:02:43] 200 -  292KB - http://10.247.67.116:8080/package-lock.json

### 3. Publicly exposed file: /package.json

- Risk: High (8.4)
- Asset: 10.247.67.116:8080
- Location: /package.json
- Confidence: 0.98
- Reported by: dirsearch, nikto, nuclei
- Status: Confirmed

**Summary**  
Nikto identified /package.json as a publicly reachable package artifact on 10.247.67.116:8080.

**Why It Matters**  
Publicly reachable source or build artifacts can expose internal logic, routes, dependencies, and deployment details.

**Remediation**  
Remove these files from the deployed web root or block direct access to them through the web server or application routing layer.

**Evidence**
- /package.json: Node.js package file found. It may contain sensitive information.
- [package-json] [http] [info] http://10.247.67.116:8080/package.json
- [01:02:43] 200 -    3KB - http://10.247.67.116:8080/package.json

**Source References**
- `nikto`: nikto.txt:176 - /package.json: Node.js package file found. It may contain sensitive information.
- `nuclei`: nuclei.txt:25 - [package-json] [http] [info] http://10.247.67.116:8080/package.json
- `dirsearch`: dirsearch.txt:32 - [01:02:43] 200 -    3KB - http://10.247.67.116:8080/package.json

### 4. Publicly exposed file: /src/app.js

- Risk: High (8.2)
- Asset: 10.247.67.116:8080
- Location: /src/app.js
- Confidence: 0.93
- Reported by: dirsearch
- Status: Confirmed

**Summary**  
dirsearch confirmed that /src/app.js is directly reachable on 10.247.67.116:8080.

**Why It Matters**  
Publicly reachable source or build artifacts can expose internal logic, routes, dependencies, and deployment details.

**Remediation**  
Remove these files from the deployed web root or block direct access to them through the web server or application routing layer.

**Evidence**
- [01:02:46] 200 -   15KB - http://10.247.67.116:8080/src/app.js

**Source References**
- `dirsearch`: dirsearch.txt:41 - [01:02:46] 200 -   15KB - http://10.247.67.116:8080/src/app.js

### 5. Publicly exposed file: /tsconfig.json

- Risk: High (8.2)
- Asset: 10.247.67.116:8080
- Location: /tsconfig.json
- Confidence: 0.93
- Reported by: dirsearch
- Status: Confirmed

**Summary**  
dirsearch confirmed that /tsconfig.json is directly reachable on 10.247.67.116:8080.

**Why It Matters**  
Publicly reachable source or build artifacts can expose internal logic, routes, dependencies, and deployment details.

**Remediation**  
Remove these files from the deployed web root or block direct access to them through the web server or application routing layer.

**Evidence**
- [01:02:47] 200 -  419B  - http://10.247.67.116:8080/tsconfig.json

**Source References**
- `dirsearch`: dirsearch.txt:42 - [01:02:47] 200 -  419B  - http://10.247.67.116:8080/tsconfig.json

### 6. TRACE method exposed

- Risk: Medium (6.8)
- Asset: 10.247.67.116:3000
- Location: /
- Confidence: 0.95
- Reported by: nmap, wapiti
- Status: Confirmed

**Summary**  
Wapiti observed the HTTP method TRACE behaving differently from a normal GET response on 10.247.67.116:3000.

**Why It Matters**  
Unnecessary HTTP verbs can widen the attack surface and enable actions that should not be exposed publicly.

**Remediation**  
Disable unnecessary HTTP methods such as TRACE, PUT, and DELETE on public routes unless they are explicitly required and protected.

**Evidence**
- |_  Potentially risky methods: DELETE PUT TRACE
- [!] TRACE method is allowed on the server
- Method TRACE returned a body content different from GET method on http://10.247.67.116:3000/

**Source References**
- `nmap`: nmap.txt:8 - |_  Potentially risky methods: DELETE PUT TRACE
- `wapiti`: wapiti.txt:63 - [!] TRACE method is allowed on the server
- `wapiti`: wapiti.txt:64 - Method TRACE returned a body content different from GET method on http://10.247.67.116:3000/

### 7. Development environment indicators exposed

- Risk: Medium (6.7)
- Asset: 10.247.67.116:3000
- Location: /
- Confidence: 0.78
- Reported by: nuclei
- Status: Likely

**Summary**  
Nuclei matched a Node/Express development environment signature on 10.247.67.116:3000.

**Why It Matters**  
Development endpoints and tooling are not intended for production exposure and often reveal extra internals.

**Remediation**  
Do not expose development servers or hot-reload tooling outside trusted development environments.

**Evidence**
- [node-express-dev-env] [http] [medium] http://10.247.67.116:3000

**Source References**
- `nuclei`: nuclei.txt:22 - [node-express-dev-env] [http] [medium] http://10.247.67.116:3000

### 8. TRACE method exposed

- Risk: Medium (6.6)
- Asset: 10.247.67.116:8080
- Location: /
- Confidence: 0.65
- Reported by: nmap
- Status: Needs review

**Summary**  
Nmap reported the potentially risky HTTP method TRACE on 10.247.67.116:8080.

**Why It Matters**  
Unnecessary HTTP verbs can widen the attack surface and enable actions that should not be exposed publicly.

**Remediation**  
Disable unnecessary HTTP methods such as TRACE, PUT, and DELETE on public routes unless they are explicitly required and protected.

**Evidence**
- |_  Potentially risky methods: DELETE PUT TRACE

**Source References**
- `nmap`: nmap.txt:66 - |_  Potentially risky methods: DELETE PUT TRACE

### 9. Wildcard CORS policy observed

- Risk: Medium (6.4)
- Asset: 10.247.67.116:3000
- Location: /
- Confidence: 0.85
- Reported by: nmap, whatweb, zap
- Status: Likely

**Summary**  
10.247.67.116:3000 returned Access-Control-Allow-Origin: * in the HTTP response headers.

**Why It Matters**  
Permissive cross-origin policy can allow untrusted origins to interact with application responses.

**Remediation**  
Restrict allowed origins to trusted domains and review whether credentials, non-simple methods, or sensitive responses are exposed cross-origin.

**Evidence**
- |   Access-Control-Allow-Origin: *
- http://10.247.67.116:3000 (404 Not Found)
- http://10.247.67.116:3000/robots.txt (404 Not Found)
- http://10.247.67.116:3000/sitemap.xml (404 Not Found)
- Access-Control-Allow-Origin: *

**Source References**
- `nmap`: nmap.txt:11 - |   Access-Control-Allow-Origin: *
- `zap`: zap.txt:358 - Cross-Domain Misconfiguration
- `zap`: zap.txt:358 - Cross-Domain Misconfiguration
- `zap`: zap.txt:358 - Cross-Domain Misconfiguration
- `whatweb`: whatweb.txt:78 - Access-Control-Allow-Origin: *

### 10. DELETE method exposed

- Risk: Medium (6.0)
- Asset: 10.247.67.116:3000
- Location: /
- Confidence: 0.73
- Reported by: nmap, wapiti
- Status: Needs review

**Summary**  
Wapiti observed the HTTP method DELETE behaving differently from a normal GET response on 10.247.67.116:3000.

**Why It Matters**  
Unnecessary HTTP verbs can widen the attack surface and enable actions that should not be exposed publicly.

**Remediation**  
Disable unnecessary HTTP methods such as TRACE, PUT, and DELETE on public routes unless they are explicitly required and protected.

**Evidence**
- |_  Potentially risky methods: DELETE PUT TRACE
- Method DELETE returned a body content different from GET method on http://10.247.67.116:3000/

**Source References**
- `nmap`: nmap.txt:8 - |_  Potentially risky methods: DELETE PUT TRACE
- `wapiti`: wapiti.txt:65 - Method DELETE returned a body content different from GET method on http://10.247.67.116:3000/

### 11. Missing X-Frame-Options header

- Risk: Medium (6.0)
- Asset: 10.247.67.116:3000
- Location: /
- Confidence: 0.87
- Reported by: nikto, nuclei
- Status: Likely

**Summary**  
Nikto reported that 10.247.67.116:3000 does not return the X-Frame-Options header.

**Why It Matters**  
Missing browser-facing security headers weakens baseline protections against common client-side attack paths.

**Remediation**  
Add the x-frame-options header at the application or reverse-proxy layer and verify it is present on all relevant responses.

**Evidence**
- /: The anti-clickjacking X-Frame-Options header is not present. See: https://developer.mozilla.org/en-US/docs/Web/HTTP/Headers/X-Frame-Options
- [http-missing-security-headers:x-frame-options] [http] [info] http://10.247.67.116:3000

**Source References**
- `nikto`: nikto.txt:195 - /: The anti-clickjacking X-Frame-Options header is not present. See: https://developer.mozilla.org/en-US/docs/Web/HTTP/Headers/X-Frame-Options
- `nuclei`: nuclei.txt:49 - [http-missing-security-headers:x-frame-options] [http] [info] http://10.247.67.116:3000

### 12. PUT method exposed

- Risk: Medium (6.0)
- Asset: 10.247.67.116:3000
- Location: /
- Confidence: 0.73
- Reported by: nmap, wapiti
- Status: Needs review

**Summary**  
Wapiti observed the HTTP method PUT behaving differently from a normal GET response on 10.247.67.116:3000.

**Why It Matters**  
Unnecessary HTTP verbs can widen the attack surface and enable actions that should not be exposed publicly.

**Remediation**  
Disable unnecessary HTTP methods such as TRACE, PUT, and DELETE on public routes unless they are explicitly required and protected.

**Evidence**
- |_  Potentially risky methods: DELETE PUT TRACE
- Method PUT returned a body content different from GET method on http://10.247.67.116:3000/

**Source References**
- `nmap`: nmap.txt:8 - |_  Potentially risky methods: DELETE PUT TRACE
- `wapiti`: wapiti.txt:60 - Method PUT returned a body content different from GET method on http://10.247.67.116:3000/

### 13. DELETE method exposed

- Risk: Medium (6.0)
- Asset: 10.247.67.116:8080
- Location: /
- Confidence: 0.73
- Reported by: nmap, wapiti
- Status: Needs review

**Summary**  
Wapiti observed the HTTP method DELETE behaving differently from a normal GET response on 10.247.67.116:8080.

**Why It Matters**  
Unnecessary HTTP verbs can widen the attack surface and enable actions that should not be exposed publicly.

**Remediation**  
Disable unnecessary HTTP methods such as TRACE, PUT, and DELETE on public routes unless they are explicitly required and protected.

**Evidence**
- |_  Potentially risky methods: DELETE PUT TRACE
- Method DELETE returned a body content different from GET method on http://10.247.67.116:8080/src/main.tsx

**Source References**
- `nmap`: nmap.txt:66 - |_  Potentially risky methods: DELETE PUT TRACE
- `wapiti`: wapiti.txt:32 - Method DELETE returned a body content different from GET method on http://10.247.67.116:8080/src/main.tsx

### 14. Missing Content-Security-Policy header

- Risk: Medium (6.0)
- Asset: 10.247.67.116:8080
- Location: Multiple paths
- Confidence: 0.83
- Reported by: nuclei, zap
- Status: Likely

**Summary**  
Nuclei reported that content-security-policy is missing on 10.247.67.116:8080.

**Why It Matters**  
Missing browser-facing security headers weakens baseline protections against common client-side attack paths.

**Remediation**  
Add the content-security-policy header at the application or reverse-proxy layer and verify it is present on all relevant responses.

**Evidence**
- http://10.247.67.116:8080 (200 OK)
- http://10.247.67.116:8080/ (200 OK)
- http://10.247.67.116:8080/sitemap.xml (200 OK)
- [http-missing-security-headers:content-security-policy] [http] [info] http://10.247.67.116:8080

**Source References**
- `zap`: zap.txt:154 - Content Security Policy (CSP) Header Not Set
- `zap`: zap.txt:154 - Content Security Policy (CSP) Header Not Set
- `nuclei`: nuclei.txt:61 - [http-missing-security-headers:content-security-policy] [http] [info] http://10.247.67.116:8080

### 15. Missing X-Frame-Options header

- Risk: Medium (6.0)
- Asset: 10.247.67.116:8080
- Location: Multiple paths
- Confidence: 0.87
- Reported by: nikto, nuclei, zap
- Status: Likely

**Summary**  
Nikto reported that 10.247.67.116:8080 does not return the X-Frame-Options header.

**Why It Matters**  
Missing browser-facing security headers weakens baseline protections against common client-side attack paths.

**Remediation**  
Add the x-frame-options header at the application or reverse-proxy layer and verify it is present on all relevant responses.

**Evidence**
- /: The anti-clickjacking X-Frame-Options header is not present. See: https://developer.mozilla.org/en-US/docs/Web/HTTP/Headers/X-Frame-Options
- http://10.247.67.116:8080 (200 OK)
- http://10.247.67.116:8080/ (200 OK)
- http://10.247.67.116:8080/sitemap.xml (200 OK)
- [http-missing-security-headers:x-frame-options] [http] [info] http://10.247.67.116:8080

**Source References**
- `nikto`: nikto.txt:12 - /: The anti-clickjacking X-Frame-Options header is not present. See: https://developer.mozilla.org/en-US/docs/Web/HTTP/Headers/X-Frame-Options
- `zap`: zap.txt:126 - Missing Anti-clickjacking Header
- `zap`: zap.txt:126 - Missing Anti-clickjacking Header
- `nuclei`: nuclei.txt:63 - [http-missing-security-headers:x-frame-options] [http] [info] http://10.247.67.116:8080

### 16. PUT method exposed

- Risk: Medium (6.0)
- Asset: 10.247.67.116:8080
- Location: /
- Confidence: 0.73
- Reported by: nmap, wapiti
- Status: Needs review

**Summary**  
Wapiti observed the HTTP method PUT behaving differently from a normal GET response on 10.247.67.116:8080.

**Why It Matters**  
Unnecessary HTTP verbs can widen the attack surface and enable actions that should not be exposed publicly.

**Remediation**  
Disable unnecessary HTTP methods such as TRACE, PUT, and DELETE on public routes unless they are explicitly required and protected.

**Evidence**
- |_  Potentially risky methods: DELETE PUT TRACE
- Method PUT returned a body content different from GET method on http://10.247.67.116:8080/src/main.tsx

**Source References**
- `nmap`: nmap.txt:66 - |_  Potentially risky methods: DELETE PUT TRACE
- `wapiti`: wapiti.txt:33 - Method PUT returned a body content different from GET method on http://10.247.67.116:8080/src/main.tsx

### 17. Missing Permissions-Policy header

- Risk: Medium (5.4)
- Asset: 10.247.67.116:3000
- Location: /
- Confidence: 0.83
- Reported by: nuclei, zap
- Status: Likely

**Summary**  
Nuclei reported that permissions-policy is missing on 10.247.67.116:3000.

**Why It Matters**  
Missing browser-facing security headers weakens baseline protections against common client-side attack paths.

**Remediation**  
Add the permissions-policy header at the application or reverse-proxy layer and verify it is present on all relevant responses.

**Evidence**
- http://10.247.67.116:3000 (404 Not Found)
- http://10.247.67.116:3000/robots.txt (404 Not Found)
- http://10.247.67.116:3000/sitemap.xml (404 Not Found)
- [http-missing-security-headers:permissions-policy] [http] [info] http://10.247.67.116:3000

**Source References**
- `zap`: zap.txt:350 - Permissions Policy Header Not Set
- `zap`: zap.txt:350 - Permissions Policy Header Not Set
- `zap`: zap.txt:350 - Permissions Policy Header Not Set
- `nuclei`: nuclei.txt:48 - [http-missing-security-headers:permissions-policy] [http] [info] http://10.247.67.116:3000

### 18. Missing Permissions-Policy header

- Risk: Medium (5.4)
- Asset: 10.247.67.116:8080
- Location: Multiple paths
- Confidence: 0.83
- Reported by: nuclei, zap
- Status: Likely

**Summary**  
Nuclei reported that permissions-policy is missing on 10.247.67.116:8080.

**Why It Matters**  
Missing browser-facing security headers weakens baseline protections against common client-side attack paths.

**Remediation**  
Add the permissions-policy header at the application or reverse-proxy layer and verify it is present on all relevant responses.

**Evidence**
- http://10.247.67.116:8080 (200 OK)
- http://10.247.67.116:8080/ (200 OK)
- http://10.247.67.116:8080/@vite/client (200 OK)
- http://10.247.67.116:8080/sitemap.xml (200 OK)
- http://10.247.67.116:8080/src/main.tsx (200 OK)
- [http-missing-security-headers:permissions-policy] [http] [info] http://10.247.67.116:8080

**Source References**
- `zap`: zap.txt:166 - Permissions Policy Header Not Set
- `zap`: zap.txt:166 - Permissions Policy Header Not Set
- `zap`: zap.txt:166 - Permissions Policy Header Not Set
- `zap`: zap.txt:166 - Permissions Policy Header Not Set
- `nuclei`: nuclei.txt:62 - [http-missing-security-headers:permissions-policy] [http] [info] http://10.247.67.116:8080

### 19. Missing X-Content-Type-Options header

- Risk: Medium (5.4)
- Asset: 10.247.67.116:8080
- Location: Multiple paths
- Confidence: 0.87
- Reported by: nikto, nuclei, zap
- Status: Likely

**Summary**  
Nikto reported that 10.247.67.116:8080 does not return the X-Content-Type-Options header.

**Why It Matters**  
Missing browser-facing security headers weakens baseline protections against common client-side attack paths.

**Remediation**  
Add the x-content-type-options header at the application or reverse-proxy layer and verify it is present on all relevant responses.

**Evidence**
- /: The X-Content-Type-Options header is not set. This could allow the user agent to render the content of the site in a different fashion to the MIME type. See: https://www.netsparker.com/web-vulnerability-scanner/vulnerabilities/missing-content-type-header/
- http://10.247.67.116:8080 (200 OK)
- http://10.247.67.116:8080/ (200 OK)
- http://10.247.67.116:8080/robots.txt (200 OK)
- http://10.247.67.116:8080/sitemap.xml (200 OK)
- http://10.247.67.116:8080/src/main.tsx (200 OK)
- [http-missing-security-headers:x-content-type-options] [http] [info] http://10.247.67.116:8080

**Source References**
- `nikto`: nikto.txt:13 - /: The X-Content-Type-Options header is not set. This could allow the user agent to render the content of the site in a different fashion to the MIME type. See: https://www.netsparker.com/web-vulnerability-scanner/vulnerabilities/missing-content-type-header/
- `zap`: zap.txt:134 - X-Content-Type-Options Header Missing
- `zap`: zap.txt:134 - X-Content-Type-Options Header Missing
- `zap`: zap.txt:134 - X-Content-Type-Options Header Missing
- `zap`: zap.txt:134 - X-Content-Type-Options Header Missing
- `nuclei`: nuclei.txt:57 - [http-missing-security-headers:x-content-type-options] [http] [info] http://10.247.67.116:8080

### 20. Missing X-Content-Type-Options header

- Risk: Medium (5.2)
- Asset: 10.247.67.116:3000
- Location: /
- Confidence: 0.82
- Reported by: nikto
- Status: Likely

**Summary**  
Nikto reported that 10.247.67.116:3000 does not return the X-Content-Type-Options header.

**Why It Matters**  
Missing browser-facing security headers weakens baseline protections against common client-side attack paths.

**Remediation**  
Add the x-content-type-options header at the application or reverse-proxy layer and verify it is present on all relevant responses.

**Evidence**
- /: The X-Content-Type-Options header is not set. This could allow the user agent to render the content of the site in a different fashion to the MIME type. See: https://www.netsparker.com/web-vulnerability-scanner/vulnerabilities/missing-content-type-header/

**Source References**
- `nikto`: nikto.txt:197 - /: The X-Content-Type-Options header is not set. This could allow the user agent to render the content of the site in a different fashion to the MIME type. See: https://www.netsparker.com/web-vulnerability-scanner/vulnerabilities/missing-content-type-header/

### 21. Publicly exposed metadata file: /.gitignore

- Risk: Medium (5.2)
- Asset: 10.247.67.116:8080
- Location: /.gitignore
- Confidence: 0.72
- Reported by: nikto
- Status: Needs review

**Summary**  
10.247.67.116:8080 exposes the repository metadata file /.gitignore.

**Why It Matters**  
Operational metadata can reveal project structure and aid follow-on reconnaissance.

**Remediation**  
Keep repository metadata and developer-only support files out of the published web root.

**Evidence**
- /.gitignore: .gitignore file found. It is possible to grasp the directory structure.

**Source References**
- `nikto`: nikto.txt:177 - /.gitignore: .gitignore file found. It is possible to grasp the directory structure.

### 22. Publicly exposed metadata file: /readme.md

- Risk: Medium (4.8)
- Asset: 10.247.67.116:8080
- Location: /readme.md
- Confidence: 0.97
- Reported by: dirsearch, nikto, nuclei
- Status: Confirmed

**Summary**  
Nuclei discovered the publicly reachable documentation file /readme.md on 10.247.67.116:8080.

**Why It Matters**  
Operational metadata can reveal project structure and aid follow-on reconnaissance.

**Remediation**  
Keep repository metadata and developer-only support files out of the published web root.

**Evidence**
- /README.md: Readme Found.
- [readme-md] [http] [info] http://10.247.67.116:8080/README.md
- [01:02:45] 200 -    2KB - http://10.247.67.116:8080/README.md
- [01:02:45] 200 -    2KB - http://10.247.67.116:8080/README.MD
- [01:02:45] 200 -    2KB - http://10.247.67.116:8080/readme.md
- [01:02:45] 200 -    2KB - http://10.247.67.116:8080/ReadMe.md
- [01:02:45] 200 -    2KB - http://10.247.67.116:8080/Readme.md

**Source References**
- `nikto`: nikto.txt:178 - /README.md: Readme Found.
- `nuclei`: nuclei.txt:72 - [readme-md] [http] [info] http://10.247.67.116:8080/README.md
- `dirsearch`: dirsearch.txt:34 - [01:02:45] 200 -    2KB - http://10.247.67.116:8080/README.md
- `dirsearch`: dirsearch.txt:35 - [01:02:45] 200 -    2KB - http://10.247.67.116:8080/README.MD
- `dirsearch`: dirsearch.txt:36 - [01:02:45] 200 -    2KB - http://10.247.67.116:8080/readme.md
- `dirsearch`: dirsearch.txt:37 - [01:02:45] 200 -    2KB - http://10.247.67.116:8080/ReadMe.md
- `dirsearch`: dirsearch.txt:38 - [01:02:45] 200 -    2KB - http://10.247.67.116:8080/Readme.md

### 23. CSP fallback directives are incomplete

- Risk: Medium (4.7)
- Asset: 10.247.67.116:3000
- Location: /
- Confidence: 0.72
- Reported by: zap
- Status: Needs review

**Summary**  
ZAP reported CSP fallback gaps on 10.247.67.116:3000.

**Why It Matters**  
A partially defined CSP is weaker than intended and may leave browser fallback behavior open in unsafe ways.

**Remediation**  
Define explicit fallback CSP directives or strengthen the policy so browser behavior does not fall back to permissive defaults.

**Evidence**
- http://10.247.67.116:3000 (404 Not Found)
- http://10.247.67.116:3000/robots.txt (404 Not Found)
- http://10.247.67.116:3000/sitemap.xml (404 Not Found)

**Source References**
- `zap`: zap.txt:342 - CSP: Failure to Define Directive with No Fallback
- `zap`: zap.txt:342 - CSP: Failure to Define Directive with No Fallback
- `zap`: zap.txt:342 - CSP: Failure to Define Directive with No Fallback

### 24. Missing Content-Type header

- Risk: Medium (4.4)
- Asset: 10.247.67.116:8080
- Location: /
- Confidence: 0.78
- Reported by: nuclei
- Status: Likely

**Summary**  
Nuclei reported that content-type is missing on 10.247.67.116:8080.

**Why It Matters**  
Missing browser-facing security headers weakens baseline protections against common client-side attack paths.

**Remediation**  
Add the content-type header at the application or reverse-proxy layer and verify it is present on all relevant responses.

**Evidence**
- [http-missing-security-headers:missing-content-type] [http] [info] http://10.247.67.116:8080

**Source References**
- `nuclei`: nuclei.txt:67 - [http-missing-security-headers:missing-content-type] [http] [info] http://10.247.67.116:8080

### 25. Missing Referrer-Policy header

- Risk: Medium (4.1)
- Asset: 10.247.67.116:3000
- Location: /
- Confidence: 0.78
- Reported by: nuclei
- Status: Likely

**Summary**  
Nuclei reported that referrer-policy is missing on 10.247.67.116:3000.

**Why It Matters**  
Missing browser-facing security headers weakens baseline protections against common client-side attack paths.

**Remediation**  
Add the referrer-policy header at the application or reverse-proxy layer and verify it is present on all relevant responses.

**Evidence**
- [http-missing-security-headers:referrer-policy] [http] [info] http://10.247.67.116:3000

**Source References**
- `nuclei`: nuclei.txt:55 - [http-missing-security-headers:referrer-policy] [http] [info] http://10.247.67.116:3000

### 26. Missing Referrer-Policy header

- Risk: Medium (4.1)
- Asset: 10.247.67.116:8080
- Location: /
- Confidence: 0.78
- Reported by: nuclei
- Status: Likely

**Summary**  
Nuclei reported that referrer-policy is missing on 10.247.67.116:8080.

**Why It Matters**  
Missing browser-facing security headers weakens baseline protections against common client-side attack paths.

**Remediation**  
Add the referrer-policy header at the application or reverse-proxy layer and verify it is present on all relevant responses.

**Evidence**
- [http-missing-security-headers:referrer-policy] [http] [info] http://10.247.67.116:8080

**Source References**
- `nuclei`: nuclei.txt:64 - [http-missing-security-headers:referrer-policy] [http] [info] http://10.247.67.116:8080

### 27. Repository metadata paths are web-accessible but blocked

- Risk: Low (2.8)
- Asset: 10.247.67.116:8080
- Location: Multiple .git paths
- Confidence: 0.76
- Reported by: dirsearch
- Status: Likely

**Summary**  
dirsearch found 14 .git-related paths on 10.247.67.116:8080 returning 403, which suggests repository metadata is inside the served tree even though direct reads were blocked.

**Why It Matters**  
Version-control metadata should not be web-accessible, even when direct reads are blocked.

**Remediation**  
Move VCS metadata outside the served directory and return 404 for those paths where possible.

**Evidence**
- /.git, /.git/config, /.git/description, /.git/fetch_head, /.git/head

**Source References**
- `dirsearch`: dirsearch.txt:1 - /.git, /.git/config, /.git/description, /.git/fetch_head, /.git/head

### 28. Cacheable content warning

- Risk: Low (2.2)
- Asset: 10.247.67.116:3000
- Location: /
- Confidence: 0.58
- Reported by: zap
- Status: Needs review

**Summary**  
ZAP flagged cacheable content behavior on 10.247.67.116:3000.

**Why It Matters**  
Unexpectedly cacheable content can expose sensitive or stale responses through shared caches.

**Remediation**  
Mark dynamic or user-specific responses with explicit no-store or no-cache headers when they should not be cached.

**Evidence**
- http://10.247.67.116:3000 (404 Not Found)

**Source References**
- `zap`: zap.txt:338 - Storable and Cacheable Content

### 29. Potential backup or certificate artifacts discovered

- Risk: Low (2.0)
- Asset: 10.247.67.116:8080
- Location: Multiple paths
- Confidence: 0.28
- Reported by: nikto
- Status: Candidate

**Summary**  
Nikto reported 160 backup-like file names under 10.247.67.116:8080; this should be treated as a low-confidence candidate until any file is confirmed downloadable.

**Why It Matters**  
Backup-like artifacts in the web root may expose historic code or sensitive data if any are truly downloadable.

**Remediation**  
Search the deployment artifact and web root for backup or certificate leftovers and remove any that should never be public.

**Evidence**
- Examples: /10.247.67.116.alz, /10.247.67.116.cer, /10.247.67.116.egg, /10.247.67.116.jks, /10.247.67.116.pem

**Source References**
- `nikto`: nikto.txt:0 - 160 backup-like file candidates

### 30. Server leaks framework via "X-Powered-By"

- Risk: Low (1.8)
- Asset: 10.247.67.116:3000
- Location: /
- Confidence: 0.87
- Reported by: nikto, nmap, whatweb, zap
- Status: Likely

**Summary**  
The response on 10.247.67.116:3000 discloses framework information through the "X-Powered-By" header.

**Why It Matters**  
Technology and framework leaks help attackers tailor exploits and fingerprint the application stack.

**Remediation**  
Suppress identifying response headers and avoid exposing framework details in production error responses.

**Evidence**
- |   X-Powered-By: Express
- /: Retrieved x-powered-by header: Express.
- http://10.247.67.116:3000 (404 Not Found)
- http://10.247.67.116:3000/robots.txt (404 Not Found)
- http://10.247.67.116:3000/sitemap.xml (404 Not Found)
- Summary   : HTML5, UncommonHeaders[access-control-allow-origin,content-security-policy,x-content-type-options], X-Powered-By[Express]

**Source References**
- `nmap`: nmap.txt:10 - |   X-Powered-By: Express
- `nikto`: nikto.txt:193 - /: Retrieved x-powered-by header: Express.
- `zap`: zap.txt:330 - Server Leaks Information via "X-Powered-By" HTTP Response Header Field(s)
- `zap`: zap.txt:330 - Server Leaks Information via "X-Powered-By" HTTP Response Header Field(s)
- `zap`: zap.txt:330 - Server Leaks Information via "X-Powered-By" HTTP Response Header Field(s)
- `whatweb`: whatweb.txt:54 - Summary   : HTML5, UncommonHeaders[access-control-allow-origin,content-security-policy,x-content-type-options], X-Powered-By[Express]

### 31. robots.txt is publicly reachable

- Risk: Low (1.1)
- Asset: 10.247.67.116:8080
- Location: /robots.txt
- Confidence: 0.99
- Reported by: dirsearch, nikto, nuclei
- Status: Confirmed

**Summary**  
10.247.67.116:8080 exposes robots.txt and Nikto noted that it contains entries worth manual review.

**Why It Matters**  
Public metadata files can disclose crawl paths or internal references that are useful during enumeration.

**Remediation**  
Review the file contents and keep only intentionally public entries that do not disclose sensitive paths or operational detail.

**Evidence**
- /robots.txt: contains 5 entries which should be manually viewed. See: https://developer.mozilla.org/en-US/docs/Glossary/Robots.txt
- [robots-txt] [http] [info] http://10.247.67.116:8080/robots.txt
- [robots-txt-endpoint] [http] [info] http://10.247.67.116:8080/robots.txt
- [01:02:45] 200 -  174B  - http://10.247.67.116:8080/robots.txt

**Source References**
- `nikto`: nikto.txt:15 - /robots.txt: contains 5 entries which should be manually viewed. See: https://developer.mozilla.org/en-US/docs/Glossary/Robots.txt
- `nuclei`: nuclei.txt:69 - [robots-txt] [http] [info] http://10.247.67.116:8080/robots.txt
- `nuclei`: nuclei.txt:70 - [robots-txt-endpoint] [http] [info] http://10.247.67.116:8080/robots.txt
- `dirsearch`: dirsearch.txt:39 - [01:02:45] 200 -  174B  - http://10.247.67.116:8080/robots.txt

## Appendix A: Informational Detections

- No informational-only detections were kept outside the main findings table.

## Appendix B: Suppressed Noise

- nmap: suppressed 2 service fingerprint lines from nmap.txt.
- zap: suppressed unsupported alert 'Information Disclosure - Suspicious Comments' from zap.txt.
- zap: suppressed unsupported alert 'Storable but Non-Cacheable Content' from zap.txt.
- zap: suppressed unsupported alert 'Modern Web Application' from zap.txt.
- zap: suppressed unsupported alert 'Cross-Origin-Embedder-Policy Header Missing or Invalid' from zap.txt.
- zap: suppressed 121 PASS-only checks from zap.txt.
- nuclei: suppressed 38 noisy or unsupported lines from nuclei.txt.
- nuclei: reviewed 29 informational lines while keeping only supported detections from nuclei.txt.
- dirsearch: suppressed 10 likely SPA fallback or fuzzing-noise hits from dirsearch.txt.
- wapiti: noted 2 skipped-request lines in wapiti.txt.
- arachni: suppressed 2 zero-issue summary blocks from arachni.txt.
- arachni: suppressed 1 crawl-noise lines from arachni.txt.
