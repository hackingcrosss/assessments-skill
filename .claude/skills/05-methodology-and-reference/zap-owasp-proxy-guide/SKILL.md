---
name: zap-owasp-proxy-guide
description: >
  OWASP ZAP setup and configuration, active/passive scanning, spider, fuzzer,
  scripting engine, authentication handling, CI/CD integration, HUD usage,
  API scan. Use when using OWASP ZAP for web application security testing.
---

# OWASP ZAP Proxy Guide

## Purpose

Provide a comprehensive guide for using OWASP ZAP (Zed Attack Proxy) for
web application security testing. This skill covers installation,
configuration, scanning modes, authentication setup, scripting, CI/CD
pipeline integration, and effective use of ZAP's full feature set for
both manual and automated testing.

## Prerequisites

- OWASP ZAP installed (https://www.zaproxy.org/download/) or Docker image
- Java 11+ runtime (bundled with installer)
- Browser configured to use ZAP proxy (default 127.0.0.1:8080)
- ZAP CA certificate installed in browser trust store
- Target application URL and testing credentials
- Written authorization for security testing
- For CI/CD: Docker and pipeline access

## Core Workflow

### Phase 1 — Installation and Configuration

Set up ZAP for security testing.

```bash
# Option 1: Docker (recommended for CI/CD)
docker pull ghcr.io/zaproxy/zaproxy:stable

# Run ZAP in daemon mode
docker run -u zap -p 8080:8080 -p 8090:8090 \
  ghcr.io/zaproxy/zaproxy:stable zap.sh -daemon \
  -host 0.0.0.0 -port 8080 \
  -config api.addrs.addr.name=".*" \
  -config api.addrs.addr.regex=true \
  -config api.key=your-api-key

# Option 2: Local installation
# Download from zaproxy.org and run
zap.sh  # Linux/macOS
# or
zap.bat  # Windows

# Configure proxy listener
# Tools > Options > Local Proxies
# Address: 127.0.0.1  Port: 8080

# Install CA certificate
# Tools > Options > Dynamic SSL Certificates > Save
# Import saved certificate into browser trust store

# Configure browser
# Set HTTP/HTTPS proxy to 127.0.0.1:8080
# Or use ZAP's built-in browser: Quick Start > Manual Explore
```

Essential configuration settings:

```
Tools > Options:

Connection:
  - Timeout: 30 seconds
  - DNS TTL: 3600 seconds
  - Use proxy chain if behind corporate proxy

Spider:
  - Max Depth: 10
  - Thread Count: 5 (adjust based on target)
  - Parse HTML forms: enabled
  - Parse robots.txt: enabled
  - Handle OData: enabled

Active Scan:
  - Thread per host: 2 (start conservative)
  - Max scan duration: 60 minutes
  - Delay in ms: 0 (increase if rate limiting)

Passive Scan:
  - Enable all rules initially
  - Disable noisy rules after initial scan

Alert Threshold:
  - Set to Medium for initial runs
  - Switch to Low for thorough testing
```

### Phase 2 — Spidering and Site Discovery

Map the application attack surface.

```bash
# Traditional Spider via GUI
# 1. Right-click target in Sites tree > Spider
# 2. Configure: recurse, scope, max depth
# 3. Monitor progress in Spider tab

# AJAX Spider for JavaScript-heavy applications
# 1. Right-click target > AJAX Spider
# 2. Select browser: Firefox or Chrome (headless)
# 3. Set max crawl depth and duration

# ZAP CLI spider
zap-cli quick-scan -s xss,sqli -r https://target.example

# ZAP API spider (when running in daemon mode)
curl "http://localhost:8080/JSON/spider/action/scan/?apikey=your-api-key&url=https://target.example&maxChildren=10&recurse=true"

# Check spider status
curl "http://localhost:8080/JSON/spider/view/status/?apikey=your-api-key&scanId=0"

# Import OpenAPI/Swagger definition
curl "http://localhost:8080/JSON/openapi/action/importUrl/?apikey=your-api-key&url=https://target.example/openapi.json"

# Import URLs from file
curl -X POST "http://localhost:8080/JSON/importUrls/action/importUrls/?apikey=your-api-key&filePath=/path/to/urls.txt"

# After spidering, review the Sites tree for:
# - All discovered endpoints
# - Form parameters and input fields
# - Different response types (HTML, JSON, XML)
# - Authentication-required pages (302 redirects)
```

### Phase 3 — Passive Scanning

Let ZAP analyze all proxied traffic for vulnerabilities without sending additional requests.

```
Passive scanning happens automatically on all proxied traffic.

Key passive scan rules:
  - Missing security headers (CSP, HSTS, X-Frame-Options)
  - Cookie security attributes (Secure, HttpOnly, SameSite)
  - Information disclosure in responses
  - Cross-domain references
  - Insecure authentication mechanisms
  - Private IP disclosure
  - Application error messages
  - Vulnerable JavaScript libraries (Retire.js integration)

Review Passive Scan Alerts:
  1. Alerts tab at bottom of ZAP
  2. Sort by Risk: High > Medium > Low > Informational
  3. Right-click alert > View in browser (to verify)
  4. Mark false positives: Right-click > Mark as False Positive

Passive Scan via API:
```

```bash
# Get passive scan alerts
curl "http://localhost:8080/JSON/alert/view/alerts/?apikey=your-api-key&baseurl=https://target.example&start=0&count=100" | jq .

# Get alert summary
curl "http://localhost:8080/JSON/alert/view/alertsSummary/?apikey=your-api-key&baseurl=https://target.example" | jq .

# Wait for passive scan to complete
curl "http://localhost:8080/JSON/pscan/view/recordsToScan/?apikey=your-api-key"
```

### Phase 4 — Active Scanning

Actively probe discovered endpoints for vulnerabilities.

```bash
# GUI Active Scan:
# 1. Right-click target URL or node in Sites tree
# 2. Select "Active Scan"
# 3. Configure scan policy (select vulnerability categories)
# 4. Set technology (if known: PHP, Java, .NET, etc.)
# 5. Start scan and monitor progress

# API Active Scan:
curl "http://localhost:8080/JSON/ascan/action/scan/?apikey=your-api-key&url=https://target.example&recurse=true&inScopeOnly=true"

# Check scan progress
curl "http://localhost:8080/JSON/ascan/view/status/?apikey=your-api-key&scanId=0"

# Scan with specific policy
curl "http://localhost:8080/JSON/ascan/action/scan/?apikey=your-api-key&url=https://target.example&scanPolicyName=SQL-Injection-Only"

# Custom scan policies:
# Analyze > Scan Policy Manager > Add
# Enable only relevant rules for focused testing:
# - SQL Injection (all variants)
# - XSS (reflected, stored, DOM)
# - Path Traversal
# - Remote File Inclusion
# - Command Injection
# - SSRF

# Active scan tuning:
# - Strength: Low (fast) / Medium / High / Insane (thorough)
# - Threshold: Low (more FP) / Medium / High (fewer FP)
# - Adjust per-rule for best results
```

### Phase 5 — Authentication Configuration

Configure ZAP to maintain authenticated sessions.

```
Form-Based Authentication:
  1. Sites > right-click context > Authentication
  2. Select: Form-based Authentication
  3. Login URL: https://target.example/login
  4. Login Request POST Data: username={%username%}&password={%password%}
  5. Set logged-in/logged-out indicators:
     - Logged-in: "Welcome" or "Dashboard" or "Logout"
     - Logged-out: "Login" or "Sign in" or "Access denied"

Session Management:
  1. Context > Session Management
  2. Select: Cookie-Based or HTTP Authentication
  3. For JWT: use Script-Based Session Management

Users:
  1. Context > Users
  2. Add user with credentials
  3. Enable "Forced User" mode for authenticated scanning

JSON/API Authentication:
  1. Select: JSON-based Authentication
  2. Login URL: https://target.example/api/auth/login
  3. POST Data: {"username":"{%username%}","password":"{%password%}"}
  4. Configure token extraction with Script-Based session management
```

```bash
# API authentication setup
# Create context
curl "http://localhost:8080/JSON/context/action/newContext/?apikey=your-api-key&contextName=target-auth"

# Set authentication method
curl "http://localhost:8080/JSON/authentication/action/setAuthenticationMethod/?apikey=your-api-key&contextId=1&authMethodName=formBasedAuthentication&authMethodConfigParams=loginUrl=https://target.example/login&loginRequestData=username%3D%7B%25username%25%7D%26password%3D%7B%25password%25%7D"

# Add user
curl "http://localhost:8080/JSON/users/action/newUser/?apikey=your-api-key&contextId=1&name=testuser"
curl "http://localhost:8080/JSON/users/action/setAuthenticationCredentials/?apikey=your-api-key&contextId=1&userId=0&authCredentialsConfigParams=username%3Dtestuser%26password%3Dtestpass"

# Enable user
curl "http://localhost:8080/JSON/users/action/setUserEnabled/?apikey=your-api-key&contextId=1&userId=0&enabled=true"
```

### Phase 6 — Fuzzer and Manual Testing

Use ZAP's fuzzer for targeted parameter testing.

```
Fuzzer Usage:
  1. Select request in History
  2. Right-click parameter value > Fuzz
  3. Highlight the value to fuzz
  4. Add payloads:
     - File: load wordlist (e.g., SecLists XSS payloads)
     - Strings: manual payload list
     - Regex: generate from pattern
     - Script: custom payload generation
  5. Configure processors:
     - URL encode
     - Base64 encode
     - Add prefix/suffix
  6. Set options:
     - Concurrent threads: 5
     - Delay: 0-100ms
     - Follow redirects: as needed
  7. Start fuzzer
  8. Sort results by response code, size, or time to find anomalies

Common Fuzzing Targets:
  - Search parameters (XSS, SQLi)
  - ID parameters (IDOR, SQLi)
  - File path parameters (LFI, path traversal)
  - Header values (Host header injection, SSRF)
  - Cookie values (session manipulation)
```

### Phase 7 — Reporting and CI/CD Integration

Generate reports and integrate ZAP into automated pipelines.

```bash
# Generate HTML report
curl "http://localhost:8080/OTHER/core/other/htmlreport/?apikey=your-api-key" > zap-report.html

# Generate XML report
curl "http://localhost:8080/OTHER/core/other/xmlreport/?apikey=your-api-key" > zap-report.xml

# Generate JSON report
curl "http://localhost:8080/JSON/alert/view/alerts/?apikey=your-api-key&baseurl=https://target.example" > zap-alerts.json

# Docker-based CI/CD scanning
# Baseline scan (passive only, safe for CI)
docker run -t ghcr.io/zaproxy/zaproxy:stable zap-baseline.py \
  -t https://target.example \
  -r baseline-report.html \
  -J baseline-report.json

# Full scan (active + passive)
docker run -t ghcr.io/zaproxy/zaproxy:stable zap-full-scan.py \
  -t https://target.example \
  -r full-report.html \
  -J full-report.json

# API scan with OpenAPI definition
docker run -t ghcr.io/zaproxy/zaproxy:stable zap-api-scan.py \
  -t https://target.example/openapi.json \
  -f openapi \
  -r api-report.html

# GraphQL scan
docker run -t ghcr.io/zaproxy/zaproxy:stable zap-api-scan.py \
  -t https://target.example/graphql \
  -f graphql \
  -r graphql-report.html

# GitHub Actions integration
# .github/workflows/zap-scan.yml
# uses: zaproxy/action-baseline@v0.10.0
# with:
#   target: 'https://target.example'
#   rules_file_name: '.zap-rules.tsv'
```

## Quick Reference

| Feature          | Access Method                       | Use Case                    |
|------------------|-------------------------------------|-----------------------------|
| Spider           | Right-click > Spider                | Site discovery              |
| AJAX Spider      | Right-click > AJAX Spider           | JS-heavy app crawling       |
| Passive Scan     | Automatic on proxied traffic        | Low-risk vulnerability ID   |
| Active Scan      | Right-click > Active Scan           | Thorough vulnerability scan |
| Fuzzer           | Right-click param > Fuzz            | Targeted input testing      |
| Forced Browse    | Tools > Forced Browse               | Directory brute-force       |
| Break/Intercept  | Green circle button (top bar)       | Request/response modification|
| Scripts          | Scripts tab                         | Custom automation           |
| zap-baseline.py  | Docker command                      | CI/CD passive scan          |
| zap-full-scan.py | Docker command                      | CI/CD full scan             |
| zap-api-scan.py  | Docker command                      | API-focused scanning        |

## Constraints

- Active scanning generates significant traffic — coordinate with the target owner
- Authentication configuration can be complex for JWT/token-based apps
- AJAX Spider requires browser installation (Firefox/Chrome) or headless mode
- Active scan duration depends on application size and scan policy — set time limits
- False positive rates vary by rule — verify all High/Critical findings manually
- ZAP's active scanner is slower than commercial alternatives for large applications
- Scripting engine supports JavaScript, Python (Jython), and Groovy — choose based on team skills
- CI/CD baseline scans are passive only — they will not find injection vulnerabilities
- Docker-based scans have limited persistence — export results before container stops
- ZAP API key must be protected; do not expose in public CI/CD logs
