---
name: caido-testing-guide
description: >
  Caido web proxy setup, request interception, replay, HTTPQL query syntax,
  workflow automation, scope configuration, findings management, comparison
  with Burp Suite. Use when using Caido as a web application security
  testing proxy.
---

# Caido Testing Guide

## Purpose

Provide a practical guide for using Caido as a web application security
testing proxy. This skill covers installation, configuration, request
interception and modification, HTTPQL queries for traffic analysis,
workflow automation, and integration into penetration testing workflows
as a modern alternative or complement to Burp Suite.

## Prerequisites

- Caido installed (https://caido.io) — available for Linux, macOS, Windows
- Modern browser configured to use Caido as its HTTP proxy
- Caido CA certificate installed in browser/system trust store
- Target web application accessible through the proxy
- Written authorization for testing the target application
- Basic understanding of HTTP protocol and web security concepts

## Core Workflow

### Phase 1 — Installation and Initial Configuration

Set up Caido and configure your testing environment.

```bash
# Install Caido (Linux)
# Download from https://caido.io/download
chmod +x caido-linux
./caido-linux

# Default proxy listener: 127.0.0.1:8080
# Web interface: http://127.0.0.1:8080

# Configure browser proxy (Firefox recommended)
# Settings > Network Settings > Manual proxy
# HTTP Proxy: 127.0.0.1  Port: 8080
# Check: "Also use this proxy for HTTPS"

# Or use browser with proxy flag
chromium --proxy-server="http://127.0.0.1:8080" &
firefox -P caido-profile &

# Install CA certificate
# 1. Navigate to http://caido.localhost in proxied browser
# 2. Download CA certificate
# 3. Import into browser certificate store
#    Firefox: Settings > Privacy & Security > Certificates > Import
#    Chrome: Settings > Privacy and Security > Security > Manage certificates

# Alternative: system-wide CA trust (Linux)
sudo cp caido-ca.pem /usr/local/share/ca-certificates/caido-ca.crt
sudo update-ca-certificates

# Configure upstream proxy (if testing through corporate proxy)
# Settings > Network > Upstream Proxy > Set host:port
```

Configure proxy settings:

```
Proxy Listeners:
  - Default: 127.0.0.1:8080
  - Add additional: 127.0.0.1:8081 (for second browser)

TLS Settings:
  - Enable TLS passthrough for hosts you don't need to inspect
  - Add passthrough entries for CDN/analytics domains to reduce noise

Connection Settings:
  - HTTP/2 support: enabled by default
  - WebSocket interception: enabled
```

### Phase 2 — Scope Configuration and Traffic Capture

Define the testing scope to focus on relevant traffic.

```
Scope Configuration (Settings > Scope):

Include Rules:
  - Host: target.example.com
  - Host: api.target.example.com
  - Host: *.target.example.com  (wildcard for subdomains)

Exclude Rules:
  - Host: analytics.google.com
  - Host: cdn.jsdelivr.net
  - Host: fonts.googleapis.com
  - Path: /static/*
  - Path: *.woff2
  - Path: *.png
  - Path: *.jpg
```

Traffic capture strategies:

```
1. Browse the application thoroughly with scope active
2. Exercise all functionality: login, CRUD operations, file uploads
3. Test all user roles in sequence
4. Navigate through all URL paths
5. Trigger error conditions (404, 500, validation errors)
6. Interact with forms, search features, API calls
```

Monitor the HTTP History for requests appearing in scope.
The Sitemap builds automatically as you browse.

### Phase 3 — Request Interception and Modification

Use the Intercept feature to modify requests and responses in real-time.

```
Intercept Configuration:
  - Enable: toggle intercept on/off
  - Match rules: intercept only requests matching criteria
    - Method: POST, PUT, DELETE (skip GET to reduce noise)
    - Host: target.example.com
    - Path contains: /api/

Intercept Workflow:
  1. Enable intercept
  2. Perform action in browser
  3. Request appears in intercept queue
  4. Modify headers, body, or parameters
  5. Forward or drop the request
  6. Optionally intercept the response too
```

Common modifications during testing:

```
Authentication Testing:
  - Remove Authorization header → test for unauthenticated access
  - Change Bearer token → test horizontal privilege escalation
  - Modify cookie session ID → test session handling

Input Validation:
  - Change Content-Type header
  - Inject SQL/XSS payloads in parameters
  - Modify hidden form fields
  - Change numeric IDs for IDOR testing

Access Control:
  - Change user ID in request body/path
  - Modify role claims in JWT (combine with JWT tools)
  - Remove CSRF tokens to test enforcement
```

### Phase 4 — HTTPQL Queries for Traffic Analysis

Use HTTPQL to query captured traffic for security-relevant patterns.

```
# Basic HTTPQL syntax for request analysis

# Find all POST requests to API endpoints
req.method = "POST" AND req.host = "target.example.com" AND req.path LIKE "/api/%"

# Find requests with specific response codes
resp.code = 200 AND req.path LIKE "/api/admin%"

# Find requests containing tokens in URL (insecure)
req.raw LIKE "%token=%" OR req.raw LIKE "%api_key=%"

# Find responses containing email addresses
resp.raw LIKE "%@%.com%" AND req.host = "target.example.com"

# Find large responses (potential data exposure)
resp.length > 10000 AND req.path LIKE "/api/%"

# Find redirect responses
resp.code >= 300 AND resp.code < 400

# Find error responses (information disclosure)
resp.code >= 500

# Find requests with specific headers
req.raw LIKE "%X-Forwarded-For%"

# Find JSON responses
resp.raw LIKE "%application/json%"

# Find requests to authentication endpoints
req.path LIKE "%login%" OR req.path LIKE "%auth%" OR req.path LIKE "%token%"

# Find requests with file upload content types
req.raw LIKE "%multipart/form-data%"

# Find WebSocket upgrade requests
req.raw LIKE "%Upgrade: websocket%"

# Find responses missing security headers
# (Check specific responses in detail view)
resp.code = 200 AND req.path = "/"
```

### Phase 5 — Replay and Fuzzing

Use the Replay feature for manual request manipulation and automated testing.

```
Replay Workflow:
  1. Right-click request in HTTP History > Send to Replay
  2. Modify the request as needed
  3. Click Send to execute
  4. Compare response with original
  5. Use tabs to maintain multiple replay sessions

Replay Testing Scenarios:

Authentication Bypass:
  - Remove auth headers and replay
  - Swap tokens between users and replay
  - Modify JWT claims and replay

IDOR Testing:
  - Change resource IDs sequentially
  - Iterate through user IDs in the path or body
  - Compare response sizes to identify accessible resources

Parameter Tampering:
  - Modify prices, quantities, discount codes
  - Change boolean flags (isAdmin, verified, etc.)
  - Test boundary values (0, -1, MAX_INT, empty)
```

Automate with Caido's Automate feature:

```
Automate Configuration:
  1. Select a base request from HTTP History
  2. Mark injection points (highlight parameter values)
  3. Choose payload source:
     - Custom list (paste or import wordlist)
     - Numeric range (for ID enumeration)
     - File (load from wordlist file)
  4. Configure concurrency (start low: 1-5 threads)
  5. Set match conditions to highlight interesting responses
  6. Launch and monitor results

Common Automation Tasks:
  - Directory/path brute-force with wordlists
  - Parameter value fuzzing (SQLi, XSS payloads)
  - ID enumeration for IDOR testing
  - Username enumeration via response differences
  - Virtual host discovery via Host header fuzzing
```

### Phase 6 — Workflow Automation and Plugins

Leverage Caido's workflow system for repeatable testing patterns.

```
Workflows allow chaining actions:

Example: Auto-replace Authorization header
  Trigger: Request matches scope
  Action: Replace header value with current test token
  Use case: Quickly switch between user contexts

Example: Auto-log sensitive responses
  Trigger: Response contains "password" OR "secret" OR "token"
  Action: Tag request as "sensitive-data"
  Use case: Identify information disclosure

Example: Auto-detect error conditions
  Trigger: Response code >= 500
  Action: Tag as "server-error" and add to findings
  Use case: Track application errors during testing

Workflow Steps:
  1. Navigate to Workflows section
  2. Create new workflow with descriptive name
  3. Define trigger conditions (request/response matching)
  4. Define actions (modify, tag, log, forward)
  5. Activate workflow and test
```

Project organization:

```
Findings Management:
  1. Tag interesting requests during testing
  2. Use consistent tag naming: vuln-xss, vuln-sqli, vuln-idor, info-disclosure
  3. Add notes to tagged requests with reproduction details
  4. Export findings for report writing

Session Management:
  - Save project files regularly
  - Use separate projects for different targets
  - Export HTTP History for evidence preservation
```

### Phase 7 — Advanced Techniques and Integration

```
Comparison with Burp Suite:
  Feature              | Caido                    | Burp Suite
  Proxy                | Built-in, fast           | Built-in, mature
  Intercept            | Clean UI, filters        | Mature, regex support
  Repeater/Replay      | Tab-based, fast          | Tab-based, mature
  Scanner              | Growing capability       | Industry standard
  Extensions           | Plugin system (growing)  | BApp Store (extensive)
  Scripting            | Workflows, JS plugins    | Python/Java extensions
  Performance          | Lightweight, fast        | Heavier, Java-based
  Query Language       | HTTPQL (structured)      | Search (regex-based)
  Price                | Free tier available      | Community/Pro editions

Integration with CLI tools:

# Export requests for command-line testing
# Right-click > Copy as cURL
# Then use in terminal:
curl -X POST 'https://target.example/api/login' \
  -H 'Content-Type: application/json' \
  -d '{"username":"test","password":"test"}'

# Import results from external tools
# Use Caido's API for automation
# Caido exposes a GraphQL API for programmatic interaction

# Chain with other tools:
# 1. Discover endpoints with ffuf/httpx
# 2. Import interesting endpoints into Caido for manual testing
# 3. Use Replay for detailed analysis
# 4. Document findings with tags and notes

# Caido CLI usage (if available)
caido-cli project create --name "target-pentest"
caido-cli export --format har --output traffic.har
```

## Quick Reference

| Feature             | Access                    | Use Case                   |
|---------------------|---------------------------|----------------------------|
| HTTP History        | Main view                 | Browse all captured traffic |
| Intercept           | Intercept tab             | Modify requests in flight  |
| Replay              | Right-click > Replay      | Manual request testing     |
| Automate            | Right-click > Automate    | Automated fuzzing          |
| Sitemap             | Sitemap tab               | Application mapping        |
| Search (HTTPQL)     | Search bar                | Query traffic patterns     |
| Workflows           | Workflows tab             | Automated actions          |
| Scope               | Settings > Scope          | Focus on target only       |
| Findings            | Tags / Notes              | Track vulnerabilities      |
| Export              | Right-click > Copy as     | CLI integration            |

## Constraints

- Caido is newer than Burp Suite; some advanced features may still be maturing
- Plugin/extension ecosystem is smaller than Burp Suite's BApp Store
- Active scanning capabilities may be less comprehensive than Burp Scanner
- HTTPQL syntax differs from Burp's search — learn the specific syntax
- WebSocket support may vary by version — verify for your use case
- Ensure the CA certificate is properly installed to avoid TLS errors
- Save projects frequently; crashes can lose unsaved traffic
- Performance can degrade with very large traffic captures — use scope filters
- Some enterprise applications may detect and block proxy CA certificates
- Always verify intercepted traffic is within the authorized testing scope
