---
name: sop-and-browser-security-reference
description: >
  Same-origin policy details, cross-origin mechanisms (CORS, postMessage,
  JSONP), browser security model, site isolation, cookie SameSite, Spectre
  mitigations, COOP/COEP/CORP headers. Use when needing browser security
  model reference for web security testing.
---

# SOP and Browser Security Reference

## Purpose

Provide a comprehensive reference for the browser security model including
the Same-Origin Policy (SOP), cross-origin communication mechanisms, and
modern browser security features. Understanding these fundamentals is
essential for identifying and exploiting web vulnerabilities that rely on
cross-origin interactions.

## Prerequisites

- Modern browser (Chrome and Firefox) with developer tools
- cURL for header analysis
- Understanding of HTTP, HTML, JavaScript, and CSS
- Burp Suite or Caido for request interception
- Written authorization for the target application
- Knowledge of DOM APIs and JavaScript execution contexts

## Core Workflow

### Phase 1 — Same-Origin Policy Fundamentals

Understand what SOP controls and how origin is defined.

```
Origin Definition:
  scheme + host + port = origin
  
  https://example.com:443  — scheme: https, host: example.com, port: 443
  http://example.com:80    — different origin (different scheme)
  https://sub.example.com  — different origin (different host)
  https://example.com:8443 — different origin (different port)

SOP Controls:
  - JavaScript cannot read cross-origin DOM
  - JavaScript cannot read cross-origin HTTP responses (without CORS)
  - JavaScript cannot read cross-origin cookies (without proper access)
  - Cookies are scoped by domain/path, not strict origin

SOP Does NOT Prevent:
  - Loading cross-origin images (<img>)
  - Loading cross-origin scripts (<script>)
  - Loading cross-origin stylesheets (<link>)
  - Loading cross-origin fonts (<link>)
  - Submitting cross-origin forms (<form>)
  - Embedding cross-origin frames (<iframe>)
  - Making cross-origin requests (fetch/XHR — blocked response reading only)
```

```bash
# Verify SOP enforcement via browser console
# Open https://example.com console:
# fetch('https://other-site.com/api/data')
#   .then(r => r.text())
#   .then(console.log)
#   .catch(e => console.log('SOP blocked:', e.message))

# Test what cross-origin operations succeed
# Load cross-origin image: <img src="https://other.com/img.png"> — WORKS
# Read cross-origin image pixels (via canvas): BLOCKED (tainted canvas)
# Load cross-origin script: <script src="https://other.com/script.js"> — WORKS
# Read cross-origin iframe content: BLOCKED (DOMException)

# Check origin of current page
python3 -c "
from urllib.parse import urlparse
urls = [
    'https://example.com/path',
    'https://example.com:443/path',
    'http://example.com/path',
    'https://sub.example.com/path',
    'https://example.com:8443/path',
]
for url in urls:
    p = urlparse(url)
    port = p.port or (443 if p.scheme == 'https' else 80)
    print(f'{url} -> origin: {p.scheme}://{p.hostname}:{port}')
"
```

### Phase 2 — Cross-Origin Communication Mechanisms

Understand and test legitimate cross-origin communication channels.

```javascript
// === postMessage ===
// Sender (https://sender.example):
window.opener.postMessage({action: 'data', value: 'sensitive'}, 'https://receiver.example');

// Receiver (https://receiver.example):
window.addEventListener('message', function(event) {
  // SECURITY: Must validate origin
  if (event.origin !== 'https://sender.example') return;
  console.log('Received:', event.data);
});

// postMessage security testing:
// 1. Check if origin is validated
// 2. Check if * is used as target origin
// 3. Check if message data is sanitized
// 4. Check if eval or innerHTML is used on message data
```

```bash
# Test for insecure postMessage handlers
# Search for postMessage listeners in JavaScript
curl -s https://target.example/ | grep -oP 'addEventListener\s*\(\s*["\x27]message' 

# Search for postMessage senders
curl -s https://target.example/ | grep -oP 'postMessage\s*\('

# Check for wildcard target origin
curl -s https://target.example/ | grep -oP "postMessage\([^)]*,\s*['\"]\\*['\"]"

# === JSONP ===
# JSONP callback parameter testing
curl -s "https://target.example/api/data?callback=test"
# If response is: test({...data...}) — JSONP is available
# JSONP bypasses SOP because <script> loads are cross-origin allowed

# Test JSONP for sensitive data exposure
curl -s "https://target.example/api/user?callback=steal" \
  -H "Cookie: session=$SESSION"

# === CORS ===
# See cors-testing-methodology skill for detailed CORS testing

# === document.domain ===
# Legacy mechanism: both pages set document.domain to common parent
# example.com page sets: document.domain = 'example.com'
# sub.example.com page sets: document.domain = 'example.com'
# Then they share the same origin

# Check for document.domain usage
curl -s https://target.example/ | grep "document.domain"
```

### Phase 3 — Cookie Security and SameSite

Test cookie scoping and SameSite enforcement.

```bash
# Analyze cookie attributes
curl -sI https://target.example/ | grep -i "set-cookie"

# Cookie scoping rules:
# Domain=.example.com — sent to all subdomains
# Domain=sub.example.com — sent only to that subdomain
# No Domain attribute — sent only to the exact host (most restrictive)
# Path=/admin — sent only to /admin and sub-paths

# SameSite attribute testing
# SameSite=Strict — cookie never sent on cross-site requests
# SameSite=Lax — cookie sent on top-level navigations (GET only)
# SameSite=None; Secure — cookie always sent (requires Secure flag)
# No SameSite — browser default (Lax in modern browsers)

# Test SameSite=Lax behavior
# Lax allows cookies on top-level GET navigations from cross-site
# Test: form POST from cross-origin (should be blocked with Lax)
# Test: link click from cross-origin (should be allowed with Lax)

# Check cookie scope across subdomains
curl -sI https://target.example/ | grep -i "set-cookie" | grep -i "domain"
curl -sI https://sub.target.example/ | grep -i "set-cookie" | grep -i "domain"

# Check for cookie overwrite via subdomain
# If Domain=.target.example, any subdomain can set/overwrite the cookie
# This enables session fixation from compromised subdomains

# Test __Host- and __Secure- cookie prefixes
curl -sI https://target.example/ | grep -iE "__host-|__secure-"
# __Host-: Secure, no Domain, Path=/
# __Secure-: must have Secure flag

# Verify cookies are not sent over HTTP
curl -sI http://target.example/ 2>/dev/null | grep -i "set-cookie"
```

### Phase 4 — Modern Browser Security Headers

Test COOP, COEP, CORP, and related headers.

```bash
# Cross-Origin-Opener-Policy (COOP)
# Controls whether the document can share a browsing context with cross-origin documents
curl -sI https://target.example/ | grep -i "cross-origin-opener-policy"
# same-origin: isolates browsing context from cross-origin openers
# same-origin-allow-popups: allows popups to retain opener reference
# unsafe-none: no restrictions (default)

# Cross-Origin-Embedder-Policy (COEP)
# Controls cross-origin resources embedded in the document
curl -sI https://target.example/ | grep -i "cross-origin-embedder-policy"
# require-corp: all cross-origin resources must opt-in via CORP or CORS
# credentialless: cross-origin no-CORS requests omit credentials
# unsafe-none: no restrictions (default)

# Cross-Origin-Resource-Policy (CORP)
# Controls who can load this resource
curl -sI https://target.example/api/data | grep -i "cross-origin-resource-policy"
# same-origin: only same-origin pages can load this resource
# same-site: only same-site pages can load this resource
# cross-origin: anyone can load this resource

# COOP + COEP together enable cross-origin isolation
# This is required for SharedArrayBuffer and high-resolution timers
# Which are needed for Spectre-style attacks
curl -sI https://target.example/ | grep -iE "cross-origin-(opener|embedder)-policy"

# Check if cross-origin isolation is enabled (browser console)
# self.crossOriginIsolated — returns true/false
# If true, SharedArrayBuffer and performance.now() high-res are available

# Permissions-Policy (formerly Feature-Policy)
curl -sI https://target.example/ | grep -i "permissions-policy"
# Controls which browser features are available
# camera=(), microphone=(), geolocation=(), payment=(), etc.

# Referrer-Policy
curl -sI https://target.example/ | grep -i "referrer-policy"
# no-referrer, same-origin, strict-origin-when-cross-origin (recommended)
# Important for preventing token leakage via Referer header

# Check all browser security headers at once
for header in "cross-origin-opener-policy" "cross-origin-embedder-policy" \
  "cross-origin-resource-policy" "permissions-policy" "referrer-policy" \
  "strict-transport-security" "x-frame-options" "x-content-type-options" \
  "content-security-policy"; do
  VALUE=$(curl -sI https://target.example/ | grep -i "^${header}:" | head -1)
  echo "${header}: ${VALUE:-MISSING}"
done
```

### Phase 5 — Site Isolation and Process-Level Security

Understand browser process isolation and its security implications.

```
Site Isolation (Chrome):
  - Each site gets its own renderer process
  - Prevents Spectre-style cross-site data leaks
  - Enforced since Chrome 67+ by default
  - "Site" = scheme + eTLD+1 (e.g., https://example.com)

Process Isolation Impact on Security Testing:
  - Spectre attacks are mitigated across site boundaries
  - Cross-site timing attacks are harder but not eliminated
  - SharedArrayBuffer only available in cross-origin-isolated contexts
  - postMessage between cross-site frames goes through IPC

Origin-Agent-Cluster Header:
  - Opt-in to per-origin (not per-site) process isolation
  - Prevents document.domain-based origin relaxation
```

```bash
# Check for Origin-Agent-Cluster
curl -sI https://target.example/ | grep -i "origin-agent-cluster"

# Test if document.domain is effective (when Origin-Agent-Cluster is not set)
# From browser console on sub.target.example:
# document.domain = 'target.example'
# Access parent frame at target.example

# Check for Spectre mitigations
# If COOP + COEP are not set, SharedArrayBuffer should be unavailable
# Browser console:
# typeof SharedArrayBuffer  // "undefined" if mitigated
# performance.now()  // Check resolution (should be ~100us without isolation)
```

### Phase 6 — Clickjacking and Frame Security

Test frame-based attack protections.

```bash
# Check X-Frame-Options
curl -sI https://target.example/ | grep -i "x-frame-options"
# DENY — cannot be framed by anyone
# SAMEORIGIN — only same-origin framing
# ALLOW-FROM uri — only specific origin (deprecated, limited support)

# Check CSP frame-ancestors (overrides X-Frame-Options)
curl -sI https://target.example/ | grep -i "content-security-policy" | \
  grep -oP "frame-ancestors[^;]+"

# Test framing
cat << 'EOF' > frame-test.html
<html>
<body>
<h1>Clickjacking Test</h1>
<iframe src="https://target.example/sensitive-action" 
  width="800" height="600" 
  style="opacity: 0.5;">
</iframe>
</body>
</html>
EOF

# Check if framing works (browser test required)
# If the page loads in the iframe, clickjacking is possible

# Test frame-ancestors with different origins
# CSP frame-ancestors 'self' https://trusted.example
# Try framing from untrusted origin

# Check for double framing bypass
# X-Frame-Options: SAMEORIGIN only checks immediate parent
# Attacker -> Trusted -> Target may bypass in some browsers
# CSP frame-ancestors checks all ancestor frames

# Sandbox attribute on frames
# <iframe sandbox="allow-scripts allow-forms"> restricts the frame
# Check if target uses sandbox attribute on embedded content
curl -s https://target.example/ | grep -oP 'sandbox="[^"]*"'
```

### Phase 7 — Advanced Browser Security Testing

Test modern browser security features and their effectiveness.

```bash
# X-Content-Type-Options
curl -sI https://target.example/ | grep -i "x-content-type-options"
# nosniff: prevents MIME type sniffing
# Without nosniff, browser may execute JS from non-JS content types

# Test MIME sniffing behavior
# Upload a file with .txt extension but containing HTML/JS
# Without nosniff, browser may render it as HTML

# HSTS (HTTP Strict Transport Security)
curl -sI https://target.example/ | grep -i "strict-transport-security"
# max-age: duration in seconds
# includeSubDomains: apply to all subdomains
# preload: eligible for browser HSTS preload list

# Check HSTS preload list
# https://hstspreload.org/?domain=target.example

# Test HTTP to HTTPS upgrade behavior
curl -sI http://target.example/ 2>/dev/null | head -5
# Should redirect to HTTPS

# Test for mixed content
curl -s https://target.example/ | grep -oP 'http://[^"]+' | head -20

# Subresource Integrity (SRI)
curl -s https://target.example/ | grep -oP 'integrity="[^"]*"'
# SRI ensures CDN-hosted scripts haven't been tampered with

# Generate SRI hash for verification
curl -s https://cdn.example/script.js | openssl dgst -sha384 -binary | base64

# DNS Prefetch Control
curl -sI https://target.example/ | grep -i "x-dns-prefetch-control"
# off: prevents DNS prefetching of links (prevents DNS-based data exfiltration)

# Compile full browser security header report
echo "=== Browser Security Header Report ==="
HEADERS=(
  "strict-transport-security"
  "content-security-policy"
  "x-frame-options"
  "x-content-type-options"
  "referrer-policy"
  "permissions-policy"
  "cross-origin-opener-policy"
  "cross-origin-embedder-policy"
  "cross-origin-resource-policy"
  "x-dns-prefetch-control"
  "origin-agent-cluster"
)
for h in "${HEADERS[@]}"; do
  VAL=$(curl -sI https://target.example/ | grep -i "^$h:" | sed "s/^$h: //i" | tr -d '\r')
  if [ -n "$VAL" ]; then
    echo "[OK] $h: $VAL"
  else
    echo "[MISSING] $h"
  fi
done
```

## Quick Reference

| Security Feature     | Header/Mechanism                    | Protects Against           |
|----------------------|-------------------------------------|----------------------------|
| Same-Origin Policy   | Built-in browser policy             | Cross-origin data access   |
| CORS                 | Access-Control-Allow-Origin         | Controlled cross-origin    |
| CSP                  | Content-Security-Policy             | XSS, injection             |
| HSTS                 | Strict-Transport-Security           | SSL stripping              |
| X-Frame-Options      | X-Frame-Options / frame-ancestors   | Clickjacking               |
| SameSite Cookies     | Set-Cookie: SameSite=               | CSRF                       |
| COOP                 | Cross-Origin-Opener-Policy          | Window handle leaks        |
| COEP                 | Cross-Origin-Embedder-Policy        | Cross-origin data leaks    |
| CORP                 | Cross-Origin-Resource-Policy        | Unauthorized embedding     |
| X-Content-Type       | X-Content-Type-Options: nosniff     | MIME sniffing attacks      |
| Referrer-Policy      | Referrer-Policy                     | URL leakage via Referer    |
| SRI                  | integrity= attribute on scripts     | CDN compromise             |

## Constraints

- SOP enforcement varies slightly between browsers; test on multiple browsers
- document.domain is deprecated and being removed from browsers
- JSONP is a legacy pattern; most modern APIs use CORS instead
- SameSite=Lax is the default in modern browsers; old browsers may not enforce it
- COOP/COEP break many existing web pages; adoption is still limited
- Site isolation is not a guarantee against all Spectre variants
- X-Frame-Options ALLOW-FROM is not supported in modern browsers; use CSP frame-ancestors
- Cookie prefixes (__Host-, __Secure-) are only enforced on HTTPS
- postMessage security depends entirely on the receiver's origin validation
- Browser security model is evolving; verify current behavior against latest browser versions
