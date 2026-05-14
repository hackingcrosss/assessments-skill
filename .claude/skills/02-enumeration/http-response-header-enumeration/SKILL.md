---
name: http-response-header-enumeration
description: >
  Systematic enumeration of all HTTP response headers for information leakage including
  Server, X-Powered-By, X-AspNet-Version, X-Debug, custom headers, security header gaps,
  and technology disclosure. Use when enumerating web application response headers for
  information disclosure.
---

# HTTP Response Header Enumeration

## Purpose

Systematically collect, analyze, and document all HTTP response headers across every
reachable endpoint of the target application. Headers reveal server technology stacks,
framework versions, caching behavior, internal hostnames, debug flags, and missing
security controls. This intelligence feeds directly into attack surface mapping and
vulnerability identification.

## Prerequisites

- Authorized scope with target URLs confirmed
- curl (7.x+), wget, or httpie installed
- Burp Suite Community/Pro or OWASP ZAP configured as intercepting proxy
- Python 3.8+ with `requests` library for scripting
- Nmap with http-headers NSE script
- securityheaders.com access for baseline comparison
- A wordlist of common endpoints (e.g., SecLists Web-Content)

## Core Workflow

### Phase 1 -- Baseline Header Collection

Capture default response headers from the root and key entry points.

```bash
# Verbose curl to capture all response headers
curl -sS -D - -o /dev/null https://TARGET/

# Include request headers in output for correlation
curl -vvv https://TARGET/ 2>&1 | grep -E "^[<>]"

# Capture headers with httpie for readable output
http --print=Hh https://TARGET/

# Multiple endpoints in batch
for path in / /login /api /api/v1 /admin /health /robots.txt; do
  echo "=== $path ==="
  curl -sS -D - -o /dev/null "https://TARGET${path}" 2>/dev/null
  echo ""
done
```

Record the full header set including status line, all standard headers, and any
non-standard headers prefixed with X- or custom prefixes.

### Phase 2 -- Technology Disclosure Header Analysis

Identify headers that leak technology stack details.

```bash
# Extract technology-revealing headers
curl -sI https://TARGET/ | grep -iE "^(server|x-powered-by|x-aspnet|x-generator|x-drupal|x-framework|x-runtime|x-version|x-owa-version|x-fe-server|x-backend|x-debug|x-cf-|via|x-varnish|x-cache|x-amz|x-azure|x-goog)"

# Nmap http-headers script for quick enumeration
nmap -p 80,443 --script http-headers TARGET

# Check for server version in different HTTP methods
for method in GET HEAD POST OPTIONS TRACE PUT DELETE PATCH; do
  echo "=== $method ==="
  curl -sI -X "$method" https://TARGET/ 2>/dev/null | grep -i "server\|x-powered"
done
```

Common technology disclosure headers to look for:

| Header | Reveals |
|--------|---------|
| Server | Web server software and version |
| X-Powered-By | Application framework (PHP, ASP.NET, Express) |
| X-AspNet-Version | .NET framework version |
| X-AspNetMvc-Version | ASP.NET MVC version |
| X-Generator | CMS platform (WordPress, Drupal) |
| X-Drupal-Cache | Drupal CMS presence |
| X-Runtime | Ruby on Rails processing time |
| X-Request-Id | Framework-generated request tracing |
| Via | Proxy/CDN intermediaries |
| X-Varnish | Varnish cache presence |
| X-Cache | CDN caching layer presence |

### Phase 3 -- Security Header Gap Analysis

Evaluate presence and correctness of defensive security headers.

```bash
# Check all security headers at once
curl -sI https://TARGET/ | grep -iE "^(strict-transport|content-security-policy|x-frame-options|x-content-type|x-xss-protection|referrer-policy|permissions-policy|cross-origin-opener|cross-origin-embedder|cross-origin-resource|feature-policy|expect-ct|public-key-pins)"

# Use securityheaders.com API equivalent check
python3 -c "
import requests
r = requests.get('https://TARGET/', verify=True, allow_redirects=True)
security_headers = [
    'Strict-Transport-Security', 'Content-Security-Policy',
    'X-Frame-Options', 'X-Content-Type-Options',
    'Referrer-Policy', 'Permissions-Policy',
    'Cross-Origin-Opener-Policy', 'Cross-Origin-Embedder-Policy',
    'Cross-Origin-Resource-Policy'
]
for h in security_headers:
    val = r.headers.get(h, 'MISSING')
    status = 'PRESENT' if val != 'MISSING' else 'MISSING'
    print(f'[{status}] {h}: {val}')
"
```

Flag any missing or misconfigured security headers as potential findings.

### Phase 4 -- Endpoint-Specific Header Variation

Different endpoints often return different header sets revealing internal routing.

```bash
# Compare headers across multiple endpoints
python3 -c "
import requests

endpoints = ['/', '/login', '/api/v1/users', '/admin', '/static/main.js',
             '/healthcheck', '/robots.txt', '/sitemap.xml', '/.well-known/security.txt']
target = 'https://TARGET'
all_headers = {}

for ep in endpoints:
    try:
        r = requests.get(f'{target}{ep}', allow_redirects=False, timeout=10)
        headers = dict(r.headers)
        all_headers[ep] = headers
        unique = set(headers.keys())
        print(f'\n=== {ep} (HTTP {r.status_code}) ===')
        for k, v in sorted(headers.items()):
            print(f'  {k}: {v[:80]}')
    except Exception as e:
        print(f'\n=== {ep} === ERROR: {e}')

# Find headers unique to specific endpoints
all_keys = set()
for h in all_headers.values():
    all_keys.update(h.keys())
print('\n=== HEADER MATRIX ===')
for key in sorted(all_keys):
    present_in = [ep for ep, h in all_headers.items() if key in h]
    if len(present_in) < len(all_headers):
        print(f'{key}: present in {len(present_in)}/{len(all_headers)} endpoints')
"
```

### Phase 5 -- Error and Edge Case Header Collection

Error responses often include additional debug or diagnostic headers.

```bash
# Trigger various error conditions and capture headers
# 404 Not Found
curl -sI https://TARGET/nonexistent-path-abc123

# 405 Method Not Allowed
curl -sI -X DELETE https://TARGET/

# 500 Internal Server Error (malformed input)
curl -sI -H "Content-Type: application/json" -d '{"broken":' https://TARGET/api

# 413 Payload Too Large
python3 -c "import requests; r=requests.post('https://TARGET/api', data='A'*10000000); print(dict(r.headers))"

# 401/403 responses
curl -sI https://TARGET/admin
curl -sI -H "Authorization: Bearer invalid" https://TARGET/api/v1/me

# Trigger different status codes via path manipulation
for code in 400 401 403 404 500 502 503; do
  echo "=== Forcing $code ==="
  curl -sI "https://TARGET/%00" 2>/dev/null | head -1
done
```

Debug headers commonly exposed in error responses: X-Debug-Token, X-Debug-Token-Link,
X-Error-Message, X-Error-Detail, X-Trace-Id, X-Request-Id.

### Phase 6 -- Conditional and Caching Header Analysis

Analyze caching behavior for potential information leakage and poisoning vectors.

```bash
# Check caching headers
curl -sI https://TARGET/ | grep -iE "^(cache-control|expires|pragma|etag|last-modified|age|x-cache|x-cache-hit|x-served-by|x-timer|vary|cdn-cache)"

# Test cache key behavior with varied headers
curl -sI -H "X-Forwarded-Host: evil.com" https://TARGET/
curl -sI -H "X-Original-URL: /admin" https://TARGET/
curl -sI -H "X-Rewrite-URL: /admin" https://TARGET/

# ETag analysis for content fingerprinting
curl -sI https://TARGET/ | grep -i etag
# Weak ETags may reveal inode/size/timestamp
# Format: W/"<inode>-<size>-<timestamp>" on Apache
```

### Phase 7 -- Custom and Non-Standard Header Documentation

Enumerate all custom headers and correlate with known applications and frameworks.

```bash
# Extract all non-standard headers
curl -sI https://TARGET/ | grep -ivE "^(HTTP/|date:|content-type:|content-length:|connection:|keep-alive:|server:|cache-control:|expires:|pragma:|etag:|last-modified:|vary:|accept-ranges:|transfer-encoding:|set-cookie:)" | sort

# Crawl and aggregate unique headers across the site
python3 -c "
import requests
from urllib.parse import urljoin
from collections import defaultdict

target = 'https://TARGET'
seen_headers = defaultdict(set)
paths = ['/', '/login', '/api', '/api/v1', '/api/v2', '/graphql',
         '/health', '/status', '/admin', '/dashboard', '/search',
         '/favicon.ico', '/manifest.json', '/sw.js']

for path in paths:
    try:
        r = requests.get(urljoin(target, path), allow_redirects=False, timeout=10)
        for k, v in r.headers.items():
            seen_headers[k].add(f'{path} -> {v[:60]}')
    except:
        pass

print('=== ALL UNIQUE RESPONSE HEADERS ===')
for header in sorted(seen_headers.keys(), key=str.lower):
    print(f'\n{header} (seen in {len(seen_headers[header])} responses):')
    for val in list(seen_headers[header])[:3]:
        print(f'  {val}')
"
```

## Quick Reference

| Task | Command |
|------|---------|
| All headers from root | `curl -sI https://TARGET/` |
| Verbose header trace | `curl -vvv https://TARGET/ 2>&1 \| grep "^[<>]"` |
| Technology headers | `curl -sI TARGET \| grep -iE "server\|x-powered\|x-aspnet"` |
| Security header check | `curl -sI TARGET \| grep -iE "strict-transport\|content-security-policy\|x-frame"` |
| Nmap header enum | `nmap -p 443 --script http-headers TARGET` |
| Error response headers | `curl -sI https://TARGET/nonexistent` |
| Cache headers | `curl -sI TARGET \| grep -iE "cache-control\|etag\|x-cache\|age"` |
| Batch endpoint check | `for p in / /api /login; do curl -sI TARGET$p; done` |

## Constraints

- Only test endpoints within authorized scope
- Do not use aggressive scanning that could trigger WAF blocks or service disruption
- Rate-limit header enumeration requests to avoid overwhelming the target
- Document all discovered headers with their endpoint context
- Do not follow redirects blindly -- capture headers at each redirect hop
- Treat any header value containing internal hostnames or IP addresses as a finding
- Report missing security headers only after confirming they are relevant to the endpoint
- All findings must include the full request/response for reproducibility
