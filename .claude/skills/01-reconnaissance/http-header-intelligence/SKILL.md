---
name: http-header-intelligence
description: >
  Server header analysis, X-Powered-By, X-AspNet-Version, technology fingerprinting via headers,
  security header audit (CSP, HSTS, X-Frame-Options, X-Content-Type-Options), cookie analysis,
  custom header discovery.
  Use when analyzing HTTP response headers for technology fingerprinting or security assessment.
---

# HTTP Header Intelligence

## Purpose

HTTP response headers reveal server technology, framework versions, security configurations, and
application architecture. Headers like Server, X-Powered-By, and X-AspNet-Version directly
disclose technology stacks. Security headers (CSP, HSTS, X-Frame-Options) indicate the maturity
of the application's security posture. Cookie attributes expose session management weaknesses.
This skill covers systematic header collection, technology fingerprinting, security header
auditing, and discovery of custom headers that may leak sensitive information.

## Prerequisites

- **curl**: Pre-installed on most systems
- **wget**: `sudo apt install wget`
- **Nmap**: `sudo apt install nmap` (for http-headers script)
- **securityheaders.com** (optional): Online header analysis
- **shcheck**: `git clone https://github.com/santoru/shcheck.git`
- **Python 3**: For automated analysis scripts
- **Burp Suite** (optional): For comprehensive header capture during testing
- **Target URL list**: Domains and endpoints to analyze

## Core Workflow

### Phase 1: Basic Header Collection

Retrieve and examine HTTP response headers from target endpoints.

```bash
# Basic header retrieval
curl -sI "https://<target-domain>/"

# Verbose connection details including TLS
curl -vvv "https://<target-domain>/" 2>&1 | grep -E "^(<|>|\*)"

# Follow redirects and show all headers
curl -sIL "https://<target-domain>/"

# Compare HTTP vs HTTPS headers
curl -sI "http://<target-domain>/"
curl -sI "https://<target-domain>/"

# Headers for specific endpoints
curl -sI "https://<target-domain>/login"
curl -sI "https://<target-domain>/api/"
curl -sI "https://<target-domain>/admin"

# Custom User-Agent
curl -sI -A "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36" "https://<target-domain>/"

# Different HTTP methods
curl -sI -X OPTIONS "https://<target-domain>/"
curl -sI -X HEAD "https://<target-domain>/"

# With authentication
curl -sI -H "Authorization: Bearer <token>" "https://<target-domain>/api/endpoint"

# Nmap HTTP header script
nmap --script http-headers -p 80,443 <target-domain>

# Batch header collection across subdomains
while read subdomain; do
  echo "=== $subdomain ==="
  curl -sI -m 5 "https://$subdomain/" 2>/dev/null
  echo ""
done < subdomains.txt > all-headers.txt
```

### Phase 2: Technology Fingerprinting

Extract technology and version information from response headers.

```bash
# Server header analysis
curl -sI "https://<target-domain>/" | grep -i "^server:"

# Technology disclosure headers
curl -sI "https://<target-domain>/" | grep -iE "^(server|x-powered-by|x-aspnet-version|x-aspnetmvc-version|x-generator|x-drupal|x-framework|x-runtime|x-version):"

# PHP version detection
curl -sI "https://<target-domain>/" | grep -i "x-powered-by"

# ASP.NET version detection
curl -sI "https://<target-domain>/" | grep -iE "(x-aspnet-version|x-aspnetmvc-version|x-powered-by.*asp)"

# Django/Python detection
curl -sI "https://<target-domain>/" | grep -iE "(x-frame-options.*DENY|csrftoken)"

# Framework-specific cookie names
curl -sI "https://<target-domain>/" | grep -i "set-cookie" | grep -ioE "(PHPSESSID|JSESSIONID|ASP\.NET_SessionId|_session_id|laravel_session|rack\.session|connect\.sid|CFID|CFTOKEN)"

# CDN/Proxy detection
curl -sI "https://<target-domain>/" | grep -iE "^(via|x-cache|x-cdn|cf-ray|x-amz|x-served-by|x-fastly|x-varnish|x-proxy|x-forwarded):"

# Web server fingerprinting via error pages
curl -s "https://<target-domain>/nonexistent-page-12345" -o /dev/null -D -

# Check for version in Server header variants
curl -sI "https://<target-domain>/" | grep -oP 'Server:\s*\K.*'
curl -sI "https://<target-domain>/" | grep -oP 'X-Powered-By:\s*\K.*'

# Compare headers across multiple endpoints to find technology differences
for path in / /login /api /admin /static /assets; do
  echo "--- $path ---"
  curl -sI "https://<target-domain>$path" 2>/dev/null | grep -iE "^(server|x-powered-by|via|x-cache):" || echo "(no tech headers)"
done

# HTTP/2 and HTTP/3 header analysis
curl -sI --http2 "https://<target-domain>/"
curl -sI --http3 "https://<target-domain>/" 2>/dev/null
```

### Phase 3: Security Header Audit

Assess the presence and configuration of security-related HTTP headers.

```bash
# Comprehensive security header check
curl -sI "https://<target-domain>/" | grep -iE "^(strict-transport-security|content-security-policy|x-frame-options|x-content-type-options|x-xss-protection|referrer-policy|permissions-policy|feature-policy|cross-origin-opener-policy|cross-origin-resource-policy|cross-origin-embedder-policy):"

# shcheck automated security header scan
python3 shcheck.py "https://<target-domain>/"

# HSTS check
curl -sI "https://<target-domain>/" | grep -i "strict-transport-security"
# Expected: max-age=31536000; includeSubDomains; preload

# CSP analysis
curl -sI "https://<target-domain>/" | grep -i "content-security-policy"

# Check CSP for unsafe directives
curl -sI "https://<target-domain>/" | grep -i "content-security-policy" | grep -oE "(unsafe-inline|unsafe-eval|data:|blob:|\*)"

# X-Frame-Options
curl -sI "https://<target-domain>/" | grep -i "x-frame-options"

# X-Content-Type-Options
curl -sI "https://<target-domain>/" | grep -i "x-content-type-options"
# Expected: nosniff

# Referrer-Policy
curl -sI "https://<target-domain>/" | grep -i "referrer-policy"

# Permissions-Policy (formerly Feature-Policy)
curl -sI "https://<target-domain>/" | grep -iE "(permissions-policy|feature-policy)"

# Cross-Origin headers
curl -sI "https://<target-domain>/" | grep -iE "^cross-origin"

# Missing headers report
python3 << 'PYEOF'
import requests

url = "https://<target-domain>/"
expected_headers = {
    "Strict-Transport-Security": "HSTS - Enforces HTTPS connections",
    "Content-Security-Policy": "CSP - Controls resource loading",
    "X-Frame-Options": "Clickjacking protection",
    "X-Content-Type-Options": "MIME sniffing protection",
    "Referrer-Policy": "Controls referrer information",
    "Permissions-Policy": "Controls browser features",
    "Cross-Origin-Opener-Policy": "Cross-origin isolation",
    "Cross-Origin-Resource-Policy": "Cross-origin resource access",
}

r = requests.get(url, verify=False, timeout=10)
print(f"URL: {url}")
print(f"Status: {r.status_code}")
print()
for header, desc in expected_headers.items():
    value = r.headers.get(header, None)
    if value:
        print(f"[PRESENT] {header}: {value}")
    else:
        print(f"[MISSING] {header} - {desc}")
PYEOF

# Batch security header check across subdomains
while read subdomain; do
  missing=0
  for header in "strict-transport-security" "content-security-policy" "x-frame-options" "x-content-type-options"; do
    if ! curl -sI -m 5 "https://$subdomain/" 2>/dev/null | grep -qi "$header"; then
      missing=$((missing + 1))
    fi
  done
  echo "$subdomain: $missing headers missing"
done < subdomains.txt | sort -t: -k2 -rn
```

### Phase 4: Cookie Security Analysis

Examine cookie attributes for security weaknesses.

```bash
# Extract all Set-Cookie headers
curl -sI "https://<target-domain>/" | grep -i "set-cookie"

# Check cookie security flags
curl -sI "https://<target-domain>/" | grep -i "set-cookie" | while read line; do
  cookie_name=$(echo "$line" | grep -oP 'Set-Cookie:\s*\K[^=]+')
  has_secure=$(echo "$line" | grep -qi "secure" && echo "YES" || echo "NO")
  has_httponly=$(echo "$line" | grep -qi "httponly" && echo "YES" || echo "NO")
  has_samesite=$(echo "$line" | grep -oiP 'samesite=\K\w+' || echo "MISSING")
  echo "Cookie: $cookie_name | Secure: $has_secure | HttpOnly: $has_httponly | SameSite: $has_samesite"
done

# Check for sensitive cookies without Secure flag
curl -sI "https://<target-domain>/" | grep -i "set-cookie" | grep -vi "secure"

# Check cookie after login (requires valid session)
curl -sI -b "session=<token>" "https://<target-domain>/dashboard" | grep -i "set-cookie"

# Analyze cookie domain scope
curl -sI "https://<target-domain>/" | grep -i "set-cookie" | grep -oiP 'domain=\K[^;]+'

# Check cookie path restrictions
curl -sI "https://<target-domain>/" | grep -i "set-cookie" | grep -oiP 'path=\K[^;]+'

# Cookie expiration analysis
curl -sI "https://<target-domain>/" | grep -i "set-cookie" | grep -oiP '(expires|max-age)=[^;]+'
```

### Phase 5: CORS Header Analysis

Examine Cross-Origin Resource Sharing configuration for misconfigurations.

```bash
# Test CORS with arbitrary origin
curl -sI -H "Origin: https://evil.com" "https://<target-domain>/" | grep -i "access-control"

# Test CORS with null origin
curl -sI -H "Origin: null" "https://<target-domain>/" | grep -i "access-control"

# Test CORS with target subdomain
curl -sI -H "Origin: https://sub.<target-domain>" "https://<target-domain>/" | grep -i "access-control"

# Test CORS with target domain prefix/suffix
curl -sI -H "Origin: https://<target-domain>.evil.com" "https://<target-domain>/" | grep -i "access-control"
curl -sI -H "Origin: https://evil<target-domain>.com" "https://<target-domain>/" | grep -i "access-control"

# Comprehensive CORS test
for origin in "https://evil.com" "null" "https://sub.<target-domain>" \
  "https://<target-domain>.evil.com" "http://<target-domain>"; do
  echo "--- Origin: $origin ---"
  curl -sI -H "Origin: $origin" "https://<target-domain>/" | grep -i "access-control"
done

# Check preflight response
curl -sI -X OPTIONS \
  -H "Origin: https://evil.com" \
  -H "Access-Control-Request-Method: POST" \
  -H "Access-Control-Request-Headers: Content-Type,Authorization" \
  "https://<target-domain>/api/endpoint" | grep -i "access-control"
```

### Phase 6: Custom and Information Leakage Headers

Discover non-standard headers that may reveal internal information.

```bash
# Capture all response headers
curl -sI "https://<target-domain>/" | sort

# Look for internal IP disclosure
curl -sI "https://<target-domain>/" | grep -iE "(x-forwarded|x-real-ip|x-host|x-backend|x-upstream|x-server)"

# Debug/trace headers
curl -sI "https://<target-domain>/" | grep -iE "(x-debug|x-trace|x-request-id|x-correlation)"

# Load balancer / backend identification
curl -sI "https://<target-domain>/" | grep -iE "(x-served-by|x-backend|x-node|x-instance|x-pod)"

# Request ID tracking headers
curl -sI "https://<target-domain>/" | grep -iE "(x-request-id|x-trace-id|x-correlation-id|x-amzn-requestid)"

# Rate limit headers
curl -sI "https://<target-domain>/" | grep -iE "(x-ratelimit|x-rate-limit|retry-after|ratelimit)"

# API version headers
curl -sI "https://<target-domain>/api/" | grep -iE "(x-api-version|api-version|x-version)"

# Custom application headers (compare multiple requests)
for i in $(seq 1 5); do
  curl -sI "https://<target-domain>/" | grep -iE "^x-" | sort
  echo "---"
done

# TRACE method for header echo (XST testing)
curl -sI -X TRACE "https://<target-domain>/"

# Compare headers between environments
echo "=== Production ===" && curl -sI "https://www.<target-domain>/" | sort
echo "=== Staging ===" && curl -sI "https://staging.<target-domain>/" | sort
```

### Phase 7: Automated Analysis and Reporting

```bash
# Generate comprehensive header report
echo "=== HTTP Header Intelligence Report ===" > header-report.txt
echo "Target: <target-domain>" >> header-report.txt
echo "Date: $(date)" >> header-report.txt
echo "" >> header-report.txt
echo "Technology Headers:" >> header-report.txt
curl -sI "https://<target-domain>/" | grep -iE "^(server|x-powered-by|x-aspnet|via):" >> header-report.txt
echo "" >> header-report.txt
echo "Security Headers:" >> header-report.txt
curl -sI "https://<target-domain>/" | grep -iE "^(strict|content-security|x-frame|x-content-type|referrer|permissions):" >> header-report.txt
echo "" >> header-report.txt
echo "Cookie Analysis:" >> header-report.txt
curl -sI "https://<target-domain>/" | grep -i "set-cookie" >> header-report.txt
```

## Quick Reference

| Task | Command |
|------|---------|
| Fetch headers | `curl -sI "https://<target>/"` |
| Tech fingerprint | `curl -sI <url> \| grep -iE "server\|x-powered-by"` |
| Security headers | `python3 shcheck.py "https://<target>/"` |
| Cookie analysis | `curl -sI <url> \| grep -i "set-cookie"` |
| CORS test | `curl -sI -H "Origin: https://evil.com" <url>` |
| HSTS check | `curl -sI <url> \| grep -i "strict-transport"` |
| CSP check | `curl -sI <url> \| grep -i "content-security-policy"` |
| Internal IP leak | `curl -sI <url> \| grep -iE "x-forwarded\|x-real-ip"` |
| HTTP methods | `curl -sI -X OPTIONS <url>` |
| Nmap headers | `nmap --script http-headers -p 80,443 <target>` |

## Constraints

- **Header suppression**: Security-conscious servers strip version information; absence does not mean absence of technology
- **Proxy/CDN headers**: Intermediate proxies may add, modify, or remove headers before they reach you
- **Virtual host differences**: Different virtual hosts on the same server may return different headers
- **Dynamic headers**: Some headers change per request (e.g., cache status); collect multiple samples
- **CSP complexity**: Content Security Policy can be complex; use dedicated CSP evaluators for thorough analysis
- **Cookie scope**: Cookie flags may differ between endpoints; test login/authenticated and unauthenticated pages
- **CORS per-endpoint**: CORS configuration can vary by endpoint; test all discovered API endpoints individually
- **Rate limiting**: Rapid header requests may trigger rate limits or WAF blocks
- **Incomplete picture**: Headers alone do not reveal all technologies; combine with other fingerprinting methods
- **Report accuracy**: Always verify technology claims from headers against other evidence before reporting
