---
name: csp-security-header-recon
description: >
  Content-Security-Policy header analysis, directive mapping, trusted domain
  enumeration, unsafe-inline/eval detection, report-uri/report-to discovery,
  and CSP bypass surface identification.
  Use when analyzing Content Security Policy configurations during web application reconnaissance.
---

# CSP and Security Header Reconnaissance

## Purpose

Analyze Content Security Policy headers and other security headers to map the
application's client-side security posture. CSP analysis reveals trusted domains
(potential bypass vectors), use of unsafe directives, script injection mitigation
gaps, and reporting infrastructure. A thorough CSP audit identifies whether XSS
exploitation is viable and what bypass techniques may succeed, while broader security
header analysis uncovers additional defense weaknesses.

## Prerequisites

- **curl** — HTTP header retrieval
- **csp-evaluator** — Google CSP analysis (web-based: https://csp-evaluator.withgoogle.com/)
- **httpx** — Parallel header collection
- **jq** — JSON parsing for CSP report endpoints
- **nuclei** — Security header misconfiguration templates
- **SecurityHeaders.com** — Online header analysis tool
- **Burp Suite** — CSP audit via Scanner
- Browser developer tools for live CSP violation testing

## Core Workflow

### Phase 1 — CSP Header Collection

Retrieve CSP headers from all key pages and endpoints.

```bash
TARGET="https://target.example.com"
mkdir -p csp_recon

# Pages to check (CSP can vary per page)
PAGES=(
  "/"
  "/login"
  "/dashboard"
  "/api/data"
  "/admin"
  "/account/settings"
  "/search"
  "/docs"
)

echo "=== CSP Header Collection ==="
for page in "${PAGES[@]}"; do
  echo "--- ${page} ---"
  HEADERS=$(curl -sk -I "${TARGET}${page}" 2>/dev/null)

  # CSP enforcement header
  CSP=$(echo "$HEADERS" | grep -i "^content-security-policy:" | sed 's/^[^:]*: //')
  [[ -n "$CSP" ]] && echo "CSP: ${CSP}"

  # CSP report-only header (non-enforcing)
  CSPRO=$(echo "$HEADERS" | grep -i "^content-security-policy-report-only:" | sed 's/^[^:]*: //')
  [[ -n "$CSPRO" ]] && echo "CSP-RO: ${CSPRO}"

  # Check for CSP in meta tags (alternative delivery)
  BODY=$(curl -sk "${TARGET}${page}" 2>/dev/null)
  META_CSP=$(echo "$BODY" | grep -oP '<meta[^>]*http-equiv=["\x27]Content-Security-Policy["\x27][^>]*content=["\x27]([^"]+)["\x27]' | head -1)
  [[ -n "$META_CSP" ]] && echo "META-CSP: ${META_CSP}"

done | tee csp_recon/csp_headers.txt

# Get the primary CSP for detailed analysis
PRIMARY_CSP=$(curl -sk -I "${TARGET}/" | grep -i "^content-security-policy:" | sed 's/^[^:]*: //' | tr -d '\r')
echo "$PRIMARY_CSP" > csp_recon/primary_csp.txt
echo ""
echo "Primary CSP:"
echo "$PRIMARY_CSP"
```

### Phase 2 — CSP Directive Parsing and Mapping

Break down the CSP into individual directives and analyze each one.

```bash
echo "=== CSP Directive Breakdown ==="
CSP=$(cat csp_recon/primary_csp.txt)

# Parse directives
echo "$CSP" | tr ';' '\n' | sed 's/^ *//' | while IFS= read -r directive; do
  [[ -z "$directive" ]] && continue
  DIRECTIVE_NAME=$(echo "$directive" | awk '{print $1}')
  DIRECTIVE_VALUE=$(echo "$directive" | cut -d' ' -f2-)
  echo "DIRECTIVE: ${DIRECTIVE_NAME}"
  echo "  VALUES: ${DIRECTIVE_VALUE}"
  echo ""
done | tee csp_recon/directives.txt

# Check for dangerous directive values
echo "=== Dangerous Directive Detection ==="

# unsafe-inline detection
if echo "$CSP" | grep -q "unsafe-inline"; then
  echo "*** FOUND: 'unsafe-inline' - inline scripts/styles allowed ***"
  echo "$CSP" | tr ';' '\n' | grep "unsafe-inline"
fi

# unsafe-eval detection
if echo "$CSP" | grep -q "unsafe-eval"; then
  echo "*** FOUND: 'unsafe-eval' - eval() and similar functions allowed ***"
  echo "$CSP" | tr ';' '\n' | grep "unsafe-eval"
fi

# unsafe-hashes detection
if echo "$CSP" | grep -q "unsafe-hashes"; then
  echo "FOUND: 'unsafe-hashes' - specific inline event handlers allowed"
fi

# Wildcard sources
if echo "$CSP" | grep -qP '\s\*\s|;\s*\*|data:|blob:'; then
  echo "*** FOUND: Wildcard or permissive sources ***"
  echo "$CSP" | tr ';' '\n' | grep -P '\*|data:|blob:'
fi

# Missing directives (fallback to default-src)
REQUIRED_DIRECTIVES=("script-src" "object-src" "base-uri" "form-action" "frame-ancestors")
for dir in "${REQUIRED_DIRECTIVES[@]}"; do
  if ! echo "$CSP" | grep -q "$dir"; then
    echo "MISSING: ${dir} (falls back to default-src or is unrestricted)"
  fi
done

# Check for nonce or hash-based CSP
if echo "$CSP" | grep -qP "nonce-|sha256-|sha384-|sha512-"; then
  echo "FOUND: Nonce or hash-based CSP (stronger protection)"
  echo "$CSP" | grep -oP "(nonce-[A-Za-z0-9+/=]+|sha256-[A-Za-z0-9+/=]+)" | head -5
fi

# strict-dynamic check
if echo "$CSP" | grep -q "strict-dynamic"; then
  echo "FOUND: 'strict-dynamic' - trust propagates from nonced/hashed scripts"
fi
```

### Phase 3 — Trusted Domain Enumeration

Extract and analyze all domains trusted by the CSP.

```bash
echo "=== Trusted Domain Enumeration ==="
CSP=$(cat csp_recon/primary_csp.txt)

# Extract all domain sources from CSP
echo "$CSP" | tr ';' '\n' | grep -oP 'https?://[^\s;]+|\*\.[^\s;]+|[a-zA-Z0-9*][-a-zA-Z0-9.]*\.[a-zA-Z]{2,}' | \
  sort -u > csp_recon/trusted_domains.txt

echo "Trusted domains ($(wc -l < csp_recon/trusted_domains.txt)):"
cat csp_recon/trusted_domains.txt

# Categorize trusted domains
echo ""
echo "=== Domain Categorization ==="

# CDN domains (potential for script hosting)
echo "--- CDN Domains (script gadget potential) ---"
grep -iP '(cdn|cloudflare|cloudfront|fastly|akamai|jsdelivr|unpkg|cdnjs|gstatic)' \
  csp_recon/trusted_domains.txt

# Analytics/tracking domains
echo "--- Analytics Domains ---"
grep -iP '(analytics|googletagmanager|facebook|segment|mixpanel|hotjar|amplitude)' \
  csp_recon/trusted_domains.txt

# Wildcard subdomains
echo "--- Wildcard Subdomains ---"
grep -P '^\*\.' csp_recon/trusted_domains.txt

# Third-party JS hosting (JSONP/callback bypass potential)
echo "--- Potential JSONP/Callback Sources ---"
JSONP_DOMAINS=(
  "accounts.google.com" "ajax.googleapis.com" "cdnjs.cloudflare.com"
  "cdn.jsdelivr.net" "code.jquery.com" "maps.googleapis.com"
  "www.google.com" "www.googleapis.com" "www.youtube.com"
)
for domain in "${JSONP_DOMAINS[@]}"; do
  if grep -q "$domain" csp_recon/trusted_domains.txt 2>/dev/null; then
    echo "JSONP-CAPABLE: ${domain}"
  fi
done
```

### Phase 4 — CSP Bypass Surface Analysis

Identify potential bypass vectors based on the CSP configuration.

```bash
echo "=== CSP Bypass Surface Analysis ==="

# Check for JSONP endpoints on trusted domains
echo "--- JSONP Endpoint Testing on Trusted Domains ---"
while IFS= read -r domain; do
  [[ "$domain" == *"*"* ]] && continue
  # Test for JSONP callback support
  STATUS=$(curl -sk -o /dev/null -w "%{http_code}" "https://${domain}/?callback=test" 2>/dev/null)
  [[ "$STATUS" == "200" ]] && echo "Potential JSONP: https://${domain}/?callback=test"
done < csp_recon/trusted_domains.txt

# Angular.js CSP bypass check
# If the CSP trusts a CDN that hosts Angular.js and allows unsafe-eval
if echo "$CSP" | grep -q "unsafe-eval"; then
  if grep -qiP '(cdnjs|jsdelivr|unpkg|googleapis)' csp_recon/trusted_domains.txt; then
    echo "*** POTENTIAL: Angular.js CSP bypass via CDN-hosted Angular + unsafe-eval ***"
  fi
fi

# Base-uri check for base tag injection
if ! echo "$CSP" | grep -q "base-uri"; then
  echo "*** MISSING base-uri: base tag injection possible for relative URL hijacking ***"
fi

# Object-src check for plugin-based bypass
if ! echo "$CSP" | grep -q "object-src" || echo "$CSP" | grep -qP "object-src[^;]*(\*|'none'[^;]*|;)" | grep -v "'none'"; then
  echo "NOTE: object-src may allow plugin-based script execution"
fi

# Form-action check for form hijacking
if ! echo "$CSP" | grep -q "form-action"; then
  echo "*** MISSING form-action: form submission to arbitrary URLs possible ***"
fi

# Data URI in script-src
if echo "$CSP" | grep -qP "script-src[^;]*data:"; then
  echo "*** FOUND: data: in script-src - script execution via data: URIs ***"
fi

# Blob URI in script-src
if echo "$CSP" | grep -qP "script-src[^;]*blob:"; then
  echo "*** FOUND: blob: in script-src - script execution via Blob URLs ***"
fi

# Nonce reuse or predictability
echo ""
echo "--- Nonce Predictability Test ---"
NONCES=()
for i in $(seq 1 5); do
  NONCE=$(curl -sk "${TARGET}/" | grep -oP "nonce=['\"]([^'\"]+)" | head -1 | sed "s/nonce=['\"]//")
  [[ -n "$NONCE" ]] && NONCES+=("$NONCE") && echo "Nonce #${i}: ${NONCE}"
  sleep 1
done
# Check if nonces are unique
UNIQUE_NONCES=$(printf '%s\n' "${NONCES[@]}" | sort -u | wc -l)
echo "Unique nonces: ${UNIQUE_NONCES} / ${#NONCES[@]}"
[[ $UNIQUE_NONCES -lt ${#NONCES[@]} ]] && echo "*** NONCE REUSE DETECTED ***"
```

### Phase 5 — Report-URI and Report-To Discovery

Locate CSP violation reporting infrastructure.

```bash
echo "=== CSP Reporting Infrastructure ==="

# Extract report-uri
REPORT_URI=$(echo "$CSP" | grep -oP 'report-uri\s+\K[^\s;]+')
[[ -n "$REPORT_URI" ]] && echo "report-uri: ${REPORT_URI}"

# Extract report-to
REPORT_TO=$(echo "$CSP" | grep -oP 'report-to\s+\K[^\s;]+')
[[ -n "$REPORT_TO" ]] && echo "report-to group: ${REPORT_TO}"

# Check Report-To header (separate from CSP)
curl -sk -I "${TARGET}/" | grep -i "^report-to:" | tee -a csp_recon/report_config.txt

# Check Reporting-Endpoints header
curl -sk -I "${TARGET}/" | grep -i "^reporting-endpoints:" | tee -a csp_recon/report_config.txt

# Test if report endpoint accepts violations
if [[ -n "$REPORT_URI" ]]; then
  echo "Testing report endpoint..."
  curl -sk -X POST "${REPORT_URI}" \
    -H "Content-Type: application/csp-report" \
    -d '{"csp-report":{"document-uri":"https://test.example.com","violated-directive":"script-src","blocked-uri":"https://evil.com/script.js"}}' \
    -w "\nReport endpoint status: %{http_code}\n"
fi

# Check NEL (Network Error Logging) header
curl -sk -I "${TARGET}/" | grep -i "^nel:" | tee -a csp_recon/report_config.txt
```

### Phase 6 — Additional Security Header Analysis

Evaluate the broader security header posture beyond CSP.

```bash
echo "=== Comprehensive Security Header Analysis ==="
ALL_HEADERS=$(curl -sk -I "${TARGET}/" 2>/dev/null)

# Security headers checklist
SECURITY_HEADERS=(
  "Strict-Transport-Security:HSTS"
  "X-Content-Type-Options:X-Content-Type-Options"
  "X-Frame-Options:X-Frame-Options"
  "X-XSS-Protection:X-XSS-Protection"
  "Referrer-Policy:Referrer-Policy"
  "Permissions-Policy:Permissions-Policy"
  "Feature-Policy:Feature-Policy (deprecated)"
  "Cross-Origin-Embedder-Policy:COEP"
  "Cross-Origin-Opener-Policy:COOP"
  "Cross-Origin-Resource-Policy:CORP"
  "X-Permitted-Cross-Domain-Policies:Cross-Domain-Policies"
  "X-Download-Options:X-Download-Options"
  "Cache-Control:Cache-Control"
  "Pragma:Pragma"
)

for entry in "${SECURITY_HEADERS[@]}"; do
  HEADER="${entry%%:*}"
  LABEL="${entry##*:}"
  VALUE=$(echo "$ALL_HEADERS" | grep -i "^${HEADER}:" | sed 's/^[^:]*: //' | tr -d '\r')
  if [[ -n "$VALUE" ]]; then
    echo "PRESENT: ${LABEL}: ${VALUE}"
  else
    echo "MISSING: ${LABEL}"
  fi
done | tee csp_recon/security_headers.txt

# HSTS strength check
HSTS=$(echo "$ALL_HEADERS" | grep -i "strict-transport-security" | tr -d '\r')
if [[ -n "$HSTS" ]]; then
  MAX_AGE=$(echo "$HSTS" | grep -oP 'max-age=\K[0-9]+')
  echo ""
  echo "HSTS max-age: ${MAX_AGE} seconds ($(( MAX_AGE / 86400 )) days)"
  [[ $MAX_AGE -lt 31536000 ]] && echo "WARNING: HSTS max-age < 1 year"
  echo "$HSTS" | grep -q "includeSubDomains" && echo "includeSubDomains: YES" || echo "includeSubDomains: NO"
  echo "$HSTS" | grep -q "preload" && echo "preload: YES" || echo "preload: NO"
fi

# X-Frame-Options analysis
XFO=$(echo "$ALL_HEADERS" | grep -i "x-frame-options" | sed 's/^[^:]*: //' | tr -d '\r')
[[ -n "$XFO" ]] && echo "X-Frame-Options: ${XFO}" || echo "X-Frame-Options: MISSING (clickjacking possible)"
```

### Phase 7 — Reporting and Exploitability Assessment

Compile CSP analysis into an actionable report.

```bash
cat <<REPORT > csp_recon/csp_analysis_report.txt
=== CSP & Security Header Analysis Report ===
Target: ${TARGET}
Date: $(date -u +%Y-%m-%dT%H:%M:%SZ)

--- CSP Configuration ---
Enforcement: $(echo "$CSP" | head -c 200)...
Report-Only: $(grep "CSP-RO" csp_recon/csp_headers.txt | head -1 || echo "None")

--- Directive Summary ---
$(cat csp_recon/directives.txt 2>/dev/null)

--- Dangerous Directives ---
unsafe-inline present: [yes/no - which directives]
unsafe-eval present: [yes/no - which directives]
Wildcard sources: [list]
data: URI allowed: [yes/no - which directives]
blob: URI allowed: [yes/no - which directives]

--- Trusted Domains ---
Total: $(wc -l < csp_recon/trusted_domains.txt)
CDN domains: [count]
Wildcard subdomains: [count]
JSONP-capable domains: [count]

--- Missing Directives ---
[List of recommended directives not present]

--- CSP Bypass Potential ---
1. JSONP bypass via trusted CDN: [feasible/not feasible]
2. Angular.js bypass: [feasible/not feasible]
3. Base tag injection: [feasible/not feasible]
4. Nonce predictability: [predictable/random]
5. Form action hijacking: [feasible/not feasible]
6. Object/plugin bypass: [feasible/not feasible]

--- XSS Exploitability Assessment ---
Overall CSP strength: [strong/moderate/weak/absent]
XSS with CSP bypass: [likely/possible/unlikely]
Recommended bypass approach: [technique if applicable]

--- Security Header Summary ---
$(cat csp_recon/security_headers.txt 2>/dev/null)

--- Recommendations ---
1. Remove unsafe-inline and use nonce-based CSP
2. Remove unsafe-eval and refactor JavaScript
3. Add missing directives (base-uri, form-action, object-src)
4. Restrict wildcard subdomain trusts
5. Implement frame-ancestors instead of X-Frame-Options
6. Ensure nonces are cryptographically random and unique per response
7. Add Strict-Transport-Security with includeSubDomains and preload
REPORT
```

## Quick Reference

| Task | Command / Tool |
|---|---|
| CSP header collection | `curl -I URL` and grep for CSP |
| Directive parsing | Split CSP on semicolons |
| Trusted domain extraction | Regex for URLs/domains in CSP |
| unsafe-inline/eval detection | String search in CSP value |
| JSONP bypass testing | `curl` callback parameters on trusted domains |
| Nonce analysis | Collect nonces across multiple requests |
| Report-URI discovery | Extract from CSP + test endpoint |
| Security header audit | Check presence of all security headers |

## Constraints

- CSP can differ between pages, authenticated vs unauthenticated, and HTTP vs HTTPS; test all variations
- Meta-tag CSP cannot include frame-ancestors or report-uri; check both header and meta delivery
- CSP report-only mode is not enforced; do not treat it as an effective security control
- JSONP bypass testing on third-party trusted domains may be out of scope; verify before testing
- Nonce-based CSP bypass testing requires finding a way to predict or inject the nonce value
- Some CDNs or reverse proxies add or modify CSP headers; identify which layer sets the policy
- Browser CSP enforcement varies; test bypass vectors in the browsers the target audience uses
- CSP reporting endpoints may reveal internal infrastructure if they point to internal URLs
- Do not flood CSP report endpoints with violations; this is reconnaissance, not denial of service
- strict-dynamic changes the trust model significantly; analyze carefully as it deprecates whitelist entries
