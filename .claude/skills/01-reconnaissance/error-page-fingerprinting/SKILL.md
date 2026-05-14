---
name: error-page-fingerprinting
description: >
  Custom vs default error pages, framework disclosure via 404/500/403 responses,
  debug mode detection, stack trace analysis, verbose error message mining, and
  application server identification.
  Use when fingerprinting web applications through error page analysis.
---

# Error Page Fingerprinting

## Purpose

Extract technology and configuration intelligence from web application error responses.
Error pages are among the most revealing reconnaissance targets — they expose framework
names, version numbers, internal paths, database schemas, debug configurations, and
server architecture details that the application's normal responses deliberately hide.
Systematic error page analysis accelerates stack identification and vulnerability
mapping.

## Prerequisites

- **curl** — HTTP request crafting with custom methods, paths, and headers
- **httpx** — Parallel HTTP probing for batch error triggering
- **nuclei** — Error disclosure detection templates
- **jq** — JSON error response parsing
- **diff** — Comparing error response patterns
- **wc / grep / awk** — Response analysis utilities
- A comprehensive list of error-triggering payloads
- Screenshots tool (e.g., `gowitness`, `aquatone`) for visual error page cataloging

## Core Workflow

### Phase 1 — HTTP Status Code Enumeration

Trigger the full range of HTTP error codes to collect distinct error page templates.

```bash
TARGET="https://target.example.com"
mkdir -p error_pages

# 404 Not Found — nonexistent path
curl -sk "${TARGET}/nonexistent-path-$(date +%s)" -o error_pages/404.html -w "404: %{http_code}\n"

# 403 Forbidden — restricted paths
RESTRICTED=("/.htaccess" "/.git/config" "/admin" "/wp-admin"
  "/server-status" "/.env" "/WEB-INF/web.xml" "/META-INF/")
for path in "${RESTRICTED[@]}"; do
  STATUS=$(curl -sk -o "error_pages/403_$(echo $path | tr '/.#' '_').html" \
    -w "%{http_code}" "${TARGET}${path}")
  echo "403 probe ${path}: ${STATUS}"
done

# 405 Method Not Allowed
curl -sk -X DELETE "${TARGET}/" -o error_pages/405.html -w "405 (DELETE): %{http_code}\n"
curl -sk -X PATCH "${TARGET}/" -o error_pages/405_patch.html -w "405 (PATCH): %{http_code}\n"
curl -sk -X TRACE "${TARGET}/" -o error_pages/405_trace.html -w "TRACE: %{http_code}\n"

# 400 Bad Request — malformed input
curl -sk "${TARGET}/" -H "Host: " -o error_pages/400_host.html -w "400 (empty host): %{http_code}\n"
curl -sk "${TARGET}/%ZZ" -o error_pages/400_encoding.html -w "400 (bad encoding): %{http_code}\n"
curl -sk "${TARGET}/" -H "Content-Length: -1" -o error_pages/400_cl.html -w "400 (bad CL): %{http_code}\n"

# 413 Payload Too Large
dd if=/dev/urandom bs=1M count=10 2>/dev/null | \
  curl -sk -X POST "${TARGET}/api/upload" --data-binary @- \
  -o error_pages/413.html -w "413 (large payload): %{http_code}\n"

# 414 URI Too Long
LONG_URI=$(python3 -c "print('A' * 10000)")
curl -sk "${TARGET}/${LONG_URI}" -o error_pages/414.html -w "414 (long URI): %{http_code}\n"

# 431 Request Header Fields Too Large
LONG_HEADER=$(python3 -c "print('X' * 10000)")
curl -sk "${TARGET}/" -H "X-Custom: ${LONG_HEADER}" -o error_pages/431.html -w "431 (large header): %{http_code}\n"

# 500 Internal Server Error — trigger attempts
curl -sk "${TARGET}/?id=1'%22%3E%3C" -o error_pages/500_inject.html -w "500 (injection): %{http_code}\n"
curl -sk "${TARGET}/" -H "Content-Type: application/json" \
  -X POST -d '{invalid json' -o error_pages/500_json.html -w "500 (bad JSON): %{http_code}\n"
```

### Phase 2 — Framework and Server Identification from Error Pages

Analyze error page content for framework-specific signatures.

```bash
echo "=== Error Page Framework Detection ==="

# Check all error pages for framework signatures
SIGNATURES=(
  "Powered by Express:Express.js (Node.js)"
  "Django.*Debug:Django (Python)"
  "Traceback (most recent call last):Python stack trace"
  "Laravel:Laravel (PHP)"
  "Symfony.*Exception:Symfony (PHP)"
  "at org\.springframework:Spring Framework (Java)"
  "java\.lang\.\|javax\.:Java stack trace"
  "Microsoft.*ASP\.NET:ASP.NET"
  "X-AspNet-Version:ASP.NET"
  "Ruby on Rails:Ruby on Rails"
  "Sinatra.*doesn.*know:Sinatra (Ruby)"
  "CakePHP:CakePHP"
  "CodeIgniter:CodeIgniter (PHP)"
  "Yii.*Framework:Yii Framework (PHP)"
  "Flask.*Debugger:Flask (Python)"
  "Werkzeug.*Debugger:Werkzeug/Flask Debug"
  "nginx:Nginx"
  "Apache.*Server:Apache HTTP Server"
  "Microsoft-IIS:Microsoft IIS"
  "Tomcat:Apache Tomcat"
  "JBoss:JBoss/WildFly"
  "WebLogic:Oracle WebLogic"
  "WebSphere:IBM WebSphere"
  "Phusion Passenger:Passenger"
  "Kestrel:ASP.NET Core Kestrel"
  "Puma:Puma (Ruby)"
  "Unicorn:Unicorn (Ruby)"
  "Gunicorn:Gunicorn (Python)"
  "uvicorn:Uvicorn (Python)"
  "Next\.js:Next.js"
  "Nuxt:Nuxt.js"
)

for entry in "${SIGNATURES[@]}"; do
  PATTERN="${entry%%:*}"
  NAME="${entry##*:}"
  MATCHES=$(grep -rlP "$PATTERN" error_pages/ 2>/dev/null)
  if [[ -n "$MATCHES" ]]; then
    echo "DETECTED: ${NAME}"
    echo "  Found in: ${MATCHES}"
  fi
done

# Extract version numbers from error pages
echo ""
echo "=== Version Extraction ==="
grep -ohP '(?:version|v|Version)\s*[:=]?\s*[0-9]+\.[0-9]+[.0-9]*' error_pages/* 2>/dev/null | sort -u
grep -ohP '(?:Server|X-Powered-By):\s*[^\r\n]+' error_pages/* 2>/dev/null | sort -u
```

### Phase 3 — Debug Mode Detection

Determine if the application is running in debug or development mode.

```bash
echo "=== Debug Mode Detection ==="

# Django debug page (most verbose)
curl -sk "${TARGET}/" -H "Accept: text/html" \
  -X POST -d "csrfmiddlewaretoken=invalid" | \
  grep -i "django\|debug\|settings\|traceback" | head -10

# Flask/Werkzeug debugger
curl -sk "${TARGET}/console" -o error_pages/flask_console.html -w "Flask console: %{http_code}\n"
grep -i "debugger\|werkzeug\|console" error_pages/flask_console.html 2>/dev/null

# PHP error display
curl -sk "${TARGET}/index.php?test[]=1&test[]=2&test=string" | \
  grep -iP "(warning|notice|fatal|parse error|stack trace)" | head -5

# .NET detailed errors
curl -sk "${TARGET}/" -H "Accept: text/html" | \
  grep -i "server error\|stack trace\|aspx\|yellowscreen" | head -5

# Spring Boot actuator (debug endpoints)
ACTUATOR_PATHS=(
  "/actuator" "/actuator/env" "/actuator/health"
  "/actuator/info" "/actuator/configprops" "/actuator/mappings"
  "/actuator/beans" "/actuator/heapdump" "/actuator/threaddump"
  "/env" "/health" "/info" "/mappings" "/trace" "/dump"
)
for path in "${ACTUATOR_PATHS[@]}"; do
  STATUS=$(curl -sk -o /dev/null -w "%{http_code}" "${TARGET}${path}")
  [[ "$STATUS" == "200" ]] && echo "ACTUATOR EXPOSED: ${path}"
done

# Laravel debug mode
curl -sk "${TARGET}/_ignition/health-check" -o /dev/null -w "Ignition: %{http_code}\n"
curl -sk "${TARGET}/_debugbar/open" -o /dev/null -w "Debugbar: %{http_code}\n"

# Check for Xdebug or debug headers
curl -sk -I "${TARGET}/" | grep -iE "^(x-debug|x-powered-by.*xdebug|x-runtime|x-request-id)"
```

### Phase 4 — Stack Trace Analysis

Extract and analyze stack traces from error responses for internal path disclosure.

```bash
echo "=== Stack Trace Extraction ==="

# Trigger errors that produce stack traces
# Type confusion
curl -sk "${TARGET}/api/users/undefined" | \
  grep -A20 "stack\|trace\|error" | head -30

# Null/undefined input
curl -sk -X POST "${TARGET}/api/data" \
  -H "Content-Type: application/json" \
  -d 'null' | grep -A10 "stack\|trace" | head -20

# Array where string expected
curl -sk -X POST "${TARGET}/api/login" \
  -H "Content-Type: application/json" \
  -d '{"username":[],"password":[]}' | grep -A10 "stack\|trace" | head -20

# Integer overflow
curl -sk "${TARGET}/api/items?page=99999999999999999999" | \
  grep -A10 "stack\|trace\|error" | head -20

# Extract internal paths from all error pages
echo ""
echo "=== Internal Path Disclosure ==="
grep -ohP '(?:/(?:home|var|opt|usr|app|srv|www|htdocs|webapp|deploy|code|src|build|dist))[/\w.-]+' \
  error_pages/* 2>/dev/null | sort -u

# Extract class/module names
grep -ohP '(?:at |in |File ")[A-Za-z0-9_.]+(?:\.[A-Za-z0-9_]+)+' error_pages/* 2>/dev/null | sort -u

# Extract database-related information
grep -iP '(table|column|relation|constraint|sql|query|database|schema)' error_pages/* 2>/dev/null | head -20

# Extract internal hostnames and IPs
grep -ohP '(?:\d{1,3}\.){3}\d{1,3}(?::\d+)?' error_pages/* 2>/dev/null | sort -u
grep -ohP '[a-zA-Z0-9_-]+\.(?:internal|local|corp|lan|private|svc\.cluster\.local)' error_pages/* 2>/dev/null | sort -u
```

### Phase 5 — Verbose Error Message Mining

Systematically trigger verbose error messages across input vectors.

```bash
echo "=== Verbose Error Triggering ==="

# SQL-like errors
SQLI_PROBES=("'" "\"" "1 OR 1=1" "1; DROP TABLE" "1 UNION SELECT 1")
for probe in "${SQLI_PROBES[@]}"; do
  RESP=$(curl -sk "${TARGET}/api/search?q=$(python3 -c "import urllib.parse; print(urllib.parse.quote('${probe}'))")" 2>/dev/null)
  ERRORS=$(echo "$RESP" | grep -iP '(sql|syntax|mysql|postgresql|oracle|sqlite|mssql|mariadb|query|ORA-|PG::)')
  [[ -n "$ERRORS" ]] && echo "SQL probe '${probe}': ${ERRORS}"
done

# Template injection probes
SSTI_PROBES=("{{7*7}}" "${7*7}" "<%= 7*7 %>" "#{7*7}" "{7*7}")
for probe in "${SSTI_PROBES[@]}"; do
  RESP=$(curl -sk "${TARGET}/search?q=$(python3 -c "import urllib.parse; print(urllib.parse.quote('${probe}'))")" 2>/dev/null)
  echo "$RESP" | grep -P '(49|error|exception|template|render)' | head -3
done

# XML-related errors
curl -sk -X POST "${TARGET}/api/data" \
  -H "Content-Type: application/xml" \
  -d '<?xml version="1.0"?><invalid>' | \
  grep -iP '(xml|parse|sax|dom|element|namespace|schema)' | head -5

# Path traversal errors
TRAVERSAL_PROBES=("../" "....//....//etc/passwd" "%2e%2e%2f" "..%00/")
for probe in "${TRAVERSAL_PROBES[@]}"; do
  RESP=$(curl -sk "${TARGET}/${probe}" -o /dev/null -w "%{http_code}")
  BODY=$(curl -sk "${TARGET}/${probe}")
  ERRORS=$(echo "$BODY" | grep -iP '(file|path|directory|permission|access|denied|not found|illegal|invalid)' | head -3)
  [[ -n "$ERRORS" ]] && echo "Traversal '${probe}' (${RESP}): ${ERRORS}"
done

# Content-Type confusion
CONTENT_TYPES=("application/xml" "text/xml" "multipart/form-data" "application/x-www-form-urlencoded"
  "application/soap+xml" "text/csv" "application/octet-stream")
for ct in "${CONTENT_TYPES[@]}"; do
  RESP=$(curl -sk -X POST "${TARGET}/api/data" \
    -H "Content-Type: ${ct}" -d "test=data" 2>/dev/null)
  ERRORS=$(echo "$RESP" | grep -iP '(unsupported|invalid|content.type|media.type|parse|decode)' | head -2)
  [[ -n "$ERRORS" ]] && echo "Content-Type '${ct}': ${ERRORS}"
done
```

### Phase 6 — Error Page Comparison and Classification

Compare error pages across endpoints to identify inconsistencies and hidden functionality.

```bash
echo "=== Error Page Consistency Analysis ==="

# Generate hashes of error pages to find unique templates
for file in error_pages/*.html; do
  HASH=$(md5sum "$file" | awk '{print $1}')
  SIZE=$(wc -c < "$file")
  echo "${HASH} ${SIZE}B $(basename $file)"
done | sort | tee error_page_hashes.txt

# Count unique error page templates
UNIQUE=$(awk '{print $1}' error_page_hashes.txt | sort -u | wc -l)
echo "Unique error page templates: ${UNIQUE}"

# Compare 404 pages across different URL patterns to detect hidden resources
PROBE_PATHS=("/api/FUZZ" "/admin/FUZZ" "/internal/FUZZ" "/debug/FUZZ" "/v1/FUZZ" "/v2/FUZZ")
BASELINE_SIZE=$(wc -c < error_pages/404.html)

for prefix in "/api" "/admin" "/internal" "/debug" "/v1" "/v2"; do
  TEST_SIZE=$(curl -sk "${TARGET}${prefix}/nonexistent-$(date +%s)" | wc -c)
  if [[ $((TEST_SIZE - BASELINE_SIZE)) -gt 50 ]] || [[ $((BASELINE_SIZE - TEST_SIZE)) -gt 50 ]]; then
    echo "DIFFERENT error page for ${prefix}/ (baseline: ${BASELINE_SIZE}B, this: ${TEST_SIZE}B)"
  fi
done

# Detect custom vs default error pages
echo ""
echo "=== Custom vs Default Error Page Detection ==="
for file in error_pages/*.html; do
  if grep -qiP '(powered by|generated by|default|apache|nginx|iis|tomcat)' "$file" 2>/dev/null; then
    echo "LIKELY DEFAULT: $(basename $file)"
  else
    echo "LIKELY CUSTOM: $(basename $file)"
  fi
done
```

### Phase 7 — Consolidation and Fingerprint Report

Compile all error page intelligence into a structured report.

```bash
cat <<REPORT > error_fingerprint_report.txt
=== Error Page Fingerprinting Report ===
Target: ${TARGET}
Date: $(date -u +%Y-%m-%dT%H:%M:%SZ)

--- Server/Framework Identification ---
Web Server: [identified from headers/error pages]
Application Framework: [identified from error signatures]
Language/Runtime: [identified from stack traces]
Version(s): [extracted version numbers]

--- Debug Mode Status ---
Debug mode active: [yes/no/partial]
Debug endpoints exposed: [list]
Stack traces in responses: [yes/no]
Verbose SQL errors: [yes/no]

--- Information Disclosed ---
Internal paths: [list unique paths]
Internal hostnames/IPs: [list]
Database information: [type, table names, schema details]
Class/module names: [list]
Configuration details: [list]

--- Error Page Templates ---
Unique templates: ${UNIQUE}
Custom pages: [count]
Default pages: [count]
Inconsistent pages: [endpoints with different error behavior]

--- Security Observations ---
1. Error verbosity level: [high/medium/low]
2. Stack trace exposure: [present/absent]
3. Debug mode: [enabled/disabled]
4. Internal path disclosure: [present/absent]
5. Database error disclosure: [present/absent]

--- Recommendations for Further Testing ---
- Use disclosed internal paths to target file inclusion/traversal attacks
- Use disclosed class names to research framework-specific vulnerabilities
- Use database error information to craft targeted SQL injection payloads
- Test debug endpoints for code execution (Werkzeug, Spring Actuator)
- Verify custom error pages do not introduce XSS via reflected parameters
REPORT
```

## Quick Reference

| Task | Command / Tool |
|---|---|
| 404 page collection | `curl` nonexistent paths |
| 500 error triggering | Malformed input, type confusion, injection probes |
| Framework detection | Pattern matching on error page content |
| Debug mode detection | Check `/console`, `/actuator`, `/_debugbar` |
| Stack trace extraction | `grep` for trace/stack/error in responses |
| Path disclosure | Extract filesystem paths from error messages |
| Version extraction | `grep` for version patterns in error output |
| Error page comparison | MD5 hashing and size comparison |

## Recommended Tools

| Tool | Purpose | Install |
|------|---------|---------|
| **nomore403** | 403 bypass techniques | `go install github.com/devploit/nomore403@latest` |

> See `/skills/00-tools-reference/SKILL.md` for full tool documentation.

## Constraints

- Error triggering probes may be logged and trigger security alerts; pace requests appropriately
- SQL injection probes during error fingerprinting should be minimal and read-only; this is reconnaissance, not exploitation
- Stack traces may contain sensitive internal information; handle error page captures with appropriate confidentiality
- Debug endpoints (Werkzeug console, Spring Actuator heapdump) may provide direct code execution or memory dumps; report but do not exploit without explicit authorization
- Some WAFs block common error-triggering payloads; adjust probes to bypass filtering if needed
- Custom error pages may themselves contain XSS vulnerabilities via reflected parameters; note but do not exploit during recon
- Error page behavior may differ between authenticated and unauthenticated contexts; test both when possible
- Large payloads for 413 testing may consume bandwidth; use appropriate sizes for the target environment
- Document all unique error page templates as they may indicate different backend services behind a load balancer
