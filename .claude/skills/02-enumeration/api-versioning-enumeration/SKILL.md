---
name: api-versioning-enumeration
description: >
  Discovering old and deprecated API versions (v1, v2, v3) with weaker security controls,
  URL path versioning, header-based versioning, query parameter versioning, and changelog
  endpoint discovery. Use when enumerating API versions to find deprecated endpoints with
  weaker security controls.
---

# API Versioning Enumeration

## Purpose

Identify all accessible API versions deployed on the target, including deprecated or
legacy versions that may have weaker authentication, missing authorization checks, or
unpatched vulnerabilities. Older API versions are frequently left running alongside
current versions and may expose functionality that has been secured or removed in newer
releases. This skill maps the complete version landscape across all versioning schemes.

## Prerequisites

- Authorized scope with API base URLs confirmed
- curl, httpie, or Postman for request crafting
- Burp Suite or OWASP ZAP for intercepting proxy
- ffuf or gobuster for path fuzzing
- Python 3.8+ with `requests` for scripting
- Access to any public API documentation or Swagger/OpenAPI specs
- SecLists or custom API version wordlists

## Core Workflow

### Phase 1 -- URL Path Versioning Discovery

Test for version prefixes in the URL path, the most common versioning scheme.

```bash
# Enumerate common version path prefixes
for v in v1 v2 v3 v4 v5 v6 v7 v8 v9 v10 V1 V2 V3 version1 version2; do
  code=$(curl -s -o /dev/null -w "%{http_code}" "https://TARGET/api/${v}/")
  if [ "$code" != "404" ] && [ "$code" != "000" ]; then
    echo "[HTTP $code] /api/${v}/"
  fi
done

# Test versioning at different path positions
for base in /api /rest /service /services /gateway /backend; do
  for v in v1 v2 v3 v4 v5; do
    code=$(curl -s -o /dev/null -w "%{http_code}" "https://TARGET${base}/${v}/users")
    if [ "$code" != "404" ] && [ "$code" != "000" ]; then
      echo "[HTTP $code] ${base}/${v}/users"
    fi
  done
done

# ffuf for deeper version fuzzing
ffuf -u "https://TARGET/api/FUZZ/users" -w /usr/share/seclists/Discovery/Web-Content/api/api-endpoints.txt -mc all -fc 404 -t 10

# Test numeric versions without v prefix
for i in $(seq 1 10); do
  code=$(curl -s -o /dev/null -w "%{http_code}" "https://TARGET/api/${i}/")
  if [ "$code" != "404" ]; then
    echo "[HTTP $code] /api/${i}/"
  fi
done
```

### Phase 2 -- Header-Based Versioning Discovery

Some APIs use custom headers to select the version.

```bash
# Test Accept header versioning (GitHub-style)
for v in 1 2 3 4 5; do
  echo "=== Version $v ==="
  curl -sI -H "Accept: application/vnd.api.v${v}+json" https://TARGET/api/users
done

# Test custom version headers
for header in "Api-Version" "X-Api-Version" "X-Version" "Accept-Version" "API-VERSION" "X-API-VERSION"; do
  for v in 1 2 3 4 5 2021-01-01 2022-01-01 2023-01-01 2024-01-01; do
    code=$(curl -s -o /dev/null -w "%{http_code}" -H "${header}: ${v}" https://TARGET/api/users)
    if [ "$code" != "404" ] && [ "$code" != "400" ]; then
      echo "[HTTP $code] ${header}: ${v}"
    fi
  done
done

# Test Stripe-style date-based versioning
for date in 2020-01-01 2021-01-01 2021-06-01 2022-01-01 2022-06-01 2023-01-01 2023-06-01 2024-01-01; do
  code=$(curl -s -o /dev/null -w "%{http_code}" -H "Stripe-Version: ${date}" https://TARGET/api/users)
  if [ "$code" != "404" ]; then
    echo "[HTTP $code] Stripe-Version: ${date}"
  fi
done
```

### Phase 3 -- Query Parameter Versioning Discovery

Test for version selection through query parameters.

```bash
# Common query parameter versioning patterns
for param in "version" "v" "api_version" "api-version" "apiVersion" "ver"; do
  for val in 1 2 3 4 5 "1.0" "2.0" "3.0" "2021-01-01" "latest" "beta" "alpha"; do
    code=$(curl -s -o /dev/null -w "%{http_code}" "https://TARGET/api/users?${param}=${val}")
    if [ "$code" != "404" ] && [ "$code" != "400" ]; then
      echo "[HTTP $code] ?${param}=${val}"
    fi
  done
done

# Compare response bodies for version differences
python3 -c "
import requests, json

target = 'https://TARGET/api/users'
params = ['version', 'v', 'api_version']
versions = ['1', '2', '3']

responses = {}
for param in params:
    for ver in versions:
        try:
            r = requests.get(target, params={param: ver}, timeout=10)
            key = f'{param}={ver}'
            responses[key] = {
                'status': r.status_code,
                'length': len(r.text),
                'headers': dict(r.headers)
            }
            print(f'[{r.status_code}] ?{key} (len={len(r.text)})')
        except Exception as e:
            print(f'ERROR ?{param}={ver}: {e}')
"
```

### Phase 4 -- API Documentation and Schema Discovery

Locate OpenAPI/Swagger specs that may reference multiple versions.

```bash
# Common documentation endpoints
for path in /swagger.json /swagger/v1/swagger.json /swagger/v2/swagger.json \
  /api-docs /api-docs/v1 /api-docs/v2 /openapi.json /openapi.yaml \
  /v1/swagger.json /v2/swagger.json /v3/swagger.json \
  /api/swagger.json /api/v1/swagger.json /api/v2/swagger.json \
  /docs /api/docs /redoc /api-explorer /graphql/schema \
  /_swagger /swagger-ui.html /swagger-ui/ /swagger-resources \
  /v1/api-docs /v2/api-docs /v3/api-docs; do
  code=$(curl -s -o /dev/null -w "%{http_code}" "https://TARGET${path}")
  if [ "$code" = "200" ] || [ "$code" = "301" ] || [ "$code" = "302" ]; then
    echo "[HTTP $code] ${path}"
  fi
done

# Extract version info from discovered Swagger/OpenAPI specs
curl -s https://TARGET/swagger.json | python3 -c "
import sys, json
try:
    spec = json.load(sys.stdin)
    print(f'API Title: {spec.get(\"info\", {}).get(\"title\", \"N/A\")}')
    print(f'API Version: {spec.get(\"info\", {}).get(\"version\", \"N/A\")}')
    print(f'Base Path: {spec.get(\"basePath\", \"N/A\")}')
    paths = list(spec.get('paths', {}).keys())
    print(f'Endpoints: {len(paths)}')
    for p in paths[:20]:
        print(f'  {p}')
except:
    print('Not valid JSON or no spec found')
"
```

### Phase 5 -- Changelog and Release Note Enumeration

Changelogs often reveal historical versions and deprecated functionality.

```bash
# Search for changelog/release endpoints
for path in /changelog /CHANGELOG /CHANGELOG.md /api/changelog \
  /release-notes /releases /api/releases /api/versions \
  /api/v1/changelog /api/v2/changelog /whatsnew /updates \
  /docs/changelog /docs/release-notes /developer/changelog; do
  code=$(curl -s -o /dev/null -w "%{http_code}" "https://TARGET${path}")
  if [ "$code" = "200" ]; then
    echo "[HTTP $code] ${path}"
    curl -s "https://TARGET${path}" | head -50
    echo "---"
  fi
done

# Search HTML/JS for version references
curl -s https://TARGET/ | grep -oiE "(api[/_-]?v(ersion)?[/_-]?[0-9]+[.0-9]*|/v[0-9]+/)" | sort -u

# Extract version info from JavaScript bundles
curl -s https://TARGET/main.js 2>/dev/null | grep -oiE "api[/_-]?(version|ver|v)[\"':= ]+[\"']?[0-9]+[.0-9]*" | sort -u
```

### Phase 6 -- Version-Specific Security Comparison

Compare security controls across discovered versions.

```bash
# Compare authentication requirements
python3 -c "
import requests

target = 'https://TARGET'
versions = ['/api/v1', '/api/v2', '/api/v3']
test_endpoints = ['/users', '/users/1', '/admin', '/settings', '/export']

for ver in versions:
    print(f'\n=== {ver} ===')
    for ep in test_endpoints:
        url = f'{target}{ver}{ep}'
        try:
            # Test without auth
            r = requests.get(url, timeout=10)
            auth_status = 'NO AUTH NEEDED' if r.status_code == 200 else f'HTTP {r.status_code}'
            
            # Check for deprecated warnings
            deprecation = r.headers.get('Deprecation', r.headers.get('Sunset', 'none'))
            warning = r.headers.get('Warning', 'none')
            
            print(f'  {ep}: {auth_status} | Deprecation: {deprecation} | Warning: {warning}')
        except:
            print(f'  {ep}: UNREACHABLE')
"

# Test for CORS differences between versions
for ver in v1 v2 v3; do
  echo "=== /api/${ver} CORS ==="
  curl -sI -H "Origin: https://evil.com" "https://TARGET/api/${ver}/users" | grep -i "access-control"
done
```

### Phase 7 -- Subdomain and Alternate Host Version Discovery

Older API versions may be served from different subdomains or hosts.

```bash
# Test version-specific subdomains
for prefix in api-v1 api-v2 api-v3 apiv1 apiv2 apiv3 api1 api2 api3 \
  v1-api v2-api v3-api old-api legacy-api deprecated-api staging-api \
  beta-api alpha-api internal-api; do
  code=$(curl -s -o /dev/null -w "%{http_code}" --connect-timeout 5 "https://${prefix}.TARGET/")
  if [ "$code" != "000" ]; then
    echo "[HTTP $code] ${prefix}.TARGET"
  fi
done

# Check for version routing via Host header
for v in v1 v2 v3; do
  echo "=== Host: ${v}.api.TARGET ==="
  curl -sI -H "Host: ${v}.api.TARGET" https://TARGET/users | head -5
done

# Test internal version headers that might route differently
curl -sI -H "X-Api-Version: internal" https://TARGET/api/users
curl -sI -H "X-Api-Version: debug" https://TARGET/api/users
curl -sI -H "X-Api-Version: admin" https://TARGET/api/users
```

## Quick Reference

| Task | Command |
|------|---------|
| URL path version fuzz | `for v in v1 v2 v3; do curl -so /dev/null -w "%{http_code}" TARGET/api/$v/; done` |
| Header-based version | `curl -sI -H "Api-Version: 1" TARGET/api/users` |
| Query param version | `curl -s "TARGET/api/users?version=1"` |
| Swagger discovery | `curl -s TARGET/swagger.json` |
| Date-based versioning | `curl -sI -H "Accept-Version: 2023-01-01" TARGET/api/users` |
| Accept header version | `curl -sI -H "Accept: application/vnd.api.v1+json" TARGET/api/users` |
| Version subdomain test | `curl -s https://api-v1.TARGET/` |
| Deprecation header check | `curl -sI TARGET/api/v1/users \| grep -i deprecat` |

## Constraints

- Only test API versions within authorized scope
- Rate-limit version enumeration to avoid triggering abuse protections
- Document the versioning scheme in use before deep testing
- Deprecated versions may have different rate limits -- respect them
- Do not assume all versions share the same data store
- Record exact version identifiers and how they were accessed
- Compare security controls per version and flag regressions clearly
- Note any Sunset or Deprecation headers as they indicate planned removal
