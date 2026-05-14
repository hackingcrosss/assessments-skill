---
name: api-rate-limit-enumeration
description: >
  Mapping rate limits per endpoint, identifying unprotected endpoints, X-RateLimit header
  analysis, testing bypass via X-Forwarded-For, API key rotation, and endpoint aliasing.
  Use when enumerating rate limiting configurations across web API endpoints.
---

# API Rate Limit Enumeration

## Purpose

Systematically discover and map rate limiting configurations across all API endpoints.
Rate limits vary by endpoint, HTTP method, authentication state, and user role. Endpoints
without rate limiting are vulnerable to brute force, credential stuffing, enumeration,
and denial of service. This skill identifies rate limit thresholds, tracks enforcement
headers, discovers unprotected endpoints, and tests common bypass techniques.

## Prerequisites

- Authorized scope with target API URLs confirmed
- Explicit authorization for rate limit testing (can trigger alerts)
- curl or httpie for request crafting
- Python 3.8+ with `requests` and `asyncio`
- Burp Suite Intruder or Turbo Intruder for rate testing
- Multiple IP addresses or proxy chains if testing IP-based limits
- Multiple API keys or test accounts if testing key-based limits
- Timing measurement tools (time command, Python time module)

## Core Workflow

### Phase 1 -- Rate Limit Header Discovery

Identify rate limit response headers that reveal configuration details.

```bash
# Check for standard rate limit headers
curl -sI https://TARGET/api/v1/users | grep -iE "^(x-ratelimit|x-rate-limit|ratelimit|rate-limit|retry-after|x-retry)"

# Common rate limit header patterns
# X-RateLimit-Limit: max requests allowed
# X-RateLimit-Remaining: requests remaining in window
# X-RateLimit-Reset: timestamp when window resets
# Retry-After: seconds until retry is allowed

# Enumerate headers across multiple endpoints
for path in / /api /api/v1/users /api/v1/me /login /register \
  /api/v1/search /api/v1/export /api/v1/auth/token \
  /api/v1/password/reset /graphql; do
  echo "=== ${path} ==="
  curl -sI "https://TARGET${path}" 2>/dev/null | grep -iE "ratelimit|rate-limit|retry-after|x-retry|x-quota"
  echo ""
done

# Check rate limit headers for authenticated vs unauthenticated
echo "=== Unauthenticated ==="
curl -sI https://TARGET/api/v1/users | grep -i ratelimit
echo "=== Authenticated ==="
curl -sI -H "Authorization: Bearer TOKEN" https://TARGET/api/v1/users | grep -i ratelimit
```

### Phase 2 -- Threshold Measurement

Determine the exact rate limit threshold for each endpoint.

```bash
# Measure rate limit threshold by incrementally sending requests
python3 -c "
import requests
import time

target = 'https://TARGET/api/v1/users'
headers = {}  # Add auth headers if needed

count = 0
start = time.time()
rate_limited = False

for i in range(200):
    r = requests.get(target, headers=headers, timeout=10)
    count += 1
    
    remaining = r.headers.get('X-RateLimit-Remaining', 'N/A')
    limit = r.headers.get('X-RateLimit-Limit', 'N/A')
    
    if r.status_code == 429:
        retry_after = r.headers.get('Retry-After', 'N/A')
        elapsed = time.time() - start
        print(f'RATE LIMITED at request #{count} after {elapsed:.1f}s')
        print(f'  Limit: {limit}')
        print(f'  Remaining: {remaining}')
        print(f'  Retry-After: {retry_after}')
        print(f'  Response: {r.text[:200]}')
        rate_limited = True
        break
    
    if i % 10 == 0:
        print(f'Request #{count}: HTTP {r.status_code} | Remaining: {remaining}/{limit}')

if not rate_limited:
    elapsed = time.time() - start
    print(f'No rate limit hit after {count} requests in {elapsed:.1f}s')
"

# Quick threshold test with bash
count=0
for i in $(seq 1 100); do
  code=$(curl -s -o /dev/null -w "%{http_code}" https://TARGET/api/v1/users)
  count=$((count + 1))
  if [ "$code" = "429" ]; then
    echo "Rate limited at request #${count}"
    break
  fi
  [ $((count % 10)) -eq 0 ] && echo "Request #${count}: HTTP ${code}"
done
```

### Phase 3 -- Per-Endpoint Rate Limit Mapping

Map different rate limits across endpoints to find inconsistencies.

```bash
python3 -c "
import requests
import time

target = 'https://TARGET'
endpoints = {
    'GET /api/v1/users': ('GET', '/api/v1/users'),
    'POST /api/v1/auth/login': ('POST', '/api/v1/auth/login'),
    'POST /api/v1/password/reset': ('POST', '/api/v1/password/reset'),
    'GET /api/v1/search': ('GET', '/api/v1/search'),
    'POST /api/v1/register': ('POST', '/api/v1/register'),
    'GET /api/v1/export': ('GET', '/api/v1/export'),
    'POST /api/v1/contact': ('POST', '/api/v1/contact'),
    'GET /api/v1/health': ('GET', '/api/v1/health'),
    'POST /graphql': ('POST', '/graphql'),
    'GET /api/v1/admin': ('GET', '/api/v1/admin'),
}

results = {}
for name, (method, path) in endpoints.items():
    url = f'{target}{path}'
    first_r = requests.request(method, url, timeout=10)
    
    limit = first_r.headers.get('X-RateLimit-Limit', 'N/A')
    remaining = first_r.headers.get('X-RateLimit-Remaining', 'N/A')
    reset = first_r.headers.get('X-RateLimit-Reset', 'N/A')
    
    results[name] = {
        'status': first_r.status_code,
        'limit': limit,
        'remaining': remaining,
        'reset': reset
    }
    print(f'{name}: HTTP {first_r.status_code} | Limit: {limit} | Remaining: {remaining} | Reset: {reset}')
    time.sleep(0.5)

# Highlight unprotected endpoints
print('\n=== UNPROTECTED ENDPOINTS (no rate limit headers) ===')
for name, data in results.items():
    if data['limit'] == 'N/A' and data['remaining'] == 'N/A':
        print(f'  {name}')
"
```

### Phase 4 -- Rate Limit Bypass via IP Manipulation

Test if rate limits can be bypassed using IP spoofing headers.

```bash
# Test X-Forwarded-For bypass
python3 -c "
import requests
import random

target = 'https://TARGET/api/v1/auth/login'
payload = {'username': 'admin', 'password': 'test'}

# First, trigger rate limit normally
for i in range(50):
    r = requests.post(target, json=payload, timeout=10)
    if r.status_code == 429:
        print(f'Rate limited normally at request #{i+1}')
        break

# Now try with rotating X-Forwarded-For
print('\n=== Testing X-Forwarded-For bypass ===')
bypass_headers = [
    'X-Forwarded-For',
    'X-Real-IP',
    'X-Original-Forwarded-For',
    'X-Originating-IP',
    'True-Client-IP',
    'CF-Connecting-IP',
    'X-Client-IP',
    'Forwarded',
    'X-Remote-IP',
    'X-Remote-Addr',
]

for header in bypass_headers:
    ip = f'{random.randint(1,254)}.{random.randint(1,254)}.{random.randint(1,254)}.{random.randint(1,254)}'
    r = requests.post(target, json=payload, headers={header: ip}, timeout=10)
    status = 'BYPASSED' if r.status_code != 429 else 'BLOCKED'
    print(f'  [{status}] {header}: {ip} -> HTTP {r.status_code}')
"

# Test with multiple X-Forwarded-For values
curl -s -o /dev/null -w "%{http_code}" \
  -H "X-Forwarded-For: 1.2.3.4, 5.6.7.8" \
  -X POST https://TARGET/api/v1/auth/login \
  -d '{"username":"admin","password":"test"}'
```

### Phase 5 -- Authentication-Based Rate Limit Bypass

Test if different API keys or user sessions have separate rate limit pools.

```bash
python3 -c "
import requests
import time

target = 'https://TARGET/api/v1/users'

# Test with different authentication states
auth_states = [
    ('No Auth', {}),
    ('User A', {'Authorization': 'Bearer TOKEN_A'}),
    ('User B', {'Authorization': 'Bearer TOKEN_B'}),
    ('API Key A', {'X-API-Key': 'KEY_A'}),
    ('API Key B', {'X-API-Key': 'KEY_B'}),
]

for name, headers in auth_states:
    r = requests.get(target, headers=headers, timeout=10)
    limit = r.headers.get('X-RateLimit-Limit', 'N/A')
    remaining = r.headers.get('X-RateLimit-Remaining', 'N/A')
    print(f'{name}: HTTP {r.status_code} | Limit: {limit} | Remaining: {remaining}')
"

# Test if unauthenticated endpoints share limits with authenticated
# Exhaust limit on unauthenticated, then test authenticated
python3 -c "
import requests

target = 'https://TARGET/api/v1/search?q=test'

# Exhaust unauthenticated limit
for i in range(100):
    r = requests.get(target, timeout=10)
    if r.status_code == 429:
        print(f'Unauth rate limited at #{i+1}')
        break

# Test if authenticated request is also limited
r = requests.get(target, headers={'Authorization': 'Bearer TOKEN'}, timeout=10)
print(f'Authenticated after unauth exhaust: HTTP {r.status_code}')
remaining = r.headers.get('X-RateLimit-Remaining', 'N/A')
print(f'Remaining: {remaining}')
"
```

### Phase 6 -- Endpoint Aliasing Bypass

Test if rate limits apply per path or if path variations bypass them.

```bash
# Test URL path variations that resolve to the same endpoint
python3 -c "
import requests

target = 'https://TARGET'
base_path = '/api/v1/users'

# Path variations that may resolve identically
variations = [
    '/api/v1/users',
    '/api/v1/users/',
    '/api/v1/users?',
    '/api/v1/users#',
    '/api/v1/users;',
    '/API/V1/USERS',
    '/api/v1/./users',
    '/api/v1/users/../users',
    '/api//v1//users',
    '/api/v1/users%2f',
    '/api/v1/users%00',
    '//api/v1/users',
    '/api/v1/users.json',
    '/api/v1/users.html',
]

for var in variations:
    r = requests.get(f'{target}{var}', timeout=10, allow_redirects=False)
    remaining = r.headers.get('X-RateLimit-Remaining', 'N/A')
    print(f'[{r.status_code}] {var:40s} Remaining: {remaining}')
"

# Test HTTP method variation
for method in GET HEAD POST PUT PATCH; do
  echo "=== $method ==="
  curl -sI -X "$method" https://TARGET/api/v1/users | grep -i ratelimit
done
```

### Phase 7 -- Rate Limit Recovery and Window Analysis

Analyze the rate limit window behavior and recovery patterns.

```bash
python3 -c "
import requests
import time

target = 'https://TARGET/api/v1/users'

# Exhaust the rate limit
print('=== Exhausting rate limit ===')
for i in range(200):
    r = requests.get(target, timeout=10)
    if r.status_code == 429:
        reset_header = r.headers.get('X-RateLimit-Reset', '')
        retry_after = r.headers.get('Retry-After', '')
        print(f'Rate limited at #{i+1}')
        print(f'  X-RateLimit-Reset: {reset_header}')
        print(f'  Retry-After: {retry_after}')
        
        # Determine window type
        if reset_header:
            try:
                reset_ts = int(reset_header)
                now = int(time.time())
                window = reset_ts - now
                print(f'  Window: {window} seconds (fixed window)')
            except:
                print(f'  Reset value: {reset_header}')
        
        # Wait and test recovery
        print('\n=== Testing recovery ===')
        for wait in [1, 5, 10, 30, 60]:
            time.sleep(wait)
            r2 = requests.get(target, timeout=10)
            remaining = r2.headers.get('X-RateLimit-Remaining', 'N/A')
            print(f'  After {wait}s wait: HTTP {r2.status_code} | Remaining: {remaining}')
            if r2.status_code != 429:
                print(f'  Recovery after {wait}s')
                break
        break

print('\n=== Window type analysis ===')
# Fixed window: resets at specific timestamps
# Sliding window: resets relative to first request
# Token bucket: gradual refill
print('Check X-RateLimit-Reset values across multiple windows to determine type')
"
```

## Quick Reference

| Task | Command |
|------|---------|
| Check rate limit headers | `curl -sI TARGET/api/users \| grep -i ratelimit` |
| Quick threshold test | `for i in $(seq 1 100); do curl -so /dev/null -w "%{http_code}\n" TARGET/api; done` |
| X-Forwarded-For bypass | `curl -sI -H "X-Forwarded-For: 1.2.3.4" TARGET/api` |
| Retry-After check | `curl -sI TARGET/api \| grep -i retry-after` |
| Method variation test | `for m in GET POST PUT; do curl -sI -X $m TARGET/api; done` |
| Path aliasing test | `curl -sI TARGET/api/v1/users/ vs TARGET/api/v1/users` |
| Auth state comparison | `curl -sI TARGET/api vs curl -sI -H "Authorization: Bearer X" TARGET/api` |
| Window recovery test | `sleep 60 && curl -sI TARGET/api \| grep ratelimit` |

## Constraints

- Obtain explicit authorization before rate limit testing -- it generates high request volumes
- Do not exhaust rate limits on production critical endpoints
- Start with conservative request rates and increase gradually
- Monitor for account lockout -- rate limit testing on auth endpoints may trigger lockout
- Document exact thresholds, window sizes, and reset behavior per endpoint
- Test during off-peak hours to minimize impact on other users
- Do not use rate limit bypass techniques for actual brute force attacks
- Record all findings with reproducible request sequences
