---
name: rate-limit-fingerprinting
description: >
  Probing rate limiting behavior per endpoint, identifying unprotected endpoints,
  rate limit header analysis (X-RateLimit-*), bypass detection via header
  manipulation, IP rotation, and API key switching.
  Use when mapping rate limiting configurations during web application reconnaissance.
---

# Rate Limit Fingerprinting

## Purpose

Map the rate limiting configurations across all endpoints of a target web application.
Rate limits are a critical defense layer for authentication endpoints, API calls,
and resource-intensive operations. Understanding exactly where rate limits exist,
their thresholds, reset windows, and bypass potential directly informs brute-force
feasibility, denial-of-service risk assessment, and business logic abuse vectors.

## Prerequisites

- **curl** — HTTP request timing and header analysis
- **httpx** — Parallel HTTP probing
- **ffuf** — Fast fuzzer for rapid request generation
- **Turbo Intruder** (Burp extension) — Precision rate limit testing
- **jq** — JSON response parsing
- **GNU parallel** — Parallel request execution
- **ab / wrk / hey** — HTTP load testing tools
- Multiple source IPs or proxy chains (for bypass testing)
- Rate limit-aware request pacing

## Core Workflow

### Phase 1 — Rate Limit Header Discovery

Identify which endpoints return rate limit headers and extract their configurations.

```bash
TARGET="https://target.example.com"
mkdir -p ratelimit_recon

# Endpoints to test (populated from prior recon)
ENDPOINTS=(
  "/"
  "/api/login"
  "/api/register"
  "/api/forgot-password"
  "/api/users"
  "/api/search"
  "/api/upload"
  "/api/data"
  "/api/export"
  "/graphql"
  "/api/admin"
  "/api/webhook"
)

# Collect rate limit headers from each endpoint
echo "=== Rate Limit Header Discovery ==="
for ep in "${ENDPOINTS[@]}"; do
  echo "--- ${ep} ---"
  HEADERS=$(curl -sk -I "${TARGET}${ep}" 2>/dev/null)
  echo "$HEADERS" | grep -iE "^(x-ratelimit|x-rate-limit|ratelimit|retry-after|x-throttle|x-quota)" | tee -a ratelimit_recon/headers.txt
  # Also check response body for rate limit info
  curl -sk "${TARGET}${ep}" 2>/dev/null | jq -r '.rateLimit // .rate_limit // .rateLimitInfo // empty' 2>/dev/null
done

# Common rate limit header patterns
# X-RateLimit-Limit: total allowed requests
# X-RateLimit-Remaining: requests left in window
# X-RateLimit-Reset: timestamp/seconds until reset
# Retry-After: seconds to wait after being throttled
# RateLimit-Policy: rate limit policy description (RFC draft)

# Parse discovered headers into a summary
echo ""
echo "=== Rate Limit Configuration Summary ==="
grep -iP "x-ratelimit-limit" ratelimit_recon/headers.txt 2>/dev/null | sort -u
grep -iP "x-ratelimit-remaining" ratelimit_recon/headers.txt 2>/dev/null | sort -u
grep -iP "x-ratelimit-reset" ratelimit_recon/headers.txt 2>/dev/null | sort -u
```

### Phase 2 — Threshold Detection

Determine the exact rate limit threshold for each endpoint through controlled probing.

```bash
# Threshold detection function
detect_threshold() {
  local endpoint="$1"
  local method="${2:-GET}"
  local max_requests=200

  echo "=== Threshold Detection: ${method} ${endpoint} ==="
  local last_status=200
  local throttled_at=0

  for i in $(seq 1 $max_requests); do
    if [[ "$method" == "POST" ]]; then
      STATUS=$(curl -sk -X POST -o /dev/null -w "%{http_code}" \
        "${TARGET}${endpoint}" \
        -H "Content-Type: application/json" -d '{}')
    else
      STATUS=$(curl -sk -o /dev/null -w "%{http_code}" "${TARGET}${endpoint}")
    fi

    REMAINING=$(curl -sk -I "${TARGET}${endpoint}" 2>/dev/null | \
      grep -i "x-ratelimit-remaining" | awk '{print $2}' | tr -d '\r')

    if [[ "$STATUS" == "429" || "$STATUS" == "403" ]]; then
      echo "THROTTLED at request #${i} (HTTP ${STATUS})"
      throttled_at=$i

      # Capture retry-after information
      curl -sk -I "${TARGET}${endpoint}" 2>/dev/null | \
        grep -iE "^(retry-after|x-ratelimit-reset)" | tr -d '\r'
      break
    fi

    # Log every 10th request
    [[ $((i % 10)) -eq 0 ]] && echo "  Request #${i}: HTTP ${STATUS}, Remaining: ${REMAINING:-unknown}"
  done

  [[ $throttled_at -eq 0 ]] && echo "NOT THROTTLED after ${max_requests} requests"
}

# Test key endpoints
detect_threshold "/api/login" "POST"
detect_threshold "/api/search" "GET"
detect_threshold "/api/users" "GET"
detect_threshold "/api/forgot-password" "POST"

# Test with different Content-Types
echo "=== Content-Type Rate Limit Variance ==="
for ct in "application/json" "application/x-www-form-urlencoded" "multipart/form-data"; do
  echo "Content-Type: ${ct}"
  for i in $(seq 1 50); do
    STATUS=$(curl -sk -X POST -o /dev/null -w "%{http_code}" \
      "${TARGET}/api/login" -H "Content-Type: ${ct}" -d "user=test&pass=test")
    [[ "$STATUS" == "429" ]] && echo "  Throttled at #${i} with ${ct}" && break
  done
done
```

### Phase 3 — Reset Window Analysis

Determine how long rate limit windows last and how they reset.

```bash
echo "=== Rate Limit Reset Window Analysis ==="

# First, hit the rate limit
for i in $(seq 1 200); do
  STATUS=$(curl -sk -o /dev/null -w "%{http_code}" "${TARGET}/api/login" \
    -X POST -H "Content-Type: application/json" -d '{"u":"test","p":"test"}')
  [[ "$STATUS" == "429" ]] && break
done

if [[ "$STATUS" == "429" ]]; then
  echo "Rate limit hit. Testing reset window..."

  # Check Retry-After header
  RETRY=$(curl -sk -I "${TARGET}/api/login" -X POST \
    -H "Content-Type: application/json" -d '{"u":"test","p":"test"}' | \
    grep -i "retry-after" | awk '{print $2}' | tr -d '\r')
  echo "Retry-After: ${RETRY:-not provided}"

  # Check X-RateLimit-Reset
  RESET=$(curl -sk -I "${TARGET}/api/login" -X POST \
    -H "Content-Type: application/json" -d '{"u":"test","p":"test"}' | \
    grep -i "x-ratelimit-reset" | awk '{print $2}' | tr -d '\r')
  echo "X-RateLimit-Reset: ${RESET:-not provided}"

  # Probe at intervals to find actual reset time
  INTERVALS=(5 10 15 30 60 120 300)
  for interval in "${INTERVALS[@]}"; do
    echo "Waiting ${interval}s..."
    sleep $interval
    STATUS=$(curl -sk -o /dev/null -w "%{http_code}" "${TARGET}/api/login" \
      -X POST -H "Content-Type: application/json" -d '{"u":"test","p":"test"}')
    echo "  After ${interval}s: HTTP ${STATUS}"
    [[ "$STATUS" != "429" ]] && echo "  RESET WINDOW: ~${interval}s" && break
  done
fi

# Determine if the rate limit is sliding window or fixed window
echo ""
echo "=== Window Type Detection ==="
echo "Send requests at measured intervals to detect sliding vs fixed window behavior"
echo "Fixed window: all requests reset at a specific time boundary"
echo "Sliding window: each request independently expires after the window duration"
echo "Token bucket: steady refill rate regardless of request pattern"
```

### Phase 4 — Unprotected Endpoint Identification

Find endpoints that lack rate limiting entirely.

```bash
echo "=== Unprotected Endpoint Detection ==="

# Test each endpoint with rapid requests
for ep in "${ENDPOINTS[@]}"; do
  THROTTLED=false
  for i in $(seq 1 100); do
    STATUS=$(curl -sk -o /dev/null -w "%{http_code}" "${TARGET}${ep}")
    if [[ "$STATUS" == "429" ]]; then
      THROTTLED=true
      echo "PROTECTED: ${ep} (throttled at request #${i})"
      break
    fi
  done
  [[ "$THROTTLED" == "false" ]] && echo "UNPROTECTED: ${ep} (100 requests, no throttle)"
done

# Critical endpoints that SHOULD have rate limits
CRITICAL_ENDPOINTS=(
  "/api/login" "/api/auth" "/api/authenticate"
  "/api/register" "/api/signup"
  "/api/forgot-password" "/api/reset-password"
  "/api/verify-otp" "/api/verify-code" "/api/2fa"
  "/api/change-password" "/api/change-email"
)

echo ""
echo "=== Critical Endpoint Rate Limit Check ==="
for ep in "${CRITICAL_ENDPOINTS[@]}"; do
  EXISTS=$(curl -sk -o /dev/null -w "%{http_code}" "${TARGET}${ep}")
  [[ "$EXISTS" == "404" ]] && continue

  THROTTLED=false
  for i in $(seq 1 100); do
    STATUS=$(curl -sk -X POST -o /dev/null -w "%{http_code}" \
      "${TARGET}${ep}" -H "Content-Type: application/json" -d '{}')
    if [[ "$STATUS" == "429" ]]; then
      THROTTLED=true
      echo "PROTECTED: ${ep} (threshold ~${i})"
      break
    fi
  done
  [[ "$THROTTLED" == "false" ]] && echo "*** UNPROTECTED CRITICAL: ${ep} ***"
done
```

### Phase 5 — Rate Limit Bypass Techniques

Test common techniques for circumventing rate limits.

```bash
echo "=== Rate Limit Bypass Testing ==="

# First, confirm the endpoint is rate-limited
EP="/api/login"

# Bypass via X-Forwarded-For header rotation
echo "--- X-Forwarded-For Bypass ---"
for i in $(seq 1 20); do
  FAKE_IP="10.0.${RANDOM}.${RANDOM}"
  STATUS=$(curl -sk -X POST -o /dev/null -w "%{http_code}" "${TARGET}${EP}" \
    -H "Content-Type: application/json" \
    -H "X-Forwarded-For: ${FAKE_IP}" \
    -d '{"username":"test","password":"test"}')
  echo "X-Forwarded-For: ${FAKE_IP} -> HTTP ${STATUS}"
done

# Bypass via other IP-related headers
IP_HEADERS=(
  "X-Originating-IP" "X-Remote-IP" "X-Remote-Addr"
  "X-Client-IP" "X-Real-IP" "True-Client-IP"
  "CF-Connecting-IP" "X-Forwarded-Host"
  "X-Original-URL" "X-Rewrite-URL"
  "Forwarded: for="
)

echo ""
echo "--- IP Header Rotation Bypass ---"
for header in "${IP_HEADERS[@]}"; do
  FAKE_IP="192.168.${RANDOM}.${RANDOM}"
  if [[ "$header" == *"="* ]]; then
    STATUS=$(curl -sk -X POST -o /dev/null -w "%{http_code}" "${TARGET}${EP}" \
      -H "Content-Type: application/json" \
      -H "${header}${FAKE_IP}" \
      -d '{"username":"test","password":"test"}')
  else
    STATUS=$(curl -sk -X POST -o /dev/null -w "%{http_code}" "${TARGET}${EP}" \
      -H "Content-Type: application/json" \
      -H "${header}: ${FAKE_IP}" \
      -d '{"username":"test","password":"test"}')
  fi
  echo "${header}: ${FAKE_IP} -> HTTP ${STATUS}"
done

# Case variation bypass
echo ""
echo "--- URL Case Variation Bypass ---"
CASE_VARIATIONS=(
  "/API/LOGIN" "/Api/Login" "/api/Login"
  "/api/login/" "/api/login?" "/api/login#"
  "/api/./login" "/api//login" "/%61%70%69/%6c%6f%67%69%6e"
)
for variant in "${CASE_VARIATIONS[@]}"; do
  STATUS=$(curl -sk -X POST -o /dev/null -w "%{http_code}" "${TARGET}${variant}" \
    -H "Content-Type: application/json" -d '{"username":"test","password":"test"}')
  echo "${variant} -> HTTP ${STATUS}"
done

# HTTP method variation
echo ""
echo "--- HTTP Method Bypass ---"
for method in GET POST PUT PATCH; do
  STATUS=$(curl -sk -X ${method} -o /dev/null -w "%{http_code}" "${TARGET}${EP}" \
    -H "Content-Type: application/json" -d '{"username":"test","password":"test"}')
  echo "${method} -> HTTP ${STATUS}"
done

# API version bypass
echo ""
echo "--- API Version Bypass ---"
for version in "v1" "v2" "v3" ""; do
  VPATH="/api/${version}/login"
  [[ -z "$version" ]] && VPATH="/api/login"
  STATUS=$(curl -sk -X POST -o /dev/null -w "%{http_code}" "${TARGET}${VPATH}" \
    -H "Content-Type: application/json" -d '{"username":"test","password":"test"}')
  echo "${VPATH} -> HTTP ${STATUS}"
done
```

### Phase 6 — Per-Account vs Per-IP Rate Limit Differentiation

Determine whether rate limits apply per-IP, per-account, per-API-key, or globally.

```bash
echo "=== Rate Limit Scope Analysis ==="

# Test if different usernames have independent limits
echo "--- Per-Account Testing ---"
USERS=("user1@test.com" "user2@test.com" "user3@test.com")
for user in "${USERS[@]}"; do
  COUNT=0
  for i in $(seq 1 50); do
    STATUS=$(curl -sk -X POST -o /dev/null -w "%{http_code}" "${TARGET}/api/login" \
      -H "Content-Type: application/json" \
      -d "{\"username\":\"${user}\",\"password\":\"wrong\"}")
    [[ "$STATUS" == "429" ]] && echo "User ${user}: throttled at #${i}" && break
    COUNT=$i
  done
  [[ $COUNT -eq 50 ]] && echo "User ${user}: not throttled after 50 requests"
done

# Test if different API keys have independent limits
echo ""
echo "--- Per-API-Key Testing ---"
for i in 1 2 3; do
  KEY="test-api-key-${i}"
  COUNT=0
  for j in $(seq 1 50); do
    STATUS=$(curl -sk -o /dev/null -w "%{http_code}" "${TARGET}/api/data" \
      -H "X-API-Key: ${KEY}")
    [[ "$STATUS" == "429" ]] && echo "Key ${KEY}: throttled at #${j}" && break
    COUNT=$j
  done
  [[ $COUNT -eq 50 ]] && echo "Key ${KEY}: not throttled after 50 requests"
done

# Test if authenticated vs unauthenticated have different limits
echo ""
echo "--- Auth vs Unauth Limits ---"
echo "Unauthenticated:"
for i in $(seq 1 50); do
  STATUS=$(curl -sk -o /dev/null -w "%{http_code}" "${TARGET}/api/data")
  [[ "$STATUS" == "429" ]] && echo "  Throttled at #${i}" && break
done

echo "Authenticated (if token available):"
# AUTH_TOKEN="Bearer ..."
# for i in $(seq 1 50); do
#   STATUS=$(curl -sk -o /dev/null -w "%{http_code}" "${TARGET}/api/data" \
#     -H "Authorization: ${AUTH_TOKEN}")
#   [[ "$STATUS" == "429" ]] && echo "  Throttled at #${i}" && break
# done
```

### Phase 7 — Consolidation and Reporting

Document rate limiting findings with security implications.

```bash
cat <<REPORT > ratelimit_recon/rate_limit_report.txt
=== Rate Limit Fingerprinting Report ===
Target: ${TARGET}
Date: $(date -u +%Y-%m-%dT%H:%M:%SZ)

--- Rate Limit Headers ---
$(sort -u ratelimit_recon/headers.txt 2>/dev/null)

--- Endpoint Rate Limit Map ---
Endpoint | Threshold | Window | Headers | Scope
---------|-----------|--------|---------|------
[Table of per-endpoint rate limit configurations]

--- Unprotected Critical Endpoints ---
[List of authentication/sensitive endpoints without rate limits]

--- Bypass Techniques ---
X-Forwarded-For rotation: [effective/blocked]
URL case variation: [effective/blocked]
HTTP method variation: [effective/blocked]
API version switching: [effective/blocked]
IP header spoofing: [effective/blocked]

--- Rate Limit Scope ---
Type: [per-IP / per-account / per-API-key / global]
Authenticated vs unauthenticated: [same/different thresholds]

--- Security Implications ---
1. Brute-force feasibility: [assessment based on thresholds and bypass options]
2. Account lockout policy: [present/absent]
3. Credential stuffing risk: [high/medium/low]
4. API abuse potential: [assessment]
5. DoS amplification: [assessment of resource-heavy unprotected endpoints]

--- Recommendations ---
- Implement rate limiting on all authentication endpoints
- Use server-side rate limiting, not header-based client trust
- Rate limit by account + IP combination for login endpoints
- Implement progressive delays after failed authentication attempts
- Ignore client-supplied IP headers for rate limit keying
REPORT
```

## Quick Reference

| Task | Command / Tool |
|---|---|
| Header discovery | `curl -I` and grep for X-RateLimit headers |
| Threshold detection | Incremental request loop until 429 |
| Reset window | Wait intervals after hitting limit |
| Unprotected endpoints | Rapid-fire 100 requests without 429 |
| X-Forwarded-For bypass | Rotate fake IPs in XFF header |
| URL variation bypass | Case changes, encoding, path tricks |
| Scope detection | Test same endpoint with different accounts/keys |
| Load testing | `wrk` / `hey` / `ab` for high-volume testing |

## Constraints

- Rate limit testing inherently involves sending many requests; obtain explicit authorization for load-related testing
- Hitting rate limits on authentication endpoints may trigger account lockout; use test accounts only
- IP-based rate limit bypass testing reveals infrastructure trust model; document carefully
- Some rate limits are enforced at the CDN/WAF layer, not the application; identify which layer is responsible
- Reset window detection requires waiting real time; budget testing time accordingly
- Do not exceed 1000 requests per endpoint without specific authorization for load testing
- Rate limit evasion in production may constitute denial-of-service; test bypass techniques cautiously
- Per-account rate limit testing requires multiple valid or test accounts
- Results may differ between development, staging, and production environments; note the environment tested
- Document all bypass techniques found, even if they require impractical conditions, as defense improvements
