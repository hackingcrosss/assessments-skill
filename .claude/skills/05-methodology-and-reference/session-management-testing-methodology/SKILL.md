---
name: session-management-testing-methodology
description: >
  Session token analysis: entropy measurement, cookie attribute testing
  (Secure, HttpOnly, SameSite), session lifecycle (creation, rotation,
  destruction), fixation, concurrent session handling. Use when testing
  session management security in web applications.
---

# Session Management Testing Methodology

## Purpose

Provide a structured approach to testing session management in web
applications. This skill covers session token quality analysis, cookie
security attributes, session lifecycle testing, fixation attacks,
concurrent session handling, and token storage security to identify
weaknesses that could lead to session hijacking or unauthorized access.

## Prerequisites

- Burp Suite with Sequencer extension (for entropy analysis)
- cURL and browser developer tools
- Python 3.x with requests library
- Multiple browser profiles or private windows for concurrent testing
- At least two test accounts with different privilege levels
- Written authorization for session testing
- Access to the application via HTTPS

## Core Workflow

### Phase 1 — Session Token Identification

Identify all session-related tokens and their transport mechanisms.

```bash
# Capture all Set-Cookie headers on login
curl -sI -X POST https://target.example/login \
  -d "username=test&password=test" | grep -i set-cookie

# Capture cookies across the full authentication flow
curl -s -c cookies.txt -L https://target.example/login
cat cookies.txt

curl -s -b cookies.txt -c cookies.txt -X POST https://target.example/login \
  -d "username=test&password=test" -L
cat cookies.txt

# Identify all cookies in browser
# Browser Console:
# document.cookie

# Check for session tokens in other locations
# - Authorization header (Bearer tokens)
# - Custom headers (X-Session-Token, X-Auth-Token)
# - URL parameters (dangerous: ?session=xxx)
# - Hidden form fields
# - localStorage / sessionStorage

# List all cookies with their attributes
curl -sI https://target.example/ | grep -i "set-cookie" | while read -r line; do
  echo "---"
  echo "$line" | tr ';' '\n' | sed 's/^ //'
done

# Check for session token in URL (session ID in GET parameters)
curl -s -L -o /dev/null -w "%{url_effective}" \
  https://target.example/login -d "username=test&password=test"
# If URL contains session ID, this is a high-severity finding
```

### Phase 2 — Cookie Attribute Analysis

Verify security attributes on all session cookies.

```bash
# Comprehensive cookie attribute check
curl -sI https://target.example/ | grep -i "set-cookie"

# After authentication
curl -sI -X POST https://target.example/login \
  -d "username=test&password=test" | grep -i "set-cookie"

# Check each attribute:
# Secure flag — cookie only sent over HTTPS
# HttpOnly flag — cookie not accessible via JavaScript
# SameSite flag — CSRF protection (Strict, Lax, None)
# Domain — scope of cookie (should be specific, not overly broad)
# Path — path scope (should be specific)
# Expires/Max-Age — session cookie vs persistent

# Parse cookie attributes programmatically
python3 -c "
import requests
resp = requests.post('https://target.example/login',
    data={'username': 'test', 'password': 'test'},
    allow_redirects=False)
for name, cookie in resp.cookies.items():
    print(f'Cookie: {name}')
    print(f'  Value length: {len(cookie.value)}')
    print(f'  Domain: {cookie.domain}')
    print(f'  Path: {cookie.path}')
    print(f'  Secure: {cookie.secure}')
    print(f'  HttpOnly: {\"httponly\" in cookie._rest}')
    print(f'  Expires: {cookie.expires}')
    print()
"

# Test if HttpOnly is enforced (from browser Console)
# document.cookie should NOT contain the session cookie name
# If it does, HttpOnly is missing

# Test Secure flag enforcement
# Try accessing the site over HTTP
curl -s http://target.example/ -I | grep -i set-cookie
# Session cookie should not be sent over HTTP

# Test SameSite behavior
# Create a cross-origin form submission to test SameSite=Lax/Strict
```

### Phase 3 — Session Token Entropy Analysis

Measure the randomness and predictability of session tokens.

```bash
# Collect multiple session tokens for analysis
for i in $(seq 1 100); do
  TOKEN=$(curl -s -c - -X POST https://target.example/login \
    -d "username=test&password=test" | grep -i session | awk '{print $NF}')
  echo "$TOKEN"
  # Logout to get a new token next time
  curl -s -b "session=$TOKEN" https://target.example/logout > /dev/null
done > session-tokens.txt

# Analyze token characteristics
python3 -c "
import sys
tokens = open('session-tokens.txt').read().strip().split('\n')
tokens = [t for t in tokens if t.strip()]

print(f'Tokens collected: {len(tokens)}')
print(f'Unique tokens: {len(set(tokens))}')
print(f'Min length: {min(len(t) for t in tokens)}')
print(f'Max length: {max(len(t) for t in tokens)}')

# Check character set
chars = set()
for t in tokens:
    chars.update(set(t))
print(f'Character set: {sorted(chars)}')
print(f'Character set size: {len(chars)}')

# Check for sequential patterns
if len(tokens) >= 2:
    for i in range(1, min(10, len(tokens))):
        print(f'Token {i}: {tokens[i]}')

# Estimate entropy (bits per character)
import math
charset_size = len(chars)
avg_length = sum(len(t) for t in tokens) / len(tokens)
entropy_bits = math.log2(charset_size) * avg_length
print(f'Estimated entropy: {entropy_bits:.0f} bits')
print(f'Minimum recommended: 128 bits')
"

# Use Burp Sequencer for thorough entropy analysis
# 1. Capture login request in Burp
# 2. Right-click > Send to Sequencer
# 3. Select the session token
# 4. Click "Start live capture"
# 5. Collect at least 10,000 tokens
# 6. Analyze results (should show >100 bits of entropy)

# Check for timestamp-based or sequential tokens
python3 -c "
tokens = open('session-tokens.txt').read().strip().split('\n')
import base64
for t in tokens[:5]:
    try:
        decoded = base64.b64decode(t + '==')
        print(f'Base64 decoded: {decoded}')
    except:
        pass
    try:
        decoded = base64.urlsafe_b64decode(t + '==')
        print(f'URL-safe B64 decoded: {decoded}')
    except:
        pass
"
```

### Phase 4 — Session Lifecycle Testing

Test session creation, rotation, and destruction.

```bash
# Session fixation test
# Step 1: Get a pre-authentication session ID
PRE_AUTH=$(curl -s -c - https://target.example/login | grep session | awk '{print $NF}')
echo "Pre-auth session: $PRE_AUTH"

# Step 2: Authenticate with the pre-auth session
curl -s -b "session=$PRE_AUTH" -c - -X POST https://target.example/login \
  -d "username=test&password=test" | grep session
# The session ID MUST change after authentication
# If it remains the same, session fixation is possible

# Session rotation on privilege change
# Test if session ID changes when:
# - User role changes
# - Password is changed
# - Email is updated
TOKEN=$(curl -s -c - -X POST https://target.example/login \
  -d "username=test&password=test" | grep session | awk '{print $NF}')
echo "Before change: $TOKEN"

curl -s -b "session=$TOKEN" -c - -X POST https://target.example/api/change-password \
  -d '{"old_password":"test","new_password":"newtest"}' | grep session
echo "After password change — session should be different"

# Session destruction (logout) testing
TOKEN=$(curl -s -c - -X POST https://target.example/login \
  -d "username=test&password=test" | grep session | awk '{print $NF}')

# Logout
curl -s -b "session=$TOKEN" https://target.example/logout

# Attempt to use session after logout
CODE=$(curl -s -o /dev/null -w "%{http_code}" \
  -b "session=$TOKEN" https://target.example/dashboard)
echo "After logout: HTTP $CODE"
# Should return 401/403 or redirect to login

# Test session timeout (idle timeout)
TOKEN=$(curl -s -c - -X POST https://target.example/login \
  -d "username=test&password=test" | grep session | awk '{print $NF}')
echo "Got session, waiting for idle timeout..."
# Wait for the documented timeout period, then:
CODE=$(curl -s -o /dev/null -w "%{http_code}" \
  -b "session=$TOKEN" https://target.example/dashboard)
echo "After idle timeout: HTTP $CODE"

# Test absolute session timeout
# Sessions should expire after a maximum lifetime regardless of activity
```

### Phase 5 — Session Fixation Attacks

Test for session fixation vulnerabilities in detail.

```bash
# Classic session fixation via URL parameter
# If the app accepts session IDs in URL:
curl -s "https://target.example/login?session=attacker_controlled_id" -I

# Session fixation via cookie injection
# Set a known session before authentication
curl -s -b "session=attacker_fixed_value" -X POST https://target.example/login \
  -d "username=test&password=test" -c - | grep session
# If the cookie value stays as "attacker_fixed_value", fixation works

# Cross-subdomain session fixation
# If Domain attribute is too broad (e.g., .example.com)
# A subdomain attacker can set cookies for the parent domain
# Test: Set cookie from subdomain, check if it's used by main domain

# Session fixation via meta tag / JavaScript injection
# If XSS exists, test:
# <meta http-equiv="Set-Cookie" content="session=attacker_value">
# or: document.cookie = "session=attacker_value";

# Verify the fix: session ID must be regenerated after authentication
python3 -c "
import requests

# Step 1: Get pre-auth session
s = requests.Session()
s.get('https://target.example/login')
pre_cookies = dict(s.cookies)
print(f'Pre-auth cookies: {pre_cookies}')

# Step 2: Login
s.post('https://target.example/login',
    data={'username': 'test', 'password': 'test'})
post_cookies = dict(s.cookies)
print(f'Post-auth cookies: {post_cookies}')

# Step 3: Compare
for name in pre_cookies:
    if name in post_cookies:
        if pre_cookies[name] == post_cookies[name]:
            print(f'WARNING: {name} unchanged after auth — FIXATION POSSIBLE')
        else:
            print(f'OK: {name} changed after auth')
"
```

### Phase 6 — Concurrent Session Testing

Test handling of simultaneous sessions.

```bash
# Test concurrent sessions from different locations
# Login from "Location 1"
TOKEN_1=$(curl -s -c - -X POST https://target.example/login \
  -d "username=test&password=test" | grep session | awk '{print $NF}')

# Login from "Location 2" (same user)
TOKEN_2=$(curl -s -c - -X POST https://target.example/login \
  -d "username=test&password=test" | grep session | awk '{print $NF}')

# Check if both sessions are still valid
CODE_1=$(curl -s -o /dev/null -w "%{http_code}" \
  -b "session=$TOKEN_1" https://target.example/dashboard)
CODE_2=$(curl -s -o /dev/null -w "%{http_code}" \
  -b "session=$TOKEN_2" https://target.example/dashboard)

echo "Session 1: HTTP $CODE_1"
echo "Session 2: HTTP $CODE_2"
# Security policy should define whether concurrent sessions are allowed

# Test session invalidation on password change
# Session 1 is active, user changes password via Session 2
curl -s -b "session=$TOKEN_2" -X POST https://target.example/api/change-password \
  -d '{"old_password":"test","new_password":"newpassword"}'

# Session 1 should be invalidated
CODE_1=$(curl -s -o /dev/null -w "%{http_code}" \
  -b "session=$TOKEN_1" https://target.example/dashboard)
echo "Session 1 after password change: HTTP $CODE_1"

# Test session count limits
TOKENS=()
for i in $(seq 1 10); do
  T=$(curl -s -c - -X POST https://target.example/login \
    -d "username=test&password=test" | grep session | awk '{print $NF}')
  TOKENS+=("$T")
  echo "Session $i created: $T"
done

# Check if oldest sessions are still valid
for i in "${!TOKENS[@]}"; do
  CODE=$(curl -s -o /dev/null -w "%{http_code}" \
    -b "session=${TOKENS[$i]}" https://target.example/dashboard)
  echo "Session $((i+1)): HTTP $CODE"
done
```

### Phase 7 — Reporting and Remediation

Document all session management findings.

For each finding, record:

1. **Issue:** Clear description of the session management weakness
2. **Cookie/Token:** Which session identifier is affected
3. **Evidence:** HTTP request/response showing the vulnerability
4. **Impact:** How the weakness could be exploited
5. **Remediation:** Specific fix with implementation guidance

Common findings to check:

```
Session Token Quality:
  [ ] Entropy >= 128 bits
  [ ] No predictable patterns
  [ ] Not based on user data
  [ ] Sufficiently long (>= 32 characters hex)

Cookie Attributes:
  [ ] Secure flag present
  [ ] HttpOnly flag present
  [ ] SameSite attribute set (Lax or Strict)
  [ ] Domain attribute appropriately scoped
  [ ] Path attribute appropriately scoped
  [ ] Reasonable expiration time

Session Lifecycle:
  [ ] New session ID on authentication
  [ ] New session ID on privilege change
  [ ] Session destroyed on logout (server-side)
  [ ] Idle timeout enforced
  [ ] Absolute timeout enforced
  [ ] Old sessions invalidated on password change

Concurrent Sessions:
  [ ] Policy defined for concurrent sessions
  [ ] Maximum session count enforced
  [ ] Sessions invalidated on credential change
```

## Quick Reference

| Test Area         | Tools                     | Key Technique                     |
|-------------------|---------------------------|-----------------------------------|
| Token Entropy     | Burp Sequencer, Python    | Statistical randomness analysis   |
| Cookie Attributes | curl, DevTools            | Header inspection                 |
| Session Fixation  | curl, Burp Suite          | Pre-auth token comparison         |
| Session Lifecycle | curl, Python requests     | Token tracking across events      |
| Concurrent Login  | Multiple browsers/curl    | Parallel authentication           |
| Token Storage     | Browser DevTools          | Storage location inspection       |
| Timeout Testing   | curl with delays          | Idle and absolute timeout check   |

## Recommended Tools

| Tool | Purpose | Install |
|------|---------|---------|
| **Burp Suite Sequencer** | Session token entropy analysis | `apt install burpsuite` |
| **jwt_tool** | JWT session token manipulation | `git clone https://github.com/ticarpi/jwt_tool` |
| **hashcat** | JWT HMAC key cracking (mode 16500) | `apt install hashcat` |
| **Autorize** | Authorization enforcement detection | Burp BApp Store |
| **ffuf** | Session fixation and cookie fuzzing | `apt install ffuf` |

> See `/skills/00-tools-reference/SKILL.md` for full tool documentation.

## Constraints

- Session testing requires careful coordination to avoid disrupting other testers
- Entropy analysis needs at least 100 tokens for meaningful results (10,000 for Burp Sequencer)
- Timeout testing is time-consuming; plan accordingly
- Session fixation testing must use test accounts only
- Concurrent session testing may trigger security alerts; inform the SOC
- Some frameworks (e.g., PHP, .NET) manage sessions automatically; findings may require framework-level fixes
- Do not capture or store real user session tokens
- Cookie attribute testing requires HTTPS access to the target
- Session destruction must be verified server-side, not just client-side cookie deletion
- Report missing cookie attributes even on non-session cookies if they contain sensitive data
