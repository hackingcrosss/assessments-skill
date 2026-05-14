---
name: cookie-session-enumeration
description: >
  Analyze cookie security attributes, session token characteristics, entropy quality,
  and session management mechanisms including JWT structure and framework identification.
  Use when analyzing cookie security attributes or session token characteristics.
---

# Cookie and Session Enumeration

## Purpose

Systematically analyze cookies and session tokens used by a web application to identify
weaknesses in session management. This includes auditing cookie security attributes
(Secure, HttpOnly, SameSite), evaluating token entropy and predictability, identifying
session management frameworks, analyzing JWT structure and claims, and detecting insecure
session handling patterns that could lead to session hijacking, fixation, or replay attacks.

## Prerequisites

- Target web application accessible with valid user credentials
- Proxy configured (Burp Suite with Sequencer feature available)
- Browser developer tools available (for cookie inspection)
- CLI tools: curl, python3 with PyJWT library, jwt_tool
- Understanding of the authentication flow (login, MFA, SSO)
- Multiple test accounts at different privilege levels if available

## Core Workflow

### Phase 1: Cookie Discovery and Inventory

1. Authenticate to the application and capture all Set-Cookie headers:
   ```
   curl -s -c cookies.txt -D headers.txt \
     -X POST https://target.com/login \
     -d "username=testuser&password=testpass" \
     -L
   ```
2. List all cookies set across the application:
   ```
   # Extract all Set-Cookie headers from response
   grep -i "Set-Cookie" headers.txt
   ```
3. Browse the application extensively and note cookies set by different pages.
4. Catalog each cookie with its name, value sample, and apparent purpose:
   - Session identifiers (JSESSIONID, PHPSESSID, ASP.NET_SessionId, connect.sid)
   - Authentication tokens (auth_token, access_token, jwt)
   - Preference cookies (lang, theme, timezone)
   - Tracking cookies (analytics, marketing)
   - Anti-CSRF tokens (csrf_token, XSRF-TOKEN)

### Phase 2: Cookie Attribute Analysis

1. For each cookie, verify security attributes:
   ```
   curl -s -I https://target.com/dashboard \
     -H "Cookie: session=<valid_token>" | grep -i "set-cookie"
   ```
2. Check for the Secure flag (cookie only sent over HTTPS):
   ```
   # Missing Secure flag means cookie sent over HTTP too
   # Bad:  Set-Cookie: session=abc123; Path=/
   # Good: Set-Cookie: session=abc123; Path=/; Secure
   ```
3. Check for the HttpOnly flag (cookie inaccessible to JavaScript):
   ```
   # Missing HttpOnly means XSS can steal the cookie
   # Bad:  Set-Cookie: session=abc123; Path=/; Secure
   # Good: Set-Cookie: session=abc123; Path=/; Secure; HttpOnly
   ```
4. Check for the SameSite attribute (CSRF protection):
   ```
   # SameSite=Strict - never sent cross-site
   # SameSite=Lax - sent for top-level navigations only
   # SameSite=None - sent in all contexts (requires Secure)
   # Missing - browser default (Lax in modern browsers)
   ```
5. Check the Domain attribute:
   ```
   # Overly broad domain: Domain=.target.com (shared with all subdomains)
   # Missing domain: restricted to the exact origin (most secure)
   ```
6. Check the Path attribute:
   ```
   # Path=/ means the cookie is sent to every path
   # Narrower paths like Path=/app restrict cookie scope
   ```
7. Check Expires/Max-Age for session cookie persistence:
   ```
   # Session cookie (no Expires/Max-Age) - deleted when browser closes
   # Persistent cookie - survives browser restart
   # Very long Max-Age is suspicious for session tokens
   ```
8. Automated attribute check script:
   ```python
   import http.cookies
   import sys

   raw_cookies = [
       # Paste Set-Cookie headers here
       "session=abc123; Path=/; Secure; HttpOnly; SameSite=Strict",
   ]

   for raw in raw_cookies:
       c = http.cookies.SimpleCookie()
       c.load(raw.split(";")[0])
       name = list(c.keys())[0]
       print(f"\n--- Cookie: {name} ---")
       print(f"  Secure:   {'Secure' in raw}")
       print(f"  HttpOnly: {'HttpOnly' in raw}")
       print(f"  SameSite: {'SameSite' in raw}")
       samesite_val = "Not set"
       if "SameSite=" in raw:
           samesite_val = raw.split("SameSite=")[1].split(";")[0].strip()
       print(f"  SameSite Value: {samesite_val}")
   ```

### Phase 3: Session Token Format Identification

1. Collect multiple session tokens from repeated authentication:
   ```
   for i in $(seq 1 20); do
     curl -s -D - -o /dev/null \
       -X POST https://target.com/login \
       -d "username=testuser&password=testpass" | \
       grep -i "set-cookie" >> session-tokens.txt
   done
   ```
2. Analyze token format characteristics:
   - Length: consistent length suggests hash-based; variable suggests encoded data
   - Character set: hex (0-9a-f), base64 (A-Za-z0-9+/=), base64url (A-Za-z0-9-_)
   - Structure: dots (JWT), colons (Flask), pipes (custom)
3. Identify common session token formats:
   ```
   # JWT: three base64url segments separated by dots
   # eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.signature

   # Flask/itsdangerous: base64.timestamp.signature
   # eyJ1c2VyIjoiYWRtaW4ifQ.ZBC1yQ.KhT0pVsRAjn2vYlK

   # ASP.NET: hex or base64 encoded
   # Express/connect.sid: s%3A<data>.<signature>

   # PHP: alphanumeric string (26-40 chars)
   # PHPSESSID=abc123def456...

   # Java: hex string (32 chars typical)
   # JSESSIONID=A1B2C3D4E5F6...
   ```
4. Check for sequential or predictable patterns in tokens:
   ```python
   # Compare token samples for common prefixes, incrementing values, or timestamps
   tokens = open("session-tokens.txt").readlines()
   for i, t in enumerate(tokens):
       print(f"Token {i}: {t.strip()[:40]}... (len={len(t.strip())})")
   ```

### Phase 4: JWT Analysis

1. Decode JWT tokens without verification:
   ```
   # Using jwt_tool
   jwt_tool <token>

   # Manual decode
   echo -n '<header>' | base64 -d 2>/dev/null
   echo -n '<payload>' | base64 -d 2>/dev/null
   ```
2. Analyze JWT header for algorithm and key information:
   ```json
   {
     "alg": "HS256",
     "typ": "JWT",
     "kid": "key-id-value"
   }
   ```
3. Analyze JWT payload for sensitive claims:
   - `sub` (subject/user ID)
   - `role` or `roles` (authorization)
   - `iss` (issuer)
   - `exp` (expiration)
   - `iat` (issued at)
   - `admin` or `is_admin` (privilege flags)
   - `email`, `username` (PII)
4. Test for common JWT vulnerabilities:
   ```
   # Test algorithm none attack
   jwt_tool <token> -X a

   # Test key confusion (RS256 to HS256)
   jwt_tool <token> -X k -pk public.pem

   # Brute force HMAC secret
   jwt_tool <token> -C -d /usr/share/seclists/Passwords/Common-Credentials/jwt.secrets.list

   # Test null signature
   jwt_tool <token> -X n
   ```
5. Check JWT expiration handling:
   ```
   # Use an expired token and see if it is still accepted
   curl -s https://target.com/api/profile \
     -H "Authorization: Bearer <expired_jwt>" \
     -i
   ```

### Phase 5: Entropy Analysis with Burp Sequencer

1. In Burp Suite, capture a login response that sets the session cookie.
2. Right-click the response and select "Send to Sequencer."
3. Configure the token extraction:
   - Select the cookie or header containing the session token
   - Define the start and end markers for the token value
4. Click "Start live capture" to collect at least 10,000 tokens.
5. Click "Analyze now" to review entropy results:
   - Overall entropy should be at least 64 bits (128+ bits preferred)
   - Character-level and bit-level analysis should show uniform distribution
   - FIPS tests should all pass
6. Low entropy indicates predictable tokens vulnerable to brute-force.

### Phase 6: Session Management Behavior Testing

1. Test session fixation:
   ```
   # Get a pre-authentication session token
   curl -s -c pre-auth-cookies.txt https://target.com/login
   # Authenticate with the same session
   curl -s -b pre-auth-cookies.txt -c post-auth-cookies.txt \
     -X POST https://target.com/login \
     -d "username=testuser&password=testpass"
   # Compare: token MUST change after authentication
   diff pre-auth-cookies.txt post-auth-cookies.txt
   ```
2. Test session invalidation on logout:
   ```
   # Save the authenticated session token
   # Perform logout
   curl -s -b "session=<token>" https://target.com/logout -L
   # Attempt to reuse the token
   curl -s -b "session=<token>" https://target.com/dashboard -i
   # Should return 401/302, not 200
   ```
3. Test concurrent session handling:
   ```
   # Log in from two different sessions
   # Check if the first session is invalidated
   # Check if there is a maximum session limit
   ```
4. Test session timeout:
   ```
   # Note the session token and time
   # Wait for the configured timeout period
   # Attempt to use the session token
   curl -s -b "session=<old_token>" https://target.com/dashboard -i
   ```
5. Test for insecure session transmission:
   ```
   # Check if session cookies are sent over HTTP (non-HTTPS) requests
   curl -s -b "session=<token>" http://target.com/page -i
   ```

### Phase 7: Framework-Specific Session Analysis

1. Identify the session management framework from cookie names and formats:
   ```
   # PHP:        PHPSESSID
   # Java:       JSESSIONID
   # ASP.NET:    ASP.NET_SessionId, .AspNetCore.Session
   # Express:    connect.sid
   # Django:     sessionid, csrftoken
   # Rails:      _app_session
   # Flask:      session (signed cookie)
   # Laravel:    laravel_session, XSRF-TOKEN
   # Spring:     JSESSIONID, XSRF-TOKEN
   ```
2. Check for framework-specific vulnerabilities:
   - PHP: `session.use_only_cookies`, `session.cookie_httponly` defaults
   - ASP.NET: ViewState encryption, machine key issues
   - Flask: client-side session data in signed cookies (can be decoded)
   - Django: `SESSION_COOKIE_SECURE`, `SESSION_COOKIE_HTTPONLY` settings
3. Test framework-specific token manipulation where applicable.

## Quick Reference

| Check                   | What to Look For                    | Risk if Missing/Weak              |
|-------------------------|-------------------------------------|-----------------------------------|
| Secure flag             | Cookie sent only over HTTPS         | Token stolen via MITM             |
| HttpOnly flag           | No JavaScript access                | Token stolen via XSS              |
| SameSite attribute      | Strict or Lax value                 | CSRF attacks possible             |
| Domain scope            | Not overly broad                    | Subdomain cookie theft            |
| Token entropy           | 64+ bits (Sequencer analysis)       | Token prediction/brute-force      |
| Session fixation        | Token changes after login           | Session hijacking                 |
| Logout invalidation     | Token rejected after logout         | Session reuse after logout        |
| JWT algorithm           | Strong algo, no "none"              | Token forgery                     |
| JWT secret strength     | Not in common wordlists             | Token signing bypass              |
| Token expiration        | Reasonable timeout enforced         | Indefinite session persistence    |

## Constraints

- Do not attempt to brute-force session tokens on production systems without authorization
- JWT secret brute-forcing should use targeted wordlists, not exhaustive brute-force
- Sequencer requires sufficient token samples (minimum 1,000, ideally 10,000+)
- Session fixation testing requires the ability to set cookies in a test browser
- Some session stores (Redis, Memcached) may mask token predictability from entropy tests
- Always test from the perspective of multiple user roles when possible
- Document all insecure cookie attributes with their exact Set-Cookie header values
- Flask signed cookies can leak data even if they cannot be forged without the secret key
