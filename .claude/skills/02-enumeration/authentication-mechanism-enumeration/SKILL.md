---
name: authentication-mechanism-enumeration
description: >
  Mapping all authentication methods including Basic, Bearer, OAuth, JWT, SAML, API keys,
  session cookies, mutual TLS, WebAuthn, and custom auth headers. Use when enumerating
  authentication mechanisms in a web application.
---

# Authentication Mechanism Enumeration

## Purpose

Identify and map every authentication mechanism supported by the target application.
Applications frequently support multiple authentication methods simultaneously, and
weaker or legacy methods may be exploitable even when stronger methods exist. This skill
systematically discovers authentication endpoints, supported schemes, token formats,
session management patterns, and fallback mechanisms.

## Prerequisites

- Authorized scope with target URLs confirmed
- curl, httpie, or Postman for request crafting
- Burp Suite or OWASP ZAP as intercepting proxy
- Python 3.8+ with `requests`, `PyJWT`, `python-saml` libraries
- Browser developer tools for cookie and storage inspection
- OpenSSL for certificate inspection
- jwt.io or jwt_tool for JWT analysis

## Core Workflow

### Phase 1 -- WWW-Authenticate Header Enumeration

Probe endpoints to discover advertised authentication schemes.

```bash
# Trigger 401 responses to get WWW-Authenticate headers
curl -sI https://TARGET/api/v1/me | grep -i "www-authenticate"
curl -sI https://TARGET/api/v1/users | grep -i "www-authenticate"
curl -sI https://TARGET/admin/ | grep -i "www-authenticate"

# Test multiple endpoints for authentication requirements
for path in /api /api/v1 /api/v1/users /api/v1/me /api/v1/admin \
  /admin /dashboard /settings /profile /account /internal \
  /graphql /ws /webhooks /export; do
  result=$(curl -sI "https://TARGET${path}" 2>/dev/null)
  status=$(echo "$result" | head -1)
  www_auth=$(echo "$result" | grep -i "www-authenticate")
  if echo "$status" | grep -qE "401|403"; then
    echo "[${status}] ${path}"
    [ -n "$www_auth" ] && echo "  $www_auth"
  fi
done

# Check for multiple schemes on a single endpoint
curl -sI -H "Authorization: invalid" https://TARGET/api/v1/me | grep -i "www-authenticate"
```

### Phase 2 -- Session Cookie Analysis

Examine cookie-based authentication patterns and attributes.

```bash
# Capture all Set-Cookie headers from login flow
curl -sI -c - https://TARGET/ | grep -i "set-cookie"
curl -sI -c - https://TARGET/login | grep -i "set-cookie"

# Perform login and capture session cookies
curl -s -c cookies.txt -D - -X POST https://TARGET/login \
  -H "Content-Type: application/x-www-form-urlencoded" \
  -d "username=test&password=test" | grep -i "set-cookie"

# Analyze cookie attributes
python3 -c "
import requests

s = requests.Session()
r = s.get('https://TARGET/', allow_redirects=True)

for cookie in s.cookies:
    print(f'Name: {cookie.name}')
    print(f'  Value: {cookie.value[:40]}...' if len(cookie.value) > 40 else f'  Value: {cookie.value}')
    print(f'  Domain: {cookie.domain}')
    print(f'  Path: {cookie.path}')
    print(f'  Secure: {cookie.secure}')
    print(f'  HttpOnly: {\"httponly\" in cookie._rest.keys() or cookie.has_nonstandard_attr(\"httponly\")}')
    print(f'  SameSite: {cookie.get_nonstandard_attr(\"SameSite\", \"Not Set\")}')
    print(f'  Expires: {cookie.expires}')
    print()
"

# Check for session fixation -- does session ID change after login
echo "Pre-auth cookies:"
curl -sI https://TARGET/login | grep -i set-cookie
echo "Post-auth cookies:"
curl -s -D - -X POST https://TARGET/login \
  -d "username=test&password=test" | grep -i set-cookie
```

### Phase 3 -- Bearer Token and JWT Detection

Identify Bearer token authentication and analyze JWT structure.

```bash
# Check if API accepts Bearer tokens
curl -sI -H "Authorization: Bearer test" https://TARGET/api/v1/me

# Check common login endpoints for token issuance
for path in /auth/token /oauth/token /api/auth /api/login /token \
  /api/v1/auth/login /auth/signin /api/token /login/oauth/token; do
  code=$(curl -s -o /dev/null -w "%{http_code}" -X POST "https://TARGET${path}" \
    -H "Content-Type: application/json" \
    -d '{"username":"test","password":"test"}')
  if [ "$code" != "404" ]; then
    echo "[HTTP $code] POST ${path}"
  fi
done

# Analyze JWT tokens found in responses
python3 -c "
import base64, json, sys

token = 'PASTE_TOKEN_HERE'
parts = token.split('.')
if len(parts) == 3:
    # Decode header
    header = json.loads(base64.urlsafe_b64decode(parts[0] + '=='))
    print(f'Header: {json.dumps(header, indent=2)}')
    
    # Decode payload
    payload = json.loads(base64.urlsafe_b64decode(parts[1] + '=='))
    print(f'Payload: {json.dumps(payload, indent=2)}')
    
    # Check for sensitive claims
    sensitive = ['role', 'admin', 'is_admin', 'group', 'permissions', 'scope']
    for key in sensitive:
        if key in payload:
            print(f'SENSITIVE CLAIM: {key} = {payload[key]}')
"
```

### Phase 4 -- OAuth and OIDC Endpoint Discovery

Map OAuth 2.0 and OpenID Connect infrastructure.

```bash
# Well-known OpenID configuration
curl -s https://TARGET/.well-known/openid-configuration | python3 -m json.tool

# Well-known OAuth authorization server metadata
curl -s https://TARGET/.well-known/oauth-authorization-server | python3 -m json.tool

# Common OAuth endpoints
for path in /oauth/authorize /oauth/token /oauth/revoke /oauth/introspect \
  /oauth2/authorize /oauth2/token /oauth2/revoke \
  /authorize /token /auth/authorize /auth/token \
  /connect/authorize /connect/token /connect/userinfo \
  /api/oauth/authorize /api/oauth/token; do
  code=$(curl -s -o /dev/null -w "%{http_code}" "https://TARGET${path}")
  if [ "$code" != "404" ]; then
    echo "[HTTP $code] ${path}"
  fi
done

# Test for OAuth grant types
curl -s -X POST https://TARGET/oauth/token \
  -d "grant_type=client_credentials&client_id=test&client_secret=test"

curl -s -X POST https://TARGET/oauth/token \
  -d "grant_type=password&username=test&password=test&client_id=test"

# Check for PKCE support
curl -s "https://TARGET/oauth/authorize?response_type=code&client_id=test&code_challenge=test&code_challenge_method=S256&redirect_uri=https://example.com"
```

### Phase 5 -- API Key Authentication Discovery

Identify API key mechanisms and accepted delivery methods.

```bash
# Test API key in common header locations
for header in "X-API-Key" "X-Api-Key" "Api-Key" "apikey" "Authorization" \
  "X-Auth-Token" "X-Access-Token" "Token" "X-Token" "Access-Token"; do
  code=$(curl -s -o /dev/null -w "%{http_code}" -H "${header}: test-key-123" https://TARGET/api/v1/users)
  echo "[HTTP $code] Header: ${header}"
done

# Test API key in query parameters
for param in "api_key" "apikey" "key" "token" "access_token" "auth_token" "api-key"; do
  code=$(curl -s -o /dev/null -w "%{http_code}" "https://TARGET/api/v1/users?${param}=test-key")
  echo "[HTTP $code] Param: ${param}"
done

# Check for API key provisioning endpoints
for path in /api/keys /api/v1/keys /api/apikeys /developer/keys \
  /settings/api /account/api-keys /api/tokens /api/credentials; do
  code=$(curl -s -o /dev/null -w "%{http_code}" "https://TARGET${path}")
  if [ "$code" != "404" ]; then
    echo "[HTTP $code] ${path}"
  fi
done
```

### Phase 6 -- SAML and SSO Endpoint Discovery

Locate SAML service provider and identity provider endpoints.

```bash
# Common SAML endpoints
for path in /saml/login /saml/sso /saml/acs /saml/metadata \
  /saml2/login /saml2/sso /saml2/acs /saml2/metadata \
  /auth/saml /auth/saml/callback /sso/saml /sso/login \
  /adfs/ls /simplesaml /simplesaml/module.php/core/authenticate \
  /mellon /auth/realms/master/protocol/saml; do
  code=$(curl -s -o /dev/null -w "%{http_code}" "https://TARGET${path}")
  if [ "$code" != "404" ]; then
    echo "[HTTP $code] ${path}"
  fi
done

# Fetch SAML metadata if available
curl -s https://TARGET/saml/metadata | head -30

# Check for SSO redirect patterns
curl -sI https://TARGET/login | grep -iE "location|saml|sso|oauth|openid"

# Check for CAS endpoints
for path in /cas/login /cas/validate /cas/serviceValidate /cas/p3/serviceValidate; do
  code=$(curl -s -o /dev/null -w "%{http_code}" "https://TARGET${path}")
  if [ "$code" != "404" ]; then
    echo "[HTTP $code] ${path}"
  fi
done
```

### Phase 7 -- Mutual TLS and Certificate Authentication Detection

Test for client certificate authentication requirements.

```bash
# Test if endpoint requires client certificate
curl -svv https://TARGET/api/v1/me 2>&1 | grep -iE "client certificate|ssl|tls|cert"

# Check for mTLS-specific endpoints
for path in /mtls /api/mtls /secure /api/secure /cert-auth /api/cert; do
  code=$(curl -s -o /dev/null -w "%{http_code}" "https://TARGET${path}")
  if [ "$code" != "404" ]; then
    echo "[HTTP $code] ${path}"
  fi
done

# Examine server certificate for auth-related SANs
echo | openssl s_client -connect TARGET:443 -servername TARGET 2>/dev/null | \
  openssl x509 -noout -text | grep -A5 "Subject Alternative Name"

# Test for WebAuthn/FIDO2 endpoints
for path in /webauthn/register /webauthn/authenticate /fido2/register \
  /fido2/authenticate /.well-known/webauthn /api/webauthn/challenge; do
  code=$(curl -s -o /dev/null -w "%{http_code}" "https://TARGET${path}")
  if [ "$code" != "404" ]; then
    echo "[HTTP $code] ${path}"
  fi
done
```

## Quick Reference

| Task | Command |
|------|---------|
| WWW-Authenticate probe | `curl -sI TARGET/api/me \| grep -i www-authenticate` |
| Cookie analysis | `curl -sI -c - TARGET/ \| grep -i set-cookie` |
| OAuth discovery | `curl -s TARGET/.well-known/openid-configuration` |
| JWT decode | `echo TOKEN \| cut -d. -f2 \| base64 -d` |
| API key header test | `curl -sI -H "X-API-Key: test" TARGET/api/` |
| SAML metadata | `curl -s TARGET/saml/metadata` |
| mTLS detection | `curl -svv TARGET/ 2>&1 \| grep "client cert"` |
| Auth endpoint fuzz | `ffuf -u TARGET/FUZZ -w auth-endpoints.txt -mc all -fc 404` |

## Constraints

- Only test authentication mechanisms within authorized scope
- Use only test/invalid credentials -- never brute force real accounts
- Do not attempt to bypass authentication unless explicitly authorized
- Document each authentication method found with the endpoint and scheme
- Record whether each mechanism enforces HTTPS
- Note any endpoints that accept authentication but do not require it
- Check for downgrade possibilities (e.g., Bearer to Basic) and document them
- All token captures must be handled securely and not stored in logs
