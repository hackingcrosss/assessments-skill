---
name: oauth-oidc-testing-methodology
description: >
  OAuth 2.0/OIDC flow testing methodology: authorization code flow, implicit
  flow, PKCE validation, state parameter testing, redirect_uri validation,
  scope escalation, token storage. Use when testing OAuth/OIDC implementations
  for security vulnerabilities.
---

# OAuth/OIDC Testing Methodology

## Purpose

Provide a systematic approach to testing OAuth 2.0 and OpenID Connect
implementations for security vulnerabilities. This skill covers all
standard grant types, token handling, redirect validation, and
protocol-specific attacks with practical commands and verification steps.

## Prerequisites

- Burp Suite or Caido configured to intercept OAuth flows
- cURL and a modern browser with developer tools
- Understanding of OAuth 2.0 RFC 6749 and OIDC Core 1.0
- At least one valid OAuth client registration on the target
- Python 3.x with requests and urllib libraries
- Access to authorization server and resource server endpoints
- Written authorization covering the OAuth/OIDC scope

## Core Workflow

### Phase 1 — Discovery and Endpoint Enumeration

Identify the OAuth/OIDC infrastructure and configuration.

```bash
# Discover OIDC well-known configuration
curl -s https://target.example/.well-known/openid-configuration | jq .

# Key fields to extract:
# - authorization_endpoint
# - token_endpoint
# - userinfo_endpoint
# - jwks_uri
# - scopes_supported
# - response_types_supported
# - grant_types_supported
# - token_endpoint_auth_methods_supported

# Discover OAuth authorization server metadata (RFC 8414)
curl -s https://target.example/.well-known/oauth-authorization-server | jq .

# Fetch JWKS for token verification
curl -s https://target.example/.well-known/jwks.json | jq .

# Enumerate common OAuth endpoints if well-known is unavailable
for path in /oauth/authorize /oauth/token /oauth/revoke /oauth/introspect \
  /authorize /token /oauth2/authorize /oauth2/token /connect/authorize \
  /connect/token /connect/userinfo; do
  CODE=$(curl -s -o /dev/null -w "%{http_code}" https://target.example$path)
  [ "$CODE" != "404" ] && echo "$CODE $path"
done

# Check for client registration endpoint (Dynamic Registration)
curl -s -X POST https://target.example/connect/register \
  -H "Content-Type: application/json" \
  -d '{"redirect_uris":["https://attacker.example/callback"],"client_name":"test"}' | jq .
```

### Phase 2 — Authorization Code Flow Testing

Test the primary OAuth grant type for vulnerabilities.

```bash
# Step 1: Construct authorization URL and inspect redirect
AUTH_URL="https://target.example/oauth/authorize?response_type=code&client_id=CLIENT_ID&redirect_uri=https://app.example/callback&scope=openid+profile&state=random_state_value"
echo "Open in browser: $AUTH_URL"

# Step 2: Test redirect_uri validation bypass
# Open redirect via parameter pollution
curl -sI "https://target.example/oauth/authorize?response_type=code&client_id=CLIENT_ID&redirect_uri=https://attacker.example/callback&scope=openid"

# Subdomain tricks
for uri in \
  "https://attacker.example.app.example/callback" \
  "https://app.example.attacker.example/callback" \
  "https://app.example@attacker.example/callback" \
  "https://app.example%40attacker.example/callback" \
  "https://app.example/callback/../../../attacker" \
  "https://app.example/callback?next=https://attacker.example" \
  "https://app.example/callback#@attacker.example" \
  "https://app.example/callback/..%2f..%2fattacker"; do
  CODE=$(curl -s -o /dev/null -w "%{http_code}" \
    "https://target.example/oauth/authorize?response_type=code&client_id=CLIENT_ID&redirect_uri=$uri&scope=openid")
  echo "$CODE $uri"
done

# Step 3: Test authorization code reuse
# After obtaining a code, use it twice
AUTH_CODE="obtained_code"
# First use — should succeed
curl -s -X POST https://target.example/oauth/token \
  -d "grant_type=authorization_code&code=$AUTH_CODE&redirect_uri=https://app.example/callback&client_id=CLIENT_ID&client_secret=CLIENT_SECRET" | jq .
# Second use — should fail
curl -s -X POST https://target.example/oauth/token \
  -d "grant_type=authorization_code&code=$AUTH_CODE&redirect_uri=https://app.example/callback&client_id=CLIENT_ID&client_secret=CLIENT_SECRET" | jq .
```

### Phase 3 — State Parameter and CSRF Testing

Verify CSRF protections in the OAuth flow.

```bash
# Test missing state parameter
curl -sI "https://target.example/oauth/authorize?response_type=code&client_id=CLIENT_ID&redirect_uri=https://app.example/callback&scope=openid"
# Check if flow proceeds without state

# Test with empty state
curl -sI "https://target.example/oauth/authorize?response_type=code&client_id=CLIENT_ID&redirect_uri=https://app.example/callback&scope=openid&state="

# Test state parameter replay
# Use a previously captured state value with a new authorization code
# This simulates a CSRF attack where the attacker pre-generates the state

# PKCE validation testing (for public clients)
# Generate code_verifier and code_challenge
VERIFIER=$(python3 -c "import secrets; print(secrets.token_urlsafe(32))")
CHALLENGE=$(echo -n "$VERIFIER" | openssl dgst -sha256 -binary | base64 | tr '+/' '-_' | tr -d '=')
echo "Verifier: $VERIFIER"
echo "Challenge: $CHALLENGE"

# Step 1: Authorize with PKCE
AUTH_URL="https://target.example/oauth/authorize?response_type=code&client_id=CLIENT_ID&redirect_uri=https://app.example/callback&scope=openid&code_challenge=$CHALLENGE&code_challenge_method=S256"

# Step 2: Try token exchange without code_verifier
curl -s -X POST https://target.example/oauth/token \
  -d "grant_type=authorization_code&code=AUTH_CODE&redirect_uri=https://app.example/callback&client_id=CLIENT_ID" | jq .

# Step 3: Try token exchange with wrong code_verifier
curl -s -X POST https://target.example/oauth/token \
  -d "grant_type=authorization_code&code=AUTH_CODE&redirect_uri=https://app.example/callback&client_id=CLIENT_ID&code_verifier=wrong_verifier" | jq .

# Step 4: Test downgrade from S256 to plain
curl -s -X POST https://target.example/oauth/token \
  -d "grant_type=authorization_code&code=AUTH_CODE&redirect_uri=https://app.example/callback&client_id=CLIENT_ID&code_verifier=$CHALLENGE" | jq .
```

### Phase 4 — Implicit Flow and Token Exposure

Test for token leakage in implicit grant flows.

```bash
# Test implicit flow (token in fragment)
IMPLICIT_URL="https://target.example/oauth/authorize?response_type=token&client_id=CLIENT_ID&redirect_uri=https://app.example/callback&scope=openid+profile"
echo "Open in browser and check URL fragment: $IMPLICIT_URL"

# Check if tokens appear in server logs (Referer header leakage)
# After receiving token in fragment, navigate to external link
# and check if Referer contains the token

# Test response_type mixing
for rt in "token" "id_token" "token+id_token" "code+token" "code+id_token" "code+token+id_token"; do
  CODE=$(curl -s -o /dev/null -w "%{http_code}" \
    "https://target.example/oauth/authorize?response_type=$rt&client_id=CLIENT_ID&redirect_uri=https://app.example/callback&scope=openid&nonce=test123")
  echo "$CODE response_type=$rt"
done

# Token in URL parameter (insecure callback handling)
# Verify the client application does not send tokens as query parameters
# Check for: /callback?access_token=xxx (should be fragment only)

# Verify id_token nonce binding
# The nonce in id_token must match the nonce sent in the authorization request
```

### Phase 5 — Scope and Token Manipulation

Test for privilege escalation via scope and token abuse.

```bash
# Scope escalation — request more scopes than granted
curl -s -X POST https://target.example/oauth/token \
  -d "grant_type=client_credentials&client_id=CLIENT_ID&client_secret=CLIENT_SECRET&scope=openid+profile+admin+write+delete" | jq .

# Check token scope vs actual access
TOKEN=$(curl -s -X POST https://target.example/oauth/token \
  -d "grant_type=client_credentials&client_id=CLIENT_ID&client_secret=CLIENT_SECRET&scope=read" | jq -r .access_token)

# Try write operations with read-only token
curl -s -X POST https://target.example/api/data \
  -H "Authorization: Bearer $TOKEN" \
  -H "Content-Type: application/json" \
  -d '{"key":"value"}' | jq .

# Token introspection (if available)
curl -s -X POST https://target.example/oauth/introspect \
  -u "CLIENT_ID:CLIENT_SECRET" \
  -d "token=$TOKEN" | jq .

# Refresh token scope escalation
REFRESH_TOKEN="obtained_refresh_token"
curl -s -X POST https://target.example/oauth/token \
  -d "grant_type=refresh_token&refresh_token=$REFRESH_TOKEN&client_id=CLIENT_ID&client_secret=CLIENT_SECRET&scope=openid+profile+admin" | jq .

# Token substitution — use token from one client in another client context
curl -s -H "Authorization: Bearer $TOKEN" \
  https://other-app.target.example/api/protected | jq .
```

### Phase 6 — Token Storage and Revocation

Test how tokens are stored and whether revocation works.

```bash
# Check token storage in browser
# In browser console:
# localStorage — check for access_token, refresh_token, id_token
# sessionStorage — same check
# document.cookie — check for token in cookies

# Test token revocation
TOKEN="active_token"
# Revoke the token
curl -s -X POST https://target.example/oauth/revoke \
  -u "CLIENT_ID:CLIENT_SECRET" \
  -d "token=$TOKEN&token_type_hint=access_token" | jq .

# Verify revocation — token should no longer work
curl -s -H "Authorization: Bearer $TOKEN" \
  https://target.example/api/userinfo | jq .

# Refresh token revocation
curl -s -X POST https://target.example/oauth/revoke \
  -u "CLIENT_ID:CLIENT_SECRET" \
  -d "token=$REFRESH_TOKEN&token_type_hint=refresh_token"

# Test refresh token rotation
# After using a refresh token, the old one should be invalidated
NEW_TOKENS=$(curl -s -X POST https://target.example/oauth/token \
  -d "grant_type=refresh_token&refresh_token=$REFRESH_TOKEN&client_id=CLIENT_ID&client_secret=CLIENT_SECRET")
echo $NEW_TOKENS | jq .

# Try reusing the old refresh token
curl -s -X POST https://target.example/oauth/token \
  -d "grant_type=refresh_token&refresh_token=$REFRESH_TOKEN&client_id=CLIENT_ID&client_secret=CLIENT_SECRET" | jq .

# Check token lifetime — decode JWT and examine exp claim
echo $TOKEN | cut -d. -f2 | base64 -d 2>/dev/null | jq '.exp | todate'
```

### Phase 7 — Reporting and Remediation Mapping

Document findings with specific protocol references:

1. **Redirect URI validation failures** — Map to OAuth 2.0 Security BCP Section 4.1
2. **Missing state/PKCE** — Map to RFC 7636 and OAuth 2.1 requirements
3. **Authorization code reuse** — Map to RFC 6749 Section 4.1.2
4. **Scope escalation** — Map to RFC 6749 Section 3.3
5. **Token storage insecurity** — Map to OAuth 2.0 for Browser-Based Apps BCP
6. **Missing token revocation** — Map to RFC 7009

For each finding provide:
- OAuth/OIDC specification reference
- Attack scenario with step-by-step reproduction
- Impact assessment (account takeover, data access, etc.)
- Specific remediation with code examples

## Quick Reference

| Attack                  | Test Vector                        | Impact        |
|-------------------------|------------------------------------|---------------|
| Redirect URI Bypass     | Path traversal, subdomain tricks   | Token theft   |
| Missing State/CSRF      | Remove state, cross-origin form    | Account link  |
| PKCE Downgrade          | Omit code_verifier on exchange     | Code theft    |
| Auth Code Reuse         | Replay captured authorization code | Token theft   |
| Scope Escalation        | Add scopes to refresh/token request| Privilege esc |
| Token in Referer        | Navigate away from implicit flow   | Token leak    |
| Client Impersonation    | Dynamic registration abuse         | Full access   |
| Refresh Token Theft     | XSS + localStorage reading         | Persistent    |
| Missing Revocation      | Use token after logout             | Session persist|

## Recommended Tools

| Tool | Purpose | Install |
|------|---------|---------|
| **Burp Suite** | OAuth flow interception and manipulation | `apt install burpsuite` |
| **jwt_tool** | JWT token analysis and exploitation | `git clone https://github.com/ticarpi/jwt_tool` |
| **hashcat** | JWT HMAC secret cracking (mode 16500) | `apt install hashcat` |
| **Autorize** | Authorization enforcement detection | Burp BApp Store |
| **nuclei** | OAuth misconfiguration templates | `go install github.com/projectdiscovery/nuclei/v3/cmd/nuclei@latest` |

> See `/skills/00-tools-reference/SKILL.md` for full tool documentation.

## Constraints

- OAuth testing requires careful coordination to avoid account lockouts
- Implicit flow testing must be done in a real browser, not just cURL
- PKCE testing requires tracking code_verifier across requests
- Do not register malicious redirect URIs on production authorization servers
- Token introspection may not be available on all implementations
- Some flows require user interaction that cannot be fully automated
- Dynamic client registration abuse can create persistent resources — clean up after testing
- Always use test accounts; do not intercept real user OAuth flows
- Report any open redirect findings even if not directly exploitable for token theft
