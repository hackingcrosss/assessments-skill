---
name: oauth-endpoint-recon
description: >
  Discovery of OAuth authorization servers, token endpoints, JWKS URIs,
  .well-known/openid-configuration, userinfo endpoints, and dynamic client
  registration endpoints.
  Use when performing reconnaissance on OAuth/OIDC implementations in web applications.
---

# OAuth Endpoint Reconnaissance

## Purpose

Discover and map all OAuth 2.0 and OpenID Connect endpoints exposed by a target
application or its identity provider. OAuth/OIDC implementations involve multiple
interacting endpoints — authorization, token exchange, key distribution, user info,
client registration — each with distinct security properties and potential
misconfigurations. Complete endpoint mapping is the foundation for testing
authorization bypass, token theft, and account takeover attacks.

## Prerequisites

- **curl** — HTTP request crafting and header analysis
- **jq** — JSON response parsing
- **jwt_tool** — JWT analysis and manipulation (`pip install jwt_tool`)
- **Burp Suite / mitmproxy** — Traffic interception for OAuth flow analysis
- **ffuf** — Endpoint fuzzing
- **openssl** — Certificate and key analysis
- **nuclei** — OAuth misconfiguration templates
- A browser for interactive OAuth flow testing
- Understanding of OAuth 2.0 / OIDC specifications (RFC 6749, RFC 6750, OpenID Connect Core)

## Core Workflow

### Phase 1 — Well-Known Discovery Endpoint Probing

Fetch OpenID Connect and OAuth metadata documents that enumerate all available endpoints.

```bash
TARGET="https://target.example.com"

# OpenID Connect Discovery
OIDC_PATHS=(
  "/.well-known/openid-configuration"
  "/oauth/.well-known/openid-configuration"
  "/auth/.well-known/openid-configuration"
  "/.well-known/openid-configuration/"
  "/identity/.well-known/openid-configuration"
  "/realms/master/.well-known/openid-configuration"
  "/adfs/.well-known/openid-configuration"
  "/.well-known/openid-configuration?client_id=test"
)

for path in "${OIDC_PATHS[@]}"; do
  RESP=$(curl -sk "${TARGET}${path}" 2>/dev/null)
  if echo "$RESP" | jq -e .issuer 2>/dev/null >/dev/null; then
    echo "FOUND OIDC Discovery: ${TARGET}${path}"
    echo "$RESP" | jq . > oidc_config.json
    break
  fi
done

# OAuth 2.0 Authorization Server Metadata (RFC 8414)
OAUTH_META_PATHS=(
  "/.well-known/oauth-authorization-server"
  "/oauth2/.well-known/oauth-authorization-server"
  "/.well-known/oauth-authorization-server/default"
)

for path in "${OAUTH_META_PATHS[@]}"; do
  RESP=$(curl -sk "${TARGET}${path}" 2>/dev/null)
  if echo "$RESP" | jq -e .issuer 2>/dev/null >/dev/null; then
    echo "FOUND OAuth Metadata: ${TARGET}${path}"
    echo "$RESP" | jq . > oauth_metadata.json
    break
  fi
done

# Extract all endpoints from discovery documents
if [[ -f oidc_config.json ]]; then
  echo "=== Discovered Endpoints ==="
  jq -r 'to_entries[] | select(.value | type == "string" and test("http")) | "\(.key): \(.value)"' \
    oidc_config.json
fi
```

### Phase 2 — Authorization Endpoint Analysis

Map the authorization endpoint and its supported parameters.

```bash
# Extract authorization endpoint
AUTH_EP=$(jq -r '.authorization_endpoint' oidc_config.json 2>/dev/null)
echo "Authorization Endpoint: ${AUTH_EP}"

# Test response types supported
RESPONSE_TYPES=$(jq -r '.response_types_supported[]?' oidc_config.json 2>/dev/null)
echo "Supported Response Types: ${RESPONSE_TYPES}"

# Probe authorization endpoint behavior
# Check if it redirects or shows a login page
curl -sk -o /dev/null -w "%{http_code} %{redirect_url}" \
  "${AUTH_EP}?response_type=code&client_id=test&redirect_uri=https://evil.com/callback&scope=openid" 2>/dev/null
echo ""

# Test for open redirect in redirect_uri
REDIRECT_TESTS=(
  "https://evil.com/callback"
  "https://target.example.com.evil.com/callback"
  "https://target.example.com@evil.com/callback"
  "https://target.example.com%40evil.com/callback"
  "http://target.example.com/callback"
  "https://target.example.com/callback/../../../evil"
  "https://target.example.com/callback?next=https://evil.com"
)

for redir in "${REDIRECT_TESTS[@]}"; do
  RESP=$(curl -sk -o /dev/null -w "%{http_code} %{redirect_url}" \
    "${AUTH_EP}?response_type=code&client_id=test&redirect_uri=$(python3 -c "import urllib.parse; print(urllib.parse.quote('${redir}'))")&scope=openid" 2>/dev/null)
  echo "redirect_uri=${redir} -> ${RESP}"
done

# Check grant types supported
jq -r '.grant_types_supported[]?' oidc_config.json 2>/dev/null
```

### Phase 3 — Token Endpoint Analysis

Examine the token endpoint for supported grant types and authentication methods.

```bash
TOKEN_EP=$(jq -r '.token_endpoint' oidc_config.json 2>/dev/null)
echo "Token Endpoint: ${TOKEN_EP}"

# Token endpoint auth methods
jq -r '.token_endpoint_auth_methods_supported[]?' oidc_config.json 2>/dev/null

# Test token endpoint with various grant types
# Authorization code grant (requires valid code)
curl -sk -X POST "${TOKEN_EP}" \
  -H "Content-Type: application/x-www-form-urlencoded" \
  -d "grant_type=authorization_code&code=INVALID&redirect_uri=https://target.example.com/callback&client_id=test" \
  | jq .

# Client credentials grant (may work for public clients)
curl -sk -X POST "${TOKEN_EP}" \
  -H "Content-Type: application/x-www-form-urlencoded" \
  -d "grant_type=client_credentials&client_id=test&client_secret=test" \
  | jq .

# Resource Owner Password grant (if supported)
curl -sk -X POST "${TOKEN_EP}" \
  -H "Content-Type: application/x-www-form-urlencoded" \
  -d "grant_type=password&username=test@test.com&password=test&client_id=test" \
  | jq .

# Device authorization grant
DEVICE_EP=$(jq -r '.device_authorization_endpoint // empty' oidc_config.json 2>/dev/null)
if [[ -n "$DEVICE_EP" ]]; then
  echo "Device Authorization: ${DEVICE_EP}"
  curl -sk -X POST "${DEVICE_EP}" \
    -d "client_id=test&scope=openid" | jq .
fi

# Refresh token grant
curl -sk -X POST "${TOKEN_EP}" \
  -H "Content-Type: application/x-www-form-urlencoded" \
  -d "grant_type=refresh_token&refresh_token=INVALID&client_id=test" \
  | jq .
```

### Phase 4 — JWKS and Key Material Discovery

Locate and analyze JSON Web Key Sets used for token verification.

```bash
JWKS_URI=$(jq -r '.jwks_uri' oidc_config.json 2>/dev/null)
echo "JWKS URI: ${JWKS_URI}"

# Fetch JWKS
curl -sk "${JWKS_URI}" | jq . > jwks.json

# Analyze keys
echo "=== Key Analysis ==="
jq -r '.keys[] | "Key ID: \(.kid), Algorithm: \(.alg // "unspecified"), Type: \(.kty), Use: \(.use // "unspecified")"' jwks.json

# Count and categorize keys
echo "Total keys: $(jq '.keys | length' jwks.json)"
echo "RSA keys: $(jq '[.keys[] | select(.kty=="RSA")] | length' jwks.json)"
echo "EC keys: $(jq '[.keys[] | select(.kty=="EC")] | length' jwks.json)"

# Check for weak key parameters
jq -r '.keys[] | select(.kty=="RSA") | .n' jwks.json | while read -r modulus; do
  # Decode base64url modulus and check size
  MOD_LEN=$(echo "$modulus" | tr '_-' '/+' | base64 -d 2>/dev/null | wc -c)
  KEY_BITS=$((MOD_LEN * 8))
  echo "RSA key size: ~${KEY_BITS} bits"
  [[ $KEY_BITS -lt 2048 ]] && echo "WARNING: Weak RSA key (< 2048 bits)"
done

# Test for JWKS endpoint caching behavior
curl -sk -I "${JWKS_URI}" | grep -iE "^(cache-control|etag|last-modified|expires):"

# Check if JWKS is served over HTTP (insecure)
echo "${JWKS_URI}" | grep -q "^http://" && echo "WARNING: JWKS served over plain HTTP"

# Try alternate JWKS paths
ALT_JWKS=(
  "/.well-known/jwks.json"
  "/oauth2/v1/keys"
  "/oauth/keys"
  "/keys"
  "/.well-known/keys"
  "/protocol/openid-connect/certs"
)
for path in "${ALT_JWKS[@]}"; do
  STATUS=$(curl -sk -o /dev/null -w "%{http_code}" "${TARGET}${path}")
  [[ "$STATUS" == "200" ]] && echo "ALT JWKS: ${TARGET}${path}"
done
```

### Phase 5 — UserInfo and Additional Endpoint Discovery

Map supplementary OAuth/OIDC endpoints.

```bash
# UserInfo endpoint
USERINFO=$(jq -r '.userinfo_endpoint // empty' oidc_config.json 2>/dev/null)
if [[ -n "$USERINFO" ]]; then
  echo "UserInfo Endpoint: ${USERINFO}"
  # Test unauthenticated access
  curl -sk "${USERINFO}" | jq . 2>/dev/null
  # Test with invalid token
  curl -sk "${USERINFO}" -H "Authorization: Bearer invalid_token" | jq . 2>/dev/null
fi

# Revocation endpoint
REVOKE=$(jq -r '.revocation_endpoint // empty' oidc_config.json 2>/dev/null)
[[ -n "$REVOKE" ]] && echo "Revocation Endpoint: ${REVOKE}"

# Introspection endpoint
INTROSPECT=$(jq -r '.introspection_endpoint // empty' oidc_config.json 2>/dev/null)
if [[ -n "$INTROSPECT" ]]; then
  echo "Introspection Endpoint: ${INTROSPECT}"
  curl -sk -X POST "${INTROSPECT}" \
    -d "token=test_token&client_id=test" | jq .
fi

# End session / logout endpoint
LOGOUT=$(jq -r '.end_session_endpoint // empty' oidc_config.json 2>/dev/null)
[[ -n "$LOGOUT" ]] && echo "End Session Endpoint: ${LOGOUT}"

# Registration endpoint (dynamic client registration)
REG=$(jq -r '.registration_endpoint // empty' oidc_config.json 2>/dev/null)
if [[ -n "$REG" ]]; then
  echo "Registration Endpoint: ${REG}"
  # Attempt dynamic client registration
  curl -sk -X POST "${REG}" \
    -H "Content-Type: application/json" \
    -d '{
      "redirect_uris": ["https://evil.com/callback"],
      "client_name": "Test Client",
      "token_endpoint_auth_method": "none"
    }' | jq .
fi

# Pushed Authorization Request (PAR) endpoint
PAR=$(jq -r '.pushed_authorization_request_endpoint // empty' oidc_config.json 2>/dev/null)
[[ -n "$PAR" ]] && echo "PAR Endpoint: ${PAR}"
```

### Phase 6 — Scope and Claims Enumeration

Discover supported scopes and claims to understand data access boundaries.

```bash
# Scopes from discovery document
echo "=== Supported Scopes ==="
jq -r '.scopes_supported[]?' oidc_config.json 2>/dev/null

# Claims from discovery document
echo "=== Supported Claims ==="
jq -r '.claims_supported[]?' oidc_config.json 2>/dev/null

# Test scope behavior at authorization endpoint
SCOPES=("openid" "profile" "email" "address" "phone"
  "offline_access" "read" "write" "admin"
  "user" "groups" "roles" "permissions")

for scope in "${SCOPES[@]}"; do
  RESP=$(curl -sk -o /dev/null -w "%{http_code}" \
    "${AUTH_EP}?response_type=code&client_id=test&redirect_uri=https://target.example.com/callback&scope=${scope}" 2>/dev/null)
  echo "Scope '${scope}': HTTP ${RESP}"
done

# Additional OAuth features from discovery
echo "=== Feature Support ==="
jq -r '
  "Code Challenge Methods: \(.code_challenge_methods_supported // ["none"] | join(", "))",
  "Subject Types: \(.subject_types_supported // [] | join(", "))",
  "ID Token Signing Algs: \(.id_token_signing_alg_values_supported // [] | join(", "))",
  "Token Signing Algs: \(.token_endpoint_auth_signing_alg_values_supported // [] | join(", "))",
  "Request Object Signing: \(.request_object_signing_alg_values_supported // [] | join(", "))",
  "PKCE Required: \(.require_pushed_authorization_requests // false)",
  "Claims Parameter: \(.claims_parameter_supported // false)",
  "Request Parameter: \(.request_parameter_supported // false)",
  "Request URI Parameter: \(.request_uri_parameter_supported // false)"
' oidc_config.json 2>/dev/null
```

### Phase 7 — Consolidation and Security Assessment

Compile all OAuth/OIDC findings into a structured report.

```bash
cat <<REPORT > oauth_recon_report.txt
=== OAuth/OIDC Endpoint Reconnaissance Report ===
Target: ${TARGET}
Date: $(date -u +%Y-%m-%dT%H:%M:%SZ)

--- Discovery Document ---
Location: [path to .well-known]
Issuer: $(jq -r '.issuer' oidc_config.json 2>/dev/null)

--- Endpoints Discovered ---
Authorization: $(jq -r '.authorization_endpoint' oidc_config.json 2>/dev/null)
Token: $(jq -r '.token_endpoint' oidc_config.json 2>/dev/null)
UserInfo: $(jq -r '.userinfo_endpoint // "Not found"' oidc_config.json 2>/dev/null)
JWKS: $(jq -r '.jwks_uri' oidc_config.json 2>/dev/null)
Revocation: $(jq -r '.revocation_endpoint // "Not found"' oidc_config.json 2>/dev/null)
Introspection: $(jq -r '.introspection_endpoint // "Not found"' oidc_config.json 2>/dev/null)
Registration: $(jq -r '.registration_endpoint // "Not found"' oidc_config.json 2>/dev/null)
End Session: $(jq -r '.end_session_endpoint // "Not found"' oidc_config.json 2>/dev/null)
Device Auth: $(jq -r '.device_authorization_endpoint // "Not found"' oidc_config.json 2>/dev/null)

--- Grant Types ---
$(jq -r '.grant_types_supported[]? // "Not specified"' oidc_config.json 2>/dev/null)

--- Security Observations ---
- PKCE support: [S256/plain/not supported]
- Dynamic registration: [open/restricted/not available]
- Redirect URI validation: [strict/regex/permissive]
- Token signing: [RS256/HS256/ES256/none]
- Key strength: [key size findings]
- Scopes: [overly permissive / appropriately scoped]

--- Recommendations for Further Testing ---
1. Test redirect_uri manipulation for authorization code theft
2. Verify PKCE enforcement on public clients
3. Check for JWT algorithm confusion (alg:none, RS256->HS256)
4. Test dynamic client registration abuse
5. Verify token revocation actually invalidates tokens
6. Test scope escalation via modified authorization requests
7. Check for SSRF via request_uri parameter
REPORT
```

## Quick Reference

| Task | Command / Tool |
|---|---|
| OIDC discovery | `curl /.well-known/openid-configuration` |
| OAuth metadata | `curl /.well-known/oauth-authorization-server` |
| JWKS fetch | `curl` the jwks_uri from discovery |
| Token endpoint test | `curl -X POST` with grant_type parameters |
| Client registration | `curl -X POST` registration_endpoint |
| JWT analysis | `jwt_tool` for token inspection |
| Redirect URI test | Craft authorization URLs with modified redirect_uri |
| Scope enumeration | Iterate scopes at authorization endpoint |

## Constraints

- OAuth flows involve redirects to external identity providers; confirm all redirect destinations are in scope
- Dynamic client registration testing may create persistent state on the authorization server; note any clients registered
- Token endpoint testing with password grant sends credentials over the wire; use only test accounts
- JWKS key analysis reveals cryptographic details; handle with appropriate confidentiality
- Some authorization servers rate-limit or block after repeated failed authentication attempts
- Device authorization polling generates continuous requests; always use the specified polling interval
- Do not store, share, or reuse any valid tokens obtained during testing
- Introspection and revocation endpoints may require client authentication; unauthenticated access is itself a finding
- RFC compliance varies significantly across OAuth implementations; do not assume standard behavior
