---
name: oauth-implementation-review
description: >
  Review OAuth 2.0 and OpenID Connect flow implementation source code for security
  vulnerabilities including state parameter handling, PKCE implementation, redirect URI
  validation, token storage, and scope enforcement. Use when reviewing OAuth/OIDC
  implementation source code.
---

# OAuth/OIDC Implementation Source Code Review

## Purpose

Systematically review OAuth 2.0 and OpenID Connect implementation code to identify authorization bypass vulnerabilities, CSRF in auth flows, token leakage, and misconfigured redirect URIs that enable account takeover or unauthorized resource access.

## Prerequisites

- Access to application source code (OAuth client, authorization server, or both)
- Understanding of OAuth 2.0 grant types and OIDC flows
- Knowledge of PKCE, state parameter, and nonce parameter requirements
- Familiarity with the OAuth library/SDK in use (passport.js, Spring Security OAuth, authlib)

## Core Workflow

### Phase 1: Identify OAuth Flow and Components

Map the complete OAuth/OIDC implementation:

- Authorization endpoint construction (client-side redirect)
- Callback/redirect handler (authorization code exchange)
- Token exchange implementation (code-to-token POST)
- Token storage mechanism (session, database, cookie)
- Token refresh logic
- Scope request and enforcement

Search for: `oauth`, `oidc`, `authorize`, `callback`, `redirect_uri`, `client_id`, `client_secret`, `authorization_code`, `access_token`, `state`, `nonce`, `code_verifier`, `PKCE`.

### Phase 2: State Parameter Review

Examine CSRF protection in the authorization flow:

**Vulnerable: No state parameter**
```python
# VULNERABLE - no state parameter, CSRF possible
def login():
    return redirect(
        f"{AUTH_SERVER}/authorize?"
        f"client_id={CLIENT_ID}&"
        f"redirect_uri={REDIRECT_URI}&"
        f"response_type=code&"
        f"scope=openid profile"
    )
```

**Vulnerable: Predictable state value**
```javascript
// VULNERABLE - state derived from predictable value
const state = Buffer.from(req.sessionID).toString('base64');
// Attacker who knows session ID can forge state
```

**Secure: Cryptographic state with binding**
```python
# SECURE - random state bound to session
import secrets

def login():
    state = secrets.token_urlsafe(32)
    session['oauth_state'] = state
    return redirect(
        f"{AUTH_SERVER}/authorize?"
        f"client_id={CLIENT_ID}&"
        f"redirect_uri={REDIRECT_URI}&"
        f"response_type=code&"
        f"scope=openid profile&"
        f"state={state}"
    )

def callback():
    if request.args.get('state') != session.pop('oauth_state', None):
        abort(403, 'Invalid state parameter')
    code = request.args.get('code')
    # ... exchange code for token
```

### Phase 3: PKCE Implementation Review

Examine Proof Key for Code Exchange implementation:

**Vulnerable: Missing PKCE for public clients**
```javascript
// VULNERABLE - SPA without PKCE, authorization code interception possible
window.location.href = `${authServer}/authorize?` +
  `client_id=${clientId}&` +
  `redirect_uri=${redirectUri}&` +
  `response_type=code&` +
  `scope=openid`;
// No code_challenge parameter - code interception attack possible
```

**Secure: PKCE with S256 challenge method**
```javascript
// SECURE - PKCE with S256
function generatePKCE() {
  const verifier = crypto.randomBytes(32).toString('base64url');
  const challenge = crypto.createHash('sha256')
    .update(verifier).digest('base64url');
  return { verifier, challenge };
}

const { verifier, challenge } = generatePKCE();
sessionStorage.setItem('pkce_verifier', verifier);

window.location.href = `${authServer}/authorize?` +
  `client_id=${clientId}&` +
  `redirect_uri=${redirectUri}&` +
  `response_type=code&` +
  `scope=openid&` +
  `code_challenge=${challenge}&` +
  `code_challenge_method=S256`;
```

Verify that `code_verifier` is sent during token exchange:
```javascript
// Token exchange must include code_verifier
const tokenResponse = await fetch(`${authServer}/token`, {
  method: 'POST',
  body: new URLSearchParams({
    grant_type: 'authorization_code',
    code: authorizationCode,
    redirect_uri: redirectUri,
    client_id: clientId,
    code_verifier: sessionStorage.getItem('pkce_verifier')
  })
});
```

### Phase 4: Redirect URI Validation Review

Examine redirect_uri handling on the authorization server side:

**Vulnerable: Partial matching on redirect URI**
```python
# VULNERABLE - prefix/substring matching
REGISTERED_URIS = ["https://app.example.com/callback"]

def validate_redirect_uri(uri):
    return any(uri.startswith(registered) for registered in REGISTERED_URIS)
# Matches: https://app.example.com/callback/../../../attacker.com
# Matches: https://app.example.com/callback?next=https://evil.com
```

**Vulnerable: Open redirect in registered callback path**
```javascript
// VULNERABLE - registered callback has open redirect
app.get('/callback', (req, res) => {
  // Exchange code for token... then:
  const next = req.query.next || '/dashboard';
  res.redirect(next); // Open redirect after OAuth callback
});
```

**Secure: Exact match redirect URI validation**
```python
# SECURE - exact string match
REGISTERED_URIS = {
    "https://app.example.com/auth/callback",
    "https://staging.example.com/auth/callback"
}

def validate_redirect_uri(uri):
    return uri in REGISTERED_URIS  # Exact match only
```

### Phase 5: Token Exchange and Storage Review

Examine the authorization code exchange and token handling:

**Vulnerable: Client secret in frontend code**
```javascript
// VULNERABLE - client_secret exposed in browser JS
const tokenResponse = await fetch('/oauth/token', {
  method: 'POST',
  body: JSON.stringify({
    client_id: 'my-app',
    client_secret: 'secret-abc-123',  // Exposed to client!
    code: authCode
  })
});
```

**Vulnerable: Token stored insecurely**
```javascript
// VULNERABLE - access token in localStorage, exposed to XSS
const tokens = await response.json();
localStorage.setItem('access_token', tokens.access_token);
localStorage.setItem('refresh_token', tokens.refresh_token);
```

**Secure: Backend exchange with secure token storage**
```python
# SECURE - server-side exchange, tokens in httpOnly cookies
def callback():
    code = request.args.get('code')
    token_response = requests.post(f"{AUTH_SERVER}/token", data={
        'grant_type': 'authorization_code',
        'code': code,
        'redirect_uri': REDIRECT_URI,
        'client_id': CLIENT_ID,
        'client_secret': CLIENT_SECRET  # Server-side only
    })
    tokens = token_response.json()
    session['access_token'] = tokens['access_token']  # Server-side session
    resp = redirect('/dashboard')
    return resp
```

### Phase 6: Scope Enforcement Review

Review how OAuth scopes are requested and enforced:

**Vulnerable: Excessive scope requests**
```python
# VULNERABLE - requesting more scopes than needed
SCOPES = "openid profile email admin:read admin:write user:delete"
# Application only needs to read user profile
```

**Vulnerable: No scope validation on resource server**
```javascript
// VULNERABLE - checks token validity but not scope
app.delete('/api/users/:id', authenticate, (req, res) => {
  // authenticate() verifies token is valid
  // but never checks if token has 'user:delete' scope
  deleteUser(req.params.id);
});
```

**Secure: Scope enforcement on each endpoint**
```javascript
// SECURE - verify specific scope for each operation
app.delete('/api/users/:id', authenticate, requireScope('user:delete'), (req, res) => {
  deleteUser(req.params.id);
});

function requireScope(scope) {
  return (req, res, next) => {
    if (!req.tokenScopes || !req.tokenScopes.includes(scope)) {
      return res.status(403).json({ error: 'insufficient_scope' });
    }
    next();
  };
}
```

### Phase 7: OIDC-Specific Review

Review OpenID Connect specific implementation details:

- Verify `nonce` parameter is sent in authentication requests and validated in ID token
- Check `id_token` signature verification against provider's JWKS
- Review `at_hash` claim validation linking access token to ID token
- Verify `iss` and `aud` claims in ID token are validated
- Check for ID token used as access token (common misuse)

**Vulnerable: ID token used as API authorization**
```javascript
// VULNERABLE - using id_token as bearer token for API
fetch('/api/data', {
  headers: { 'Authorization': `Bearer ${idToken}` }
});
// ID tokens are for the client, not the resource server
```

**Secure: Using access token for API, ID token for identity**
```javascript
// SECURE - access_token for API calls, id_token for client identity
const userInfo = parseIdToken(idToken);  // Client-side identity
fetch('/api/data', {
  headers: { 'Authorization': `Bearer ${accessToken}` }  // API access
});
```

## Quick Reference

| Finding | Severity | Pattern |
|---------|----------|---------|
| Missing state parameter | Critical | Authorization URL without `state` |
| Missing PKCE for public client | Critical | SPA/mobile without `code_challenge` |
| Client secret in frontend | Critical | `client_secret` in browser-accessible code |
| Partial redirect_uri matching | High | `startsWith` or regex for redirect validation |
| Open redirect in callback | High | Unvalidated redirect after code exchange |
| Token in localStorage | Medium | `localStorage.setItem('*_token', ...)` |
| No scope enforcement | High | Token validated but scopes not checked |
| ID token as API bearer | Medium | `Authorization: Bearer <id_token>` |
| Missing nonce validation | Medium | OIDC flow without nonce in request/validation |
| Predictable state value | High | State from session ID or timestamp |

## Constraints

- Public clients (SPAs, mobile apps) must use PKCE; client secrets cannot be kept confidential in these environments
- redirect_uri validation must use exact string matching, never pattern or prefix matching
- State parameter must be cryptographically random and bound to the user's session
- Tokens must not be stored in localStorage or sessionStorage in environments where XSS is possible
- Always verify the OAuth/OIDC library version for known vulnerabilities
- Dynamic client registration endpoints must be protected or disabled in production
