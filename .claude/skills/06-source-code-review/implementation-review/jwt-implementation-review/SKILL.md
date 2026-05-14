---
name: jwt-implementation-review
description: >
  Review JWT library usage and token handling source code for security vulnerabilities
  including algorithm enforcement, claim validation, key management, token storage,
  and refresh token implementation. Use when reviewing JWT implementation source code
  for security vulnerabilities.
---

# JWT Implementation Source Code Review

## Purpose

Systematically review JWT creation, validation, key management, and token lifecycle code to identify algorithm confusion attacks, improper claim validation, key leakage, and token storage vulnerabilities that enable authentication bypass or privilege escalation.

## Prerequisites

- Access to application source code (auth modules, middleware, token utilities)
- Understanding of JWT structure (header, payload, signature) and JWS/JWE specifications
- Knowledge of the JWT library in use (jsonwebtoken, PyJWT, java-jwt, jose4j)
- Familiarity with asymmetric vs symmetric signing algorithms

## Core Workflow

### Phase 1: Identify JWT Library and Configuration

Locate all JWT-related code and dependencies:

- JWT library imports and version (check for known CVEs)
- Token creation/signing functions
- Token verification/validation middleware
- Key loading and storage mechanisms
- Token refresh and rotation logic

Search for: `jwt`, `jsonwebtoken`, `PyJWT`, `jose`, `JWTVerifier`, `sign`, `verify`, `decode`, `Bearer`, `algorithm`, `RS256`, `HS256`.

### Phase 2: Algorithm Enforcement Review

Examine algorithm selection and enforcement:

**Vulnerable: Algorithm not enforced during verification**
```javascript
// VULNERABLE - accepts whatever algorithm the token specifies
const decoded = jwt.verify(token, secret);
// Attacker can switch from RS256 to HS256, using public key as HMAC secret
```

**Vulnerable: Algorithm blacklist instead of whitelist**
```python
# VULNERABLE - blacklisting "none" but missing other attack vectors
decoded = jwt.decode(token, key, algorithms=["HS256", "RS256", "ES256", "PS256"])
# Allows algorithm confusion if key type doesn't match
```

**Secure: Strict algorithm whitelist**
```javascript
// SECURE - explicitly enforce expected algorithm
const decoded = jwt.verify(token, publicKey, {
  algorithms: ['RS256'],  // Only accept RS256
  issuer: 'https://auth.example.com',
  audience: 'https://api.example.com'
});
```

**Secure: Separate keys per algorithm**
```python
# SECURE - algorithm enforcement with matching key type
decoded = jwt.decode(
    token,
    key=rsa_public_key,       # RSA key only works with RS* algorithms
    algorithms=["RS256"],      # Explicit whitelist
    audience="api.example.com",
    issuer="https://auth.example.com"
)
```

### Phase 3: Claim Validation Review

Examine how JWT claims are validated after signature verification:

**Vulnerable: Missing expiration validation**
```javascript
// VULNERABLE - decode without verifying exp claim
const payload = jwt.decode(token); // decode, not verify!
if (payload.role === 'admin') {
  grantAccess();
}
```

**Vulnerable: Insufficient claim validation**
```python
# VULNERABLE - verifies signature but ignores critical claims
decoded = jwt.decode(token, key, algorithms=["RS256"])
# Missing: issuer check, audience check, expiration handled by library default?
user_id = decoded["sub"]  # Trusts sub without iss/aud validation
```

**Secure: Complete claim validation**
```python
# SECURE - full claim validation
decoded = jwt.decode(
    token,
    key=public_key,
    algorithms=["RS256"],
    audience="https://api.example.com",
    issuer="https://auth.example.com",
    options={
        "require": ["exp", "iss", "aud", "sub", "iat"],
        "verify_exp": True,
        "verify_iss": True,
        "verify_aud": True
    }
)
```

Check for `nbf` (not-before) handling and clock skew tolerance:
```javascript
// Verify reasonable clock skew tolerance
jwt.verify(token, key, {
  algorithms: ['RS256'],
  clockTolerance: 30,  // 30 seconds - reasonable
  // NOT: clockTolerance: 3600 - 1 hour tolerance is excessive
});
```

### Phase 4: Key Management Review

Examine how signing keys are stored, loaded, and rotated:

**Vulnerable: Hardcoded signing secret**
```javascript
// VULNERABLE - secret in source code
const JWT_SECRET = 'super-secret-key-123';
const token = jwt.sign(payload, JWT_SECRET, { algorithm: 'HS256' });
```

**Vulnerable: Weak HMAC secret**
```python
# VULNERABLE - secret too short/predictable for brute force resistance
JWT_SECRET = "password123"
token = jwt.encode(payload, JWT_SECRET, algorithm="HS256")
```

**Secure: Environment-sourced key with adequate entropy**
```python
# SECURE - key from environment, adequate length
import os
JWT_SECRET = os.environ["JWT_SIGNING_KEY"]  # 256+ bit random key
assert len(JWT_SECRET) >= 32, "JWT secret must be at least 256 bits"
```

Review JWK endpoint security:
```javascript
// Verify JWKS endpoint fetches keys securely
const jwksClient = require('jwks-rsa')({
  jwksUri: 'https://auth.example.com/.well-known/jwks.json',
  cache: true,
  cacheMaxAge: 600000,  // 10 minutes
  rateLimit: true,
  jwksRequestsPerMinute: 10
});
// Check: Is jwksUri HTTPS? Is the domain validated? Is caching reasonable?
```

### Phase 5: Token Storage Review

Examine where tokens are stored client-side:

**Vulnerable: JWT in localStorage**
```javascript
// VULNERABLE - accessible to XSS
localStorage.setItem('token', response.data.token);
// Any XSS can steal: document.cookie won't work, but localStorage.getItem will
```

**Secure: httpOnly secure cookie**
```javascript
// SECURE - server sets token in httpOnly cookie
res.cookie('access_token', token, {
  httpOnly: true,
  secure: true,
  sameSite: 'strict',
  maxAge: 900000,  // 15 minutes
  path: '/api'
});
```

Check for token exposure in URLs, logs, or error messages:
```javascript
// VULNERABLE - token in URL query parameter
app.get('/api/data?token=' + jwtToken);
// Token appears in server logs, browser history, Referer headers
```

### Phase 6: Refresh Token Implementation Review

Examine token refresh flow:

**Vulnerable: Refresh token without rotation**
```javascript
// VULNERABLE - same refresh token reused indefinitely
app.post('/auth/refresh', (req, res) => {
  const refreshToken = req.body.refresh_token;
  const decoded = jwt.verify(refreshToken, REFRESH_SECRET, { algorithms: ['HS256'] });
  const newAccessToken = jwt.sign({ sub: decoded.sub }, ACCESS_SECRET, { expiresIn: '15m' });
  res.json({ access_token: newAccessToken });
  // Refresh token never rotated - stolen refresh token = permanent access
});
```

**Secure: Refresh token rotation with revocation**
```javascript
// SECURE - rotate refresh token on each use, detect reuse
app.post('/auth/refresh', async (req, res) => {
  const { refresh_token } = req.body;
  const tokenRecord = await db.findRefreshToken(refresh_token);
  if (!tokenRecord || tokenRecord.revoked) {
    // Token reuse detected - revoke entire family
    await db.revokeTokenFamily(tokenRecord.familyId);
    return res.status(401).json({ error: 'Token reuse detected' });
  }
  await db.revokeRefreshToken(refresh_token);
  const newRefresh = generateRefreshToken();
  await db.storeRefreshToken(newRefresh, tokenRecord.userId, tokenRecord.familyId);
  const newAccess = jwt.sign({ sub: tokenRecord.userId }, key, {
    algorithm: 'RS256', expiresIn: '15m'
  });
  res.json({ access_token: newAccess, refresh_token: newRefresh });
});
```

### Phase 7: Token Revocation and Logout Review

Examine how token invalidation is handled:

- Check for a token blocklist/denylist mechanism for JWTs before expiration
- Verify logout endpoints actually invalidate refresh tokens server-side
- Review whether access token lifetime is short enough (15 minutes or less)
- Check that compromised key rotation procedures exist

**Vulnerable: Logout that only clears client state**
```javascript
// VULNERABLE - server-side token remains valid
app.post('/logout', (req, res) => {
  res.clearCookie('access_token');
  res.json({ message: 'Logged out' });
  // JWT is still valid until expiration!
});
```

**Secure: Server-side revocation on logout**
```javascript
// SECURE - add token to denylist and revoke refresh tokens
app.post('/logout', async (req, res) => {
  const token = extractToken(req);
  const decoded = jwt.verify(token, key, { algorithms: ['RS256'] });
  await tokenDenylist.add(decoded.jti, decoded.exp);
  await db.revokeAllRefreshTokens(decoded.sub);
  res.clearCookie('access_token');
  res.status(204).send();
});
```

## Quick Reference

| Finding | Severity | Pattern |
|---------|----------|---------|
| No algorithm enforcement | Critical | `jwt.verify(token, key)` without `algorithms` option |
| Algorithm confusion (RS256 to HS256) | Critical | Asymmetric key used with unenforced algorithm |
| `jwt.decode()` used for auth decisions | Critical | Decode without verify for authorization |
| Hardcoded signing secret | High | Secret string literal in source code |
| Weak HMAC secret | High | Short/predictable HMAC key (< 256 bits) |
| Missing expiration validation | High | `verify_exp: false` or no exp claim required |
| JWT in localStorage | Medium | `localStorage.setItem('token', ...)` |
| No refresh token rotation | Medium | Same refresh token returned on refresh |
| Missing issuer/audience validation | Medium | No iss/aud checks in verify options |
| Excessive clock skew tolerance | Low | `clockTolerance > 60` seconds |
| Token in URL parameters | Medium | JWT in query string or URL path |

## Constraints

- Always check the specific JWT library version for known vulnerabilities (e.g., PyJWT < 2.4.0 algorithm confusion)
- Algorithm enforcement must use a whitelist, never a blacklist
- HMAC secrets must be at least 256 bits of random entropy
- Access token lifetime should not exceed 15 minutes for sensitive applications
- JWK endpoints must use HTTPS and be validated against expected issuers
- Token revocation requires server-side state -- pure stateless JWT cannot be revoked before expiry
