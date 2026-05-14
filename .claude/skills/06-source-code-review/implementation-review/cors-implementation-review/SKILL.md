---
name: cors-implementation-review
description: >
  Review CORS middleware and configuration source code for security vulnerabilities
  including origin validation logic, credential handling, preflight caching, and
  framework-specific pitfalls. Use when reviewing CORS implementation source code.
---

# CORS Implementation Source Code Review

## Purpose

Systematically review Cross-Origin Resource Sharing (CORS) middleware and configuration code to identify origin validation flaws, overly permissive policies, credential leakage, and framework-specific misconfigurations that allow unauthorized cross-origin access.

## Prerequisites

- Access to application source code (middleware, route configs, server setup)
- Understanding of HTTP CORS headers and preflight mechanism
- Knowledge of the target framework's CORS middleware (flask-cors, cors npm, Spring @CrossOrigin)
- Familiarity with browser same-origin policy enforcement

## Core Workflow

### Phase 1: Identify CORS Configuration Points

Locate all CORS-related code across the codebase:

- Global CORS middleware registration
- Per-route CORS decorators or annotations
- Manual header-setting in response interceptors
- Reverse proxy CORS headers (nginx, Apache)
- CDN-level CORS configuration references

Search for: `Access-Control-`, `cors`, `CrossOrigin`, `@cross_origin`, `AllowedOrigins`, `withCredentials`.

### Phase 2: Origin Validation Logic Review

Examine how the application validates the `Origin` header:

**Vulnerable: Regex-based origin matching with anchoring flaws**
```javascript
// VULNERABLE - regex not properly anchored
const allowedPattern = /example\.com/;
if (allowedPattern.test(origin)) {
  res.setHeader('Access-Control-Allow-Origin', origin);
}
// Matches: evil-example.com, example.com.attacker.com
```

**Secure: Exact match against allowlist**
```javascript
// SECURE - exact match from allowlist
const ALLOWED_ORIGINS = new Set([
  'https://app.example.com',
  'https://admin.example.com'
]);
if (ALLOWED_ORIGINS.has(origin)) {
  res.setHeader('Access-Control-Allow-Origin', origin);
}
```

Check for null origin handling:
```javascript
// VULNERABLE - allowing null origin
if (origin === 'null' || allowedOrigins.includes(origin)) {
  res.setHeader('Access-Control-Allow-Origin', origin);
}
// null origin comes from sandboxed iframes, data: URIs, redirects
```

### Phase 3: Credential and Wildcard Interaction

Review the relationship between `Access-Control-Allow-Credentials` and `Access-Control-Allow-Origin`:

**Vulnerable: Reflecting origin with credentials**
```python
# VULNERABLE - reflects any origin with credentials
@app.after_request
def add_cors(response):
    response.headers['Access-Control-Allow-Origin'] = request.headers.get('Origin', '*')
    response.headers['Access-Control-Allow-Credentials'] = 'true'
    return response
```

**Secure: Strict allowlist with credentials**
```python
# SECURE - validates origin before reflecting with credentials
ALLOWED_ORIGINS = {'https://app.example.com', 'https://admin.example.com'}

@app.after_request
def add_cors(response):
    origin = request.headers.get('Origin')
    if origin in ALLOWED_ORIGINS:
        response.headers['Access-Control-Allow-Origin'] = origin
        response.headers['Access-Control-Allow-Credentials'] = 'true'
        response.headers['Vary'] = 'Origin'
    return response
```

Verify that `Vary: Origin` is set when origin is dynamically reflected to prevent cache poisoning.

### Phase 4: Preflight Request Handling

Examine OPTIONS handler implementation and `Access-Control-Max-Age`:

**Vulnerable: Excessive preflight cache duration**
```javascript
// VULNERABLE - 30-day preflight cache, slow to revoke
app.use(cors({
  origin: allowedOrigins,
  maxAge: 2592000,
  methods: ['GET', 'POST', 'PUT', 'DELETE', 'PATCH', 'OPTIONS'],
  allowedHeaders: ['*']
}));
```

**Secure: Reasonable preflight cache with minimal methods/headers**
```javascript
// SECURE - 1 hour cache, minimal surface
app.use(cors({
  origin: allowedOrigins,
  maxAge: 3600,
  methods: ['GET', 'POST'],
  allowedHeaders: ['Content-Type', 'Authorization']
}));
```

Check that preflight responses do not expose sensitive headers via `Access-Control-Expose-Headers`.

### Phase 5: Per-Route CORS Configuration Review

Look for route-specific overrides that may weaken global policy:

**Vulnerable: Per-route override bypasses global restrictions**
```java
// Global config restricts to app.example.com
// But specific endpoint is wide open
@CrossOrigin(origins = "*")
@PostMapping("/api/webhooks/payment")
public ResponseEntity<String> handlePayment(@RequestBody PaymentCallback cb) {
    // Processes payment callbacks with cookies
    return processPayment(cb);
}
```

**Secure: Per-route with explicit, narrow origins**
```java
@CrossOrigin(origins = "https://payment-provider.com", allowCredentials = "false")
@PostMapping("/api/webhooks/payment")
public ResponseEntity<String> handlePayment(@RequestBody PaymentCallback cb) {
    // Validates webhook signature, no cookie reliance
    return processPayment(cb);
}
```

Audit every per-route CORS override for consistency with global policy intent.

### Phase 6: Framework-Specific Middleware Review

Review framework-specific pitfalls:

**flask-cors pitfalls:**
```python
# VULNERABLE - supports_credentials with regex origins
CORS(app, resources={r"/api/*": {
    "origins": r"https://.*\.example\.com",
    "supports_credentials": True
}})
# Regex matches https://evil.example.com
```

**Express cors npm pitfalls:**
```javascript
// VULNERABLE - origin callback always calls true
app.use(cors({
  origin: function(origin, callback) {
    // Missing origin is undefined for same-origin requests
    callback(null, true); // Allows everything
  },
  credentials: true
}));
```

**Spring @CrossOrigin pitfalls:**
```java
// VULNERABLE - empty origins defaults to all in older Spring versions
@CrossOrigin
@RestController
public class ApiController { }
```

### Phase 7: Caching and Proxy Layer Verification

Examine how CORS interacts with caching layers:

- Verify `Vary: Origin` is set on all responses with dynamic CORS headers
- Check CDN/proxy configuration does not strip or cache CORS headers incorrectly
- Confirm that CORS headers are not set on error responses from reverse proxies
- Verify that internal-only APIs do not have CORS headers enabling external access

**Vulnerable: CORS on internal-only service**
```python
# VULNERABLE - internal admin API has CORS headers
@app.route('/internal/admin/metrics')
def admin_metrics():
    response = jsonify(get_metrics())
    response.headers['Access-Control-Allow-Origin'] = '*'
    # Internal API now accessible from any web page via XHR
    return response
```

**Vulnerable: Missing Vary header causes cache poisoning**
```javascript
// VULNERABLE - no Vary: Origin header
app.use((req, res, next) => {
  const origin = req.headers.origin;
  if (allowedOrigins.includes(origin)) {
    res.setHeader('Access-Control-Allow-Origin', origin);
    // Missing: res.setHeader('Vary', 'Origin');
    // CDN caches response with Origin A, serves to Origin B
  }
  next();
});
```

**Secure: Vary header and proxy-aware CORS**
```javascript
// SECURE - Vary header prevents cache poisoning
app.use((req, res, next) => {
  const origin = req.headers.origin;
  if (allowedOrigins.includes(origin)) {
    res.setHeader('Access-Control-Allow-Origin', origin);
    res.setHeader('Vary', 'Origin');
  }
  next();
});
```

Verify that reverse proxy configurations do not override application CORS headers:
```nginx
# nginx - VULNERABLE if app already sets CORS headers
# Double CORS headers can cause browser rejection
location /api/ {
    add_header 'Access-Control-Allow-Origin' '*' always;
    # May conflict with application-level CORS headers
    proxy_pass http://backend;
}
```

## Quick Reference

| Finding | Severity | Pattern |
|---------|----------|---------|
| Wildcard origin with credentials | Critical | `Allow-Origin: *` + `Allow-Credentials: true` |
| Reflected origin with credentials | High | `Allow-Origin: <request origin>` + credentials, no allowlist |
| Regex origin without proper anchoring | High | `/example\.com/` without `^https:\/\/` and `$` |
| Null origin allowed | Medium | `origin === 'null'` in allowlist |
| Missing Vary: Origin header | Medium | Dynamic origin reflection without `Vary` |
| Excessive preflight max-age | Low | `maxAge > 86400` (24 hours) |
| Per-route wildcard override | High | Route-level `@CrossOrigin(origins = "*")` |
| Expose-Headers too broad | Medium | `Access-Control-Expose-Headers: *` |
| CORS on internal-only endpoints | Medium | CORS headers on admin/internal APIs |

## Constraints

- Review both application-level and infrastructure-level (nginx, CDN) CORS settings
- Always check that `Vary: Origin` accompanies dynamic origin reflection
- Note that browsers do not send credentials with `Access-Control-Allow-Origin: *` but some frameworks misconfigure this
- Verify behavior for both simple and preflighted request paths
- Test with `Origin: null` to ensure it is not inadvertently accepted
- Framework defaults change between versions -- check the specific version in use
