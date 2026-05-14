---
name: middleware-pipeline-review
description: >
  Review middleware pipeline ordering in source code for security issues including
  authentication before routing, CSRF protection scope, security headers application,
  error handler positioning, rate limiter placement, and sensitive data in logging.
  Use when reviewing middleware pipeline ordering for security issues.
---

# Middleware Pipeline Ordering Source Code Review

## Purpose

Systematically review middleware registration order and configuration to identify security bypasses caused by incorrect ordering, missing middleware on specific routes, error handlers that leak information, and logging middleware that captures sensitive data. Middleware ordering bugs are subtle and often create critical authentication or authorization bypasses.

## Prerequisites

- Access to application source code (app initialization, route registration, middleware setup)
- Understanding of the framework's middleware execution model (Express, Django, Spring, ASP.NET)
- Knowledge of which middleware provides which security function
- Familiarity with the application's authentication and authorization architecture

## Core Workflow

### Phase 1: Map the Complete Middleware Pipeline

Document the full middleware registration order:

- Framework/server-level middleware (request parsing, compression)
- Security middleware (helmet, CORS, CSRF, rate limiting)
- Authentication middleware (session, JWT verification)
- Authorization middleware (role checking, permission gates)
- Route handlers
- Error handling middleware
- Logging and monitoring middleware

Search for: `app.use`, `middleware`, `@Bean`, `MIDDLEWARE`, `addMiddleware`, `UseMiddleware`, `before_request`, `filter`, `interceptor`.

**Express example - document the order:**
```javascript
// Map the complete pipeline in registration order
const app = express();

app.use(compression());           // 1. Compression
app.use(express.json());          // 2. Body parsing
app.use(cors(corsOptions));       // 3. CORS
app.use(helmet());                // 4. Security headers
app.use(rateLimiter);             // 5. Rate limiting
app.use(sessionMiddleware);       // 6. Session
app.use(csrfProtection);         // 7. CSRF
app.use(authenticate);           // 8. Authentication
// ... routes ...                 // 9. Route handlers
app.use(errorHandler);           // 10. Error handler
```

### Phase 2: Authentication Before Routing Verification

Verify authentication middleware runs before route handlers that require it:

**Vulnerable: Routes registered before authentication middleware**
```javascript
// VULNERABLE - route registered before auth middleware
app.get('/api/admin/users', adminController.listUsers);  // No auth!
app.use(authenticate);  // Auth middleware registered AFTER the route
app.get('/api/admin/settings', adminController.getSettings);  // Protected
```

**Vulnerable: Authentication with excluded paths that are too broad**
```python
# VULNERABLE - auth exclusion pattern too broad
AUTH_EXEMPT_PATHS = [
    '/api/public/',   # Intended for /api/public/docs
    '/health',
]

class AuthMiddleware:
    def process_request(self, request):
        for path in AUTH_EXEMPT_PATHS:
            if request.path.startswith(path):
                return None  # Skip auth
        # /api/public/../admin/users bypasses auth (path traversal)
        # /api/public/../../secret bypasses auth
```

**Secure: Authentication with exact path exemptions**
```python
# SECURE - explicit path exemptions, normalized paths
AUTH_EXEMPT_PATHS = {
    '/api/public/docs',
    '/api/public/status',
    '/health',
    '/readiness',
}

class AuthMiddleware:
    def process_request(self, request):
        normalized = os.path.normpath(request.path)
        if normalized in AUTH_EXEMPT_PATHS:
            return None
        return self.verify_authentication(request)
```

### Phase 3: CSRF Protection Scope Review

Examine CSRF middleware placement and exceptions:

**Vulnerable: CSRF disabled for API routes that use cookies**
```javascript
// VULNERABLE - CSRF disabled for all /api routes, but API uses cookies
app.use('/web', csrfProtection);
// /api routes have no CSRF protection but accept session cookies
app.post('/api/transfer', authenticate, transferMoney);
// Attacker can CSRF the /api/transfer endpoint
```

**Vulnerable: CSRF middleware after route that needs it**
```javascript
// VULNERABLE - webhook route defined before CSRF middleware
app.post('/webhook/payment', handlePayment);  // No CSRF (acceptable)
app.post('/api/profile', updateProfile);       // No CSRF (BUG!)
app.use(csrfProtection);                       // Too late for above routes
app.post('/api/settings', updateSettings);     // Protected
```

**Secure: CSRF on all state-changing cookie-authenticated routes**
```javascript
// SECURE - CSRF protection applied before all routes
app.use(csrfProtection);

// Explicitly exempt webhook routes that use signature verification
app.post('/webhook/payment',
  csrfExempt,           // Explicit exemption
  verifyWebhookSignature,  // Alternative auth
  handlePayment
);
```

### Phase 4: Security Headers Middleware Placement

Review security header application:

**Vulnerable: Security headers not applied to error responses**
```javascript
// VULNERABLE - helmet only on successful responses
app.use(helmet());
app.use('/api', apiRoutes);

app.use((err, req, res, next) => {
  // Error handler doesn't set security headers
  // Error pages served without CSP, X-Frame-Options, etc.
  res.status(500).send(`<h1>Error: ${err.message}</h1>`);
});
```

**Vulnerable: Security headers missing on static files**
```javascript
// VULNERABLE - static files served before security middleware
app.use(express.static('public'));  // No security headers on static files
app.use(helmet());                  // Only applies to subsequent middleware
```

**Secure: Security headers first in pipeline**
```javascript
// SECURE - security headers applied to ALL responses
app.use(helmet());                    // First: security headers on everything
app.use(express.static('public'));    // Static files now have headers
app.use('/api', apiRoutes);

app.use((err, req, res, next) => {
  // Error handler inherits security headers from helmet
  res.status(err.status || 500).json({ error: 'Internal error' });
});
```

### Phase 5: Rate Limiter Placement Review

Examine rate limiting middleware position and scope:

**Vulnerable: Rate limiter after body parsing (DoS via large bodies)**
```javascript
// VULNERABLE - body parsed before rate limit check
app.use(express.json({ limit: '10mb' }));  // Parses 10MB bodies
app.use(rateLimiter);                       // Rate check after parsing
// Attacker sends many large bodies, consuming memory before rate limit triggers
```

**Vulnerable: Rate limiter only on some routes**
```python
# VULNERABLE - rate limiter not on auth endpoints
# Login endpoint has no rate limiting = brute force possible
urlpatterns = [
    path('api/', include(api_urls)),  # Rate limited
    path('auth/login/', login_view),  # NOT rate limited
]
```

**Secure: Rate limiter early in pipeline, covers auth routes**
```javascript
// SECURE - rate limiter before expensive operations
app.use(rateLimiter);                         // Rate limit first
app.use(express.json({ limit: '1mb' }));      // Then parse body

// Additional strict rate limit on auth endpoints
app.use('/auth/login', strictRateLimiter);
app.use('/auth/reset-password', strictRateLimiter);
```

### Phase 6: Error Handler Security Review

Examine error handling middleware:

**Vulnerable: Error handler leaks stack traces**
```javascript
// VULNERABLE - stack trace in production
app.use((err, req, res, next) => {
  res.status(500).json({
    error: err.message,
    stack: err.stack,          // Full stack trace exposed
    query: req.query,          // Request params leaked
    sql: err.sql               // SQL query leaked
  });
});
```

**Vulnerable: Error handler before routes (catches nothing)**
```javascript
// VULNERABLE - error handler registered too early
app.use(errorHandler);  // Catches errors from middleware above, not below
app.use('/api', apiRoutes);  // Errors here go unhandled or use default handler
```

**Secure: Error handler last, with environment-aware output**
```javascript
// SECURE - error handler is last middleware, minimal info in production
app.use('/api', apiRoutes);

app.use((err, req, res, next) => {
  logger.error('Unhandled error', {
    error: err.message,
    stack: err.stack,
    requestId: req.id
  });
  const status = err.status || 500;
  res.status(status).json({
    error: status === 500 ? 'Internal server error' : err.message,
    requestId: req.id  // For support correlation, not debugging info
  });
});
```

### Phase 7: Logging Middleware Sensitive Data Review

Examine what logging middleware captures:

**Vulnerable: Logging middleware captures auth headers and body**
```javascript
// VULNERABLE - logs sensitive data
app.use((req, res, next) => {
  logger.info('Request', {
    method: req.method,
    url: req.url,
    headers: req.headers,           // Logs Authorization header, cookies
    body: JSON.stringify(req.body)   // Logs passwords, tokens, PII
  });
  next();
});
```

**Secure: Logging with sensitive field redaction**
```javascript
// SECURE - redact sensitive fields
const SENSITIVE_HEADERS = new Set([
  'authorization', 'cookie', 'x-api-key', 'proxy-authorization'
]);
const SENSITIVE_BODY_FIELDS = new Set([
  'password', 'token', 'secret', 'credit_card', 'ssn', 'creditCard'
]);

app.use((req, res, next) => {
  const safeHeaders = {};
  for (const [key, value] of Object.entries(req.headers)) {
    safeHeaders[key] = SENSITIVE_HEADERS.has(key.toLowerCase())
      ? '[REDACTED]' : value;
  }
  const safeBody = req.body ? redactFields(req.body, SENSITIVE_BODY_FIELDS) : undefined;
  logger.info('Request', {
    method: req.method,
    url: req.path,  // Path only, not query string (may contain tokens)
    headers: safeHeaders,
    body: safeBody,
    requestId: req.id
  });
  next();
});
```

## Quick Reference

| Finding | Severity | Pattern |
|---------|----------|---------|
| Auth middleware after protected routes | Critical | `app.use(auth)` after route definitions |
| CSRF disabled for cookie-auth API routes | Critical | API uses cookies but has no CSRF protection |
| Rate limiter missing on auth endpoints | High | Login/reset endpoints without rate limiting |
| Error handler exposes stack traces | High | `err.stack` in response body |
| Security headers missing on errors | Medium | Error responses without CSP/X-Frame-Options |
| Static files before security headers | Medium | `express.static()` before `helmet()` |
| Body parsing before rate limiting | Medium | Large body DoS before rate check |
| Logging sensitive headers/body | High | Authorization header or passwords in logs |
| Auth path exemptions too broad | High | `startsWith` pattern matching for auth bypass |
| Error handler before routes | Medium | Error handler registered too early in pipeline |

## Constraints

- Middleware order is framework-specific; Express executes in registration order, Django uses MIDDLEWARE list order
- Each middleware must be verified as applying to the correct set of routes (global vs per-route)
- Error handling middleware in Express must have 4 parameters (err, req, res, next) to be recognized
- CSRF protection is only needed for cookie/session-authenticated routes, not bearer token APIs
- Rate limiting should be applied before expensive operations (body parsing, database queries)
- Logging middleware must redact sensitive data before writing to any log sink
- Middleware exclusion patterns must use exact matching or normalized paths to prevent bypasses
