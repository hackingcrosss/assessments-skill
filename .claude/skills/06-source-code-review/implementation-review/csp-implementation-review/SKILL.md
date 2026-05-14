---
name: csp-implementation-review
description: >
  Review Content Security Policy header generation and enforcement in source code
  including nonce generation, hash computation, strict-dynamic usage, report
  configuration, and framework integration. Use when reviewing Content Security
  Policy implementation in source code.
---

# Content Security Policy Implementation Source Code Review

## Purpose

Systematically review CSP header generation, nonce injection, hash computation, and policy management source code to identify bypass vectors, misconfigurations, and implementation weaknesses that undermine XSS protection.

## Prerequisites

- Access to application source code (middleware, templating, header-setting logic)
- Understanding of CSP directives and their inheritance rules
- Knowledge of the target framework's CSP integration mechanisms
- Familiarity with CSP evaluation algorithm (fallback chain, strict-dynamic behavior)

## Core Workflow

### Phase 1: Locate CSP Generation Code

Identify all CSP-related code throughout the codebase:

- Middleware or filter that sets `Content-Security-Policy` headers
- Template helpers that generate or inject nonces
- Meta tag CSP declarations in HTML templates
- Report endpoint handlers for `report-uri` or `report-to`
- Per-route CSP overrides or modifications

Search for: `Content-Security-Policy`, `CSP`, `nonce`, `script-src`, `style-src`, `report-uri`, `report-to`, `helmet`, `csp_nonce`.

### Phase 2: Nonce Generation and Injection Review

Examine nonce creation and propagation:

**Vulnerable: Predictable nonce generation**
```javascript
// VULNERABLE - predictable nonce from timestamp
function generateNonce() {
  return Buffer.from(Date.now().toString()).toString('base64');
}
```

**Vulnerable: Nonce reuse across requests**
```python
# VULNERABLE - nonce generated once at startup, reused for all requests
APP_NONCE = base64.b64encode(os.urandom(16)).decode()

@app.after_request
def set_csp(response):
    response.headers['Content-Security-Policy'] = f"script-src 'nonce-{APP_NONCE}'"
    return response
```

**Secure: Cryptographically random per-request nonce**
```python
# SECURE - unique nonce per request using CSPRNG
import secrets

@app.before_request
def generate_nonce():
    g.csp_nonce = secrets.token_urlsafe(32)

@app.after_request
def set_csp(response):
    response.headers['Content-Security-Policy'] = (
        f"script-src 'nonce-{g.csp_nonce}' 'strict-dynamic'; "
        f"object-src 'none'; base-uri 'self'"
    )
    return response
```

Verify nonce injection into templates matches the header value:
```html
<!-- Verify nonce attribute matches CSP header -->
<script nonce="{{ csp_nonce }}">
  // Application code
</script>
```

### Phase 3: Hash-Based CSP Review

Examine hash computation for inline scripts/styles:

**Vulnerable: Incorrect hash algorithm or encoding**
```javascript
// VULNERABLE - using MD5 instead of SHA-256/384/512
const hash = crypto.createHash('md5').update(scriptContent).digest('base64');
csp += ` 'md5-${hash}'`; // MD5 not supported by CSP
```

**Secure: Proper SHA-256 hash computation**
```javascript
// SECURE - SHA-256 hash of exact inline script content
const hash = crypto.createHash('sha256').update(scriptContent).digest('base64');
csp += ` 'sha256-${hash}'`;
```

Check that hash computation accounts for whitespace exactly as rendered (leading/trailing whitespace matters).

### Phase 4: Directive Completeness and Fallback Analysis

Review the full CSP directive set for gaps:

**Vulnerable: Missing critical directives**
```
Content-Security-Policy: script-src 'self'
# Missing: object-src, base-uri, form-action, frame-ancestors
# object-src defaults to default-src or *, enabling Flash/Java plugin XSS
# base-uri defaults open, enabling base tag injection for relative URL hijack
```

**Secure: Comprehensive policy**
```
Content-Security-Policy:
  default-src 'none';
  script-src 'nonce-{random}' 'strict-dynamic';
  style-src 'self' 'nonce-{random}';
  img-src 'self' data:;
  font-src 'self';
  connect-src 'self' https://api.example.com;
  frame-ancestors 'none';
  base-uri 'self';
  form-action 'self';
  object-src 'none';
  report-to csp-endpoint
```

Check `unsafe-inline` and `unsafe-eval` usage:

**Vulnerable: unsafe-inline defeats CSP purpose**
```python
# VULNERABLE - unsafe-inline negates nonce protection when strict-dynamic is absent
csp = "script-src 'nonce-abc123' 'unsafe-inline' 'self'"
# Browser uses unsafe-inline, ignoring nonce requirement
```

### Phase 5: strict-dynamic Usage Review

Review `strict-dynamic` implementation:

**Vulnerable: strict-dynamic with unsafe host allowlisting**
```javascript
// VULNERABLE - strict-dynamic with JSONP-hosting CDN in fallback
const csp = "script-src 'nonce-abc' 'strict-dynamic' https://cdn.example.com";
// strict-dynamic ignores host allowlists in supporting browsers
// but older browsers fall back to host allowlist, potentially loading JSONP
```

**Secure: strict-dynamic with nonce and no host fallback concerns**
```javascript
// SECURE - strict-dynamic with proper nonce, safe fallback
const csp = [
  "script-src 'nonce-" + nonce + "' 'strict-dynamic' 'unsafe-inline' https:",
  "object-src 'none'",
  "base-uri 'self'"
].join('; ');
// unsafe-inline ignored when nonce present (CSP3)
// https: ignored when strict-dynamic present (CSP3)
// Both serve as fallback for CSP2 browsers
```

### Phase 6: Report Configuration and Meta Tag Review

Examine CSP reporting setup:

**Vulnerable: Report endpoint leaks policy to attackers**
```javascript
// VULNERABLE - report endpoint accessible without auth, reveals full CSP
app.post('/csp-report', (req, res) => {
  console.log(JSON.stringify(req.body));
  res.json({ received: true, policy: currentCSP }); // Leaks policy
});
```

**Secure: Authenticated report endpoint**
```javascript
// SECURE - report endpoint validates and logs without leaking policy
app.post('/csp-report', (req, res) => {
  const report = req.body['csp-report'];
  if (report && report['document-uri']) {
    logger.info('CSP violation', {
      blockedUri: report['blocked-uri'],
      directive: report['violated-directive'],
      documentUri: report['document-uri']
    });
  }
  res.status(204).send();
});
```

Check CSP in meta tags:
```html
<!-- LIMITATION - meta tag CSP cannot use frame-ancestors, report-uri, sandbox -->
<meta http-equiv="Content-Security-Policy"
      content="script-src 'self'; object-src 'none'">
<!-- Must use HTTP header for full directive support -->
```

### Phase 7: Per-Route CSP Variation and Framework Integration

Review route-specific CSP overrides:

**Vulnerable: Admin panel weakens CSP for convenience**
```python
# VULNERABLE - admin panel disables CSP entirely
@app.route('/admin/<path:subpath>')
def admin_panel(subpath):
    response = make_response(render_admin(subpath))
    response.headers['Content-Security-Policy'] = "default-src * 'unsafe-inline' 'unsafe-eval'"
    return response
```

Review framework-specific integrations:

**Helmet.js (Express):**
```javascript
// Review helmet CSP configuration
app.use(helmet.contentSecurityPolicy({
  directives: {
    defaultSrc: ["'none'"],
    scriptSrc: ["'self'", (req, res) => `'nonce-${res.locals.nonce}'`],
    objectSrc: ["'none'"],
    baseUri: ["'self'"]
  }
}));
```

**Django CSP middleware:**
```python
# settings.py - verify django-csp configuration
CSP_DEFAULT_SRC = ("'none'",)
CSP_SCRIPT_SRC = ("'self'",)
CSP_INCLUDE_NONCE_IN = ['script-src']
CSP_OBJECT_SRC = ("'none'",)
CSP_BASE_URI = ("'self'",)
```

## Quick Reference

| Finding | Severity | Pattern |
|---------|----------|---------|
| unsafe-inline in script-src (without nonce) | Critical | `script-src 'unsafe-inline'` without nonce or strict-dynamic |
| unsafe-eval in script-src | High | `script-src 'unsafe-eval'` enables eval/Function/setTimeout-string |
| Predictable or static nonce | Critical | Nonce from timestamp, or single nonce reused across requests |
| Missing object-src | High | No `object-src` directive, defaults to `default-src` or `*` |
| Missing base-uri | Medium | No `base-uri`, enabling base tag injection |
| Missing frame-ancestors | Medium | No `frame-ancestors`, clickjacking possible |
| CSP via meta tag only | Medium | Meta tags cannot set `frame-ancestors` or `report-uri` |
| Report endpoint information leak | Low | Report handler reveals policy details in response |
| Overly broad connect-src | Medium | `connect-src *` allows data exfiltration via fetch/XHR |

## Constraints

- CSP operates on a per-response basis -- verify consistency across all response paths including errors
- `strict-dynamic` behavior differs between CSP Level 2 and Level 3 browsers
- Nonces must be at least 128 bits of entropy from a CSPRNG
- Hash-based CSP requires exact byte-for-byte match of inline content
- CSP `report-only` mode does not enforce -- verify the production header is not report-only when enforcement is expected
- Multiple CSP headers are intersected, not merged, which can cause unexpected blocking
