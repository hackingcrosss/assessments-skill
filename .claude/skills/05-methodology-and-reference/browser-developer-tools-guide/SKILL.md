---
name: browser-developer-tools-guide
description: >
  Chrome/Firefox DevTools for security testing: Network tab analysis, Console
  for JS debugging, Application tab for storage/cookies/service workers,
  Sources for breakpoints, Performance for timing attacks. Use when using
  browser developer tools for web security testing.
---

# Browser Developer Tools Guide

## Purpose

Provide a practical reference for using Chrome and Firefox developer tools
during web application security testing. This skill covers network traffic
analysis, JavaScript debugging, storage inspection, DOM manipulation, and
timing analysis techniques that complement proxy-based testing approaches.

## Prerequisites

- Google Chrome or Mozilla Firefox (latest stable version)
- Basic familiarity with HTML, CSS, and JavaScript
- Understanding of HTTP protocol and cookies
- Target web application accessible in the browser
- Written authorization for the target application
- Optional: Burp Suite or Caido for complementary proxy analysis

## Core Workflow

### Phase 1 — Network Tab Analysis

Use the Network tab to inspect all HTTP traffic and identify security-relevant patterns.

**Chrome: F12 > Network tab (or Ctrl+Shift+I)**
**Firefox: F12 > Network tab**

Key techniques:

```
1. Enable "Preserve log" to retain requests across page navigations
2. Enable "Disable cache" to see all server responses fresh
3. Filter by type: XHR, Fetch, Doc, WS (WebSocket), JS, CSS
4. Right-click column headers to add: Set-Cookie, Server, Content-Security-Policy
```

Security checks in Network tab:

```javascript
// In Console — list all XHR/Fetch endpoints observed
performance.getEntriesByType('resource')
  .filter(r => r.initiatorType === 'xmlhttprequest' || r.initiatorType === 'fetch')
  .map(r => r.name)

// Check for mixed content (HTTP resources on HTTPS page)
performance.getEntriesByType('resource')
  .filter(r => r.name.startsWith('http://'))
  .map(r => ({url: r.name, type: r.initiatorType}))
```

Inspect individual requests for:
- Authentication tokens in headers (Authorization, Cookie, X-API-Key)
- Sensitive data in query parameters (tokens, credentials in GET requests)
- Response headers: CORS, CSP, X-Frame-Options, HSTS
- Set-Cookie attributes: Secure, HttpOnly, SameSite, Domain, Path
- Hidden API endpoints not visible in the UI
- WebSocket handshake and message frames

### Phase 2 — Console for JavaScript Analysis

Use the Console for runtime JavaScript inspection and manipulation.

```javascript
// List all cookies and their attributes
document.cookie.split(';').forEach(c => console.log(c.trim()));

// Check for HttpOnly cookies (they won't appear in document.cookie)
// Compare Network tab Set-Cookie headers with document.cookie output

// Find all event listeners on a specific element
getEventListeners(document.querySelector('#login-form'));

// Monitor all XHR requests
(function() {
  const open = XMLHttpRequest.prototype.open;
  XMLHttpRequest.prototype.open = function(method, url) {
    console.log('XHR:', method, url);
    return open.apply(this, arguments);
  };
})();

// Monitor all fetch requests
(function() {
  const origFetch = window.fetch;
  window.fetch = function() {
    console.log('Fetch:', arguments[0], arguments[1]);
    return origFetch.apply(this, arguments);
  };
})();

// Search for sensitive data in JavaScript variables
// Look for tokens, keys, secrets in global scope
for (let key in window) {
  if (window.hasOwnProperty(key)) {
    const val = String(window[key]).toLowerCase();
    if (val.includes('token') || val.includes('key') || val.includes('secret')) {
      console.log(key, ':', window[key]);
    }
  }
}

// Check for DOM-based XSS sinks
// Search for dangerous assignments
console.log('innerHTML usage:', document.querySelectorAll('[innerHTML]'));

// Extract data from Angular/React state (if applicable)
// Angular: getAllAngularRootElements()[0].__ngContext__
// React: document.querySelector('[data-reactroot]')._reactRootContainer
```

### Phase 3 — Application Tab (Storage Inspection)

Examine client-side data storage for sensitive information.

**Chrome: F12 > Application tab**
**Firefox: F12 > Storage tab**

```javascript
// Enumerate localStorage
console.log('=== localStorage ===');
for (let i = 0; i < localStorage.length; i++) {
  const key = localStorage.key(i);
  console.log(key, ':', localStorage.getItem(key));
}

// Enumerate sessionStorage
console.log('=== sessionStorage ===');
for (let i = 0; i < sessionStorage.length; i++) {
  const key = sessionStorage.key(i);
  console.log(key, ':', sessionStorage.getItem(key));
}

// Check IndexedDB databases
indexedDB.databases().then(dbs => {
  dbs.forEach(db => console.log('IndexedDB:', db.name, 'v' + db.version));
});

// Read IndexedDB content
function readIndexedDB(dbName) {
  const request = indexedDB.open(dbName);
  request.onsuccess = function(event) {
    const db = event.target.result;
    const storeNames = Array.from(db.objectStoreNames);
    console.log('Stores:', storeNames);
    storeNames.forEach(name => {
      const tx = db.transaction(name, 'readonly');
      const store = tx.objectStore(name);
      store.getAll().onsuccess = function(e) {
        console.log(name, ':', e.target.result);
      };
    });
  };
}

// Check Cache Storage (Service Worker caches)
caches.keys().then(names => {
  names.forEach(name => {
    caches.open(name).then(cache => {
      cache.keys().then(requests => {
        requests.forEach(req => console.log('Cached:', name, req.url));
      });
    });
  });
});

// Inspect Service Workers
navigator.serviceWorker.getRegistrations().then(regs => {
  regs.forEach(reg => {
    console.log('SW scope:', reg.scope);
    console.log('SW script:', reg.active?.scriptURL);
  });
});
```

Look for sensitive data stored client-side:
- JWT tokens in localStorage/sessionStorage
- API keys or credentials
- User PII (email, name, address)
- Session identifiers
- Cached API responses containing sensitive data

### Phase 4 — Sources Tab for Debugging and Breakpoints

Use the Sources tab to analyze and manipulate JavaScript execution.

```
1. Navigate: Sources > Page > target domain > js files
2. Search across all sources: Ctrl+Shift+F (Chrome) or Ctrl+Shift+F (Firefox)
3. Set breakpoints by clicking line numbers
4. Use conditional breakpoints (right-click line number) for targeted analysis
```

Security-focused search patterns:

```
Search for:                          Indicates:
password                             Credential handling
secret                               Embedded secrets
api_key / apiKey / API_KEY           API key exposure
token                                Token handling logic
eval(                                Dynamic code execution
innerHTML                            Potential XSS sink
document.write                       Potential XSS sink
location.href / location.assign      Potential open redirect
postMessage                          Cross-origin messaging
addEventListener.*message            postMessage handlers
.origin                              Origin validation (or lack of)
fetch( / XMLHttpRequest              API endpoint discovery
btoa / atob                          Base64 encoding (obfuscation)
localStorage / sessionStorage        Sensitive data storage
```

Breakpoint strategies:

```
1. XHR/Fetch Breakpoints: Break on requests to specific URLs
   - Network tab > XHR Breakpoints > Add URL pattern

2. DOM Breakpoints: Break on DOM modifications
   - Elements tab > Right-click element > Break on > subtree modifications

3. Event Listener Breakpoints:
   - Sources > Event Listener Breakpoints > check relevant events
   - Focus on: submit, click, message, storage, hashchange

4. Conditional Breakpoints for security analysis:
   - Break when authorization header is set
   - Break when sensitive form data is submitted
```

### Phase 5 — Security Header and Response Analysis

Systematically check security headers using DevTools.

```javascript
// Fetch and analyze security headers for the current page
fetch(location.href).then(r => {
  const secHeaders = [
    'content-security-policy', 'x-frame-options', 'x-content-type-options',
    'strict-transport-security', 'referrer-policy', 'permissions-policy',
    'x-xss-protection', 'cross-origin-opener-policy',
    'cross-origin-embedder-policy', 'cross-origin-resource-policy'
  ];
  secHeaders.forEach(h => {
    const val = r.headers.get(h);
    console.log(`${h}: ${val || 'MISSING'}`);
  });
});

// Check Content-Security-Policy details
// In Console, CSP violations appear as errors automatically
// Trigger a test violation:
// var s = document.createElement('script');
// s.src = 'https://evil.example/test.js';
// document.head.appendChild(s);

// Check for CSP report-uri / report-to directives
fetch(location.href).then(r => {
  const csp = r.headers.get('content-security-policy');
  if (csp) {
    console.log('CSP directives:');
    csp.split(';').forEach(d => console.log('  ' + d.trim()));
  }
});
```

### Phase 6 — Performance Tab for Timing Analysis

Use performance features to identify timing-based vulnerabilities.

```javascript
// Measure login response time differences (username enumeration)
async function timingTest(username) {
  const start = performance.now();
  await fetch('/api/login', {
    method: 'POST',
    headers: {'Content-Type': 'application/json'},
    body: JSON.stringify({username: username, password: 'wrongpassword'})
  });
  const elapsed = performance.now() - start;
  console.log(`${username}: ${elapsed.toFixed(2)}ms`);
  return elapsed;
}

// Test multiple usernames for timing differences
const usernames = ['admin', 'root', 'nonexistent_user_xyz', 'test', 'user'];
for (const u of usernames) {
  await timingTest(u);
}

// Resource timing analysis for cross-origin information
performance.getEntriesByType('resource').forEach(entry => {
  if (entry.duration > 0 && entry.transferSize === 0) {
    console.log('Cached/CORS-blocked:', entry.name, entry.duration + 'ms');
  }
});

// Monitor long tasks that might indicate heavy server processing
const observer = new PerformanceObserver((list) => {
  list.getEntries().forEach(entry => {
    console.log('Long task:', entry.duration + 'ms', entry.name);
  });
});
observer.observe({entryTypes: ['longtask']});
```

### Phase 7 — Advanced Techniques and Automation

```javascript
// Override JavaScript functions to intercept security checks
// Example: bypass client-side validation
HTMLFormElement.prototype._submit = HTMLFormElement.prototype.submit;
HTMLFormElement.prototype.submit = function() {
  console.log('Form submit intercepted:', this.action);
  // Modify form data before submission
  this._submit();
};

// Monitor postMessage communications
window.addEventListener('message', function(event) {
  console.log('postMessage received:');
  console.log('  Origin:', event.origin);
  console.log('  Data:', event.data);
  console.log('  Source:', event.source);
}, true);

// Chrome DevTools Protocol — use via Snippets (Sources > Snippets)
// Save reusable security test scripts as snippets

// Copy all requests as cURL commands:
// Network tab > select request > right-click > Copy > Copy as cURL

// Export HAR file for analysis:
// Network tab > Export HAR (down-arrow icon)
// Then analyze with: cat export.har | jq '.log.entries[].request.url'
```

## Quick Reference

| DevTools Tab   | Security Use Case                        | Shortcut (Chrome)    |
|----------------|------------------------------------------|----------------------|
| Network        | API discovery, header analysis           | Ctrl+Shift+I > Net  |
| Console        | JS manipulation, cookie inspection       | Ctrl+Shift+J        |
| Application    | Storage audit, SW inspection             | Ctrl+Shift+I > App  |
| Sources        | JS debugging, breakpoints, search        | Ctrl+Shift+I > Src  |
| Elements       | DOM inspection, XSS verification         | Ctrl+Shift+C        |
| Performance    | Timing attacks, resource analysis        | Ctrl+Shift+I > Perf |
| Security       | Certificate, connection info (Chrome)    | Ctrl+Shift+I > Sec  |

## Constraints

- DevTools analysis is limited to client-side behavior visible in the browser
- HttpOnly cookies are not accessible via document.cookie by design
- Cross-origin restrictions limit what DevTools can inspect on third-party frames
- JavaScript breakpoints may miss obfuscated or dynamically loaded code
- Timing measurements in the browser are subject to noise; run multiple iterations
- Service Worker caches persist across sessions; check for stale sensitive data
- Some SPAs load all routes upfront — inspect the JavaScript bundle fully
- DevTools modifications do not persist across page reloads unless using Overrides
- Always use DevTools in combination with a proper web proxy for complete coverage
- Do not modify production data through the Console without explicit authorization
