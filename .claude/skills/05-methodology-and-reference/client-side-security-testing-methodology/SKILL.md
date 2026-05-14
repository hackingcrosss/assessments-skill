---
name: client-side-security-testing-methodology
description: >
  Client-side security testing: DOM manipulation, postMessage handler review,
  service worker security, Web Storage analysis, Content Security Policy,
  subresource integrity, browser extension interaction. Use when testing
  client-side security of web applications.
---

# Client-Side Security Testing Methodology

## Purpose

Provide a structured methodology for testing client-side security in web
applications. Modern web applications execute significant logic in the
browser, creating attack surfaces beyond traditional server-side
vulnerabilities. This skill covers DOM-based attacks, cross-window
communication, client-side storage, service workers, and JavaScript
framework-specific security issues.

## Prerequisites

- Chrome and Firefox with developer tools
- Browser extensions: DOM Invader (Burp), Retire.js
- Burp Suite or Caido configured for traffic interception
- Node.js for JavaScript analysis tools
- Source map deobfuscation tools
- Written authorization for the target application
- Understanding of JavaScript, DOM APIs, and modern web frameworks

## Core Workflow

### Phase 1 — JavaScript Source Analysis

Analyze client-side JavaScript for security-relevant code.

```bash
# Download all JavaScript files
curl -s https://target.example/ | grep -oP 'src="([^"]*\.js)"' | \
  sed 's/src="//' | sed 's/"//' | while read js; do
  # Handle relative and absolute URLs
  if [[ "$js" == http* ]]; then
    curl -s "$js" -o "$(basename $js)"
  else
    curl -s "https://target.example$js" -o "$(basename $js)"
  fi
done

# Check for source maps (reveal original source code)
curl -s https://target.example/static/js/main.js | tail -1
# Look for: //# sourceMappingURL=main.js.map

# Download source maps if available
curl -s https://target.example/static/js/main.js.map | \
  python3 -c "import json,sys; data=json.load(sys.stdin); print('\n'.join(data.get('sources',[])))"

# Search JavaScript for sensitive patterns
for js_file in *.js; do
  echo "=== $js_file ==="
  grep -oP '(api[_-]?key|apiKey|secret|token|password|auth|AWS_|REACT_APP_)["\s:=]+["\s]*[A-Za-z0-9_\-]{8,}' "$js_file" 2>/dev/null
done

# Search for DOM XSS sinks
for js_file in *.js; do
  grep -n 'innerHTML\|outerHTML\|document\.write\|eval\(\|Function\(\|setTimeout\s*(\s*["\x27]\|setInterval\s*(\s*["\x27]\|\.html\(\|location\.\(href\|assign\|replace\)\|insertAdjacentHTML' "$js_file" 2>/dev/null | \
  while read match; do
    echo "[$js_file] $match"
  done
done

# Search for DOM XSS sources
for js_file in *.js; do
  grep -n 'location\.\(hash\|search\|href\|pathname\)\|document\.URL\|document\.referrer\|document\.cookie\|window\.name\|location\.search\|URLSearchParams\|\.getParameter\|\.getAttribute' "$js_file" 2>/dev/null | \
  while read match; do
    echo "[$js_file] $match"
  done
done
```

### Phase 2 — DOM-Based Vulnerability Testing

Test for DOM-based XSS, open redirect, and other client-side injection.

```javascript
// === DOM XSS Testing ===
// Test URL fragment-based XSS
// Navigate to: https://target.example/page#<img src=x onerror=alert(1)>

// Test URL parameter-based DOM XSS
// https://target.example/page?param=<script>alert(1)</script>
// https://target.example/page?callback=javascript:alert(1)

// Test location.hash sinks
// https://target.example/page#javascript:alert(1)
// https://target.example/page#"><img src=x onerror=alert(1)>

// Monitor DOM mutations for XSS detection
const observer = new MutationObserver((mutations) => {
  mutations.forEach((mutation) => {
    mutation.addedNodes.forEach((node) => {
      if (node.nodeName === 'SCRIPT' || 
          (node.innerHTML && node.innerHTML.includes('alert'))) {
        console.log('DOM XSS detected:', node);
      }
    });
  });
});
observer.observe(document.body, {childList: true, subtree: true});

// === DOM Clobbering ===
// Test if form elements can override JavaScript properties
// <form id="x"><input name="y" value="attacker-controlled"></form>
// If code accesses x.y, it gets the form element instead of expected value

// === Prototype Pollution ===
// Test query parameter parsing for prototype pollution
// https://target.example/page?__proto__[polluted]=true
// https://target.example/page?constructor[prototype][polluted]=true
// Verify in console: ({}).polluted === true

// === Client-Side Template Injection ===
// Angular: {{constructor.constructor('alert(1)')()}}
// Vue: {{_c.constructor('alert(1)')()}}
// React (dangerouslySetInnerHTML): check for user input in render
```

```bash
# Automated DOM XSS testing with various sources
PAYLOADS=(
  "#<img src=x onerror=alert(1)>"
  "?q=<script>alert(1)</script>"
  "#javascript:alert(1)"
  "?redirect=javascript:alert(1)"
  "?callback=alert"
  "?__proto__[test]=polluted"
  "#{{constructor.constructor('alert(1)')()}}"
)

for payload in "${PAYLOADS[@]}"; do
  echo "Test: https://target.example/page${payload}"
done
# Execute each in a browser to check for DOM execution
```

### Phase 3 — postMessage Security Testing

Analyze cross-window communication for vulnerabilities.

```javascript
// === Enumerate postMessage Handlers ===
// Monitor all incoming messages
window.addEventListener('message', function(e) {
  console.log('postMessage received:');
  console.log('  Origin:', e.origin);
  console.log('  Data:', JSON.stringify(e.data));
  console.log('  Source:', e.source);
}, true);

// === Test for Missing Origin Validation ===
// Search JavaScript for event.origin checks
// Vulnerable patterns:
// window.addEventListener('message', function(event) {
//   doSomething(event.data);  // No origin check!
// });
//
// Secure pattern:
// if (event.origin !== 'https://trusted.example') return;

// === Exploit Missing Origin Check ===
// Create attacker page that sends malicious postMessage:
// <script>
//   var target = window.open('https://target.example/page');
//   // Or if using iframe:
//   // var target = document.getElementById('target-frame').contentWindow;
//   setTimeout(function() {
//     target.postMessage({
//       action: 'updateProfile',
//       data: {email: 'attacker@evil.example'}
//     }, '*');
//   }, 2000);
// </script>

// === Test for Insecure Data Handling ===
// If message handler uses innerHTML, eval, or similar sinks:
// attacker sends: {html: '<img src=x onerror=alert(document.domain)>'}
// If handler does: element.innerHTML = event.data.html — XSS

// === Test Wildcard Target Origin ===
// Search for: postMessage(data, '*')
// This sends data to any origin that opens the window
// Attacker can read the message by opening target in iframe
```

```bash
# Find postMessage usage in JavaScript files
for js_file in *.js; do
  echo "=== $js_file ==="
  grep -n "postMessage\|addEventListener.*message\|onmessage" "$js_file" 2>/dev/null
done

# Check for origin validation
grep -n "event\.origin\|e\.origin\|message\.origin" *.js 2>/dev/null
```

### Phase 4 — Client-Side Storage Analysis

Test localStorage, sessionStorage, IndexedDB, and cookies for sensitive data.

```javascript
// === localStorage Audit ===
console.log('=== localStorage ===');
for (let i = 0; i < localStorage.length; i++) {
  const key = localStorage.key(i);
  const value = localStorage.getItem(key);
  const sensitive = /token|key|secret|password|auth|session|jwt|credential/i.test(key + value);
  console.log(`${sensitive ? '[SENSITIVE]' : '[OK]'} ${key}: ${value.substring(0, 100)}`);
}

// === sessionStorage Audit ===
console.log('=== sessionStorage ===');
for (let i = 0; i < sessionStorage.length; i++) {
  const key = sessionStorage.key(i);
  const value = sessionStorage.getItem(key);
  const sensitive = /token|key|secret|password|auth|session|jwt|credential/i.test(key + value);
  console.log(`${sensitive ? '[SENSITIVE]' : '[OK]'} ${key}: ${value.substring(0, 100)}`);
}

// === IndexedDB Audit ===
indexedDB.databases().then(dbs => {
  dbs.forEach(db => {
    const request = indexedDB.open(db.name);
    request.onsuccess = function(event) {
      const database = event.target.result;
      const stores = Array.from(database.objectStoreNames);
      console.log(`IndexedDB: ${db.name}, stores: ${stores.join(', ')}`);
      stores.forEach(storeName => {
        const tx = database.transaction(storeName, 'readonly');
        const store = tx.objectStore(storeName);
        store.count().onsuccess = function(e) {
          console.log(`  ${storeName}: ${e.target.result} records`);
        };
      });
    };
  });
});

// === Cache Storage Audit ===
caches.keys().then(names => {
  names.forEach(name => {
    caches.open(name).then(cache => {
      cache.keys().then(requests => {
        console.log(`Cache: ${name} (${requests.length} entries)`);
        requests.forEach(req => {
          if (/api|auth|user|account/i.test(req.url)) {
            console.log(`  [CHECK] ${req.url}`);
            cache.match(req).then(resp => {
              resp.text().then(body => {
                if (/token|password|secret/i.test(body)) {
                  console.log(`    [SENSITIVE DATA IN CACHE]`);
                }
              });
            });
          }
        });
      });
    });
  });
});

// Security Issues to Check:
// 1. JWT tokens in localStorage (accessible via XSS)
// 2. API keys stored client-side
// 3. User PII in storage (email, SSN, credit card)
// 4. Cached API responses with sensitive data
// 5. OAuth tokens in storage
// 6. Data persisting after logout
```

### Phase 5 — Service Worker Security

Analyze service workers for security implications.

```javascript
// === Enumerate Registered Service Workers ===
navigator.serviceWorker.getRegistrations().then(regs => {
  regs.forEach(reg => {
    console.log('Service Worker:');
    console.log('  Scope:', reg.scope);
    console.log('  Script:', reg.active?.scriptURL);
    console.log('  State:', reg.active?.state);
  });
});

// === Fetch Service Worker Script for Analysis ===
// The service worker script URL is typically visible in DevTools
// Application > Service Workers

// Security concerns in service workers:
// 1. Caching sensitive responses (API responses with tokens/PII)
// 2. Intercepting and modifying requests (man-in-the-browser)
// 3. Push notification abuse
// 4. Background sync data exposure
// 5. Persistent service worker after user logs out

// === Check if Service Worker Caches Sensitive Data ===
// In Service Worker console (DevTools > Application > Service Workers > inspect)
caches.keys().then(names => {
  names.forEach(name => {
    caches.open(name).then(cache => {
      cache.keys().then(requests => {
        requests.forEach(req => console.log(name + ': ' + req.url));
      });
    });
  });
});

// === Test Service Worker Scope ===
// Service worker scope determines which URLs it controls
// If scope is too broad, it may intercept unintended requests
// Check: can attacker register SW for a broader scope via XSS?

// === Check for Stale Service Worker ===
// After logout, verify service worker doesn't serve cached authenticated content
// 1. Login and browse (service worker caches responses)
// 2. Logout
// 3. Go offline (DevTools > Network > Offline)
// 4. Navigate to previously cached authenticated pages
// 5. If content is served, sensitive data persists in cache
```

```bash
# Download and analyze service worker script
SW_URL=$(curl -s https://target.example/ | grep -oP "serviceWorker\.register\(['\"]([^'\"]+)" | \
  sed "s/serviceWorker.register(['\"]//")
curl -s "https://target.example$SW_URL" > service-worker.js
grep -n "cache\|fetch\|push\|sync\|importScripts" service-worker.js
```

### Phase 6 — Subresource Integrity and Dependency Security

Test third-party resource loading and integrity verification.

```bash
# Check for SRI on third-party scripts
curl -s https://target.example/ | grep -oP '<script[^>]*src="https?://[^"]*"[^>]*>' | \
  while read tag; do
    HAS_SRI=$(echo "$tag" | grep -c "integrity=")
    SRC=$(echo "$tag" | grep -oP 'src="([^"]*)"' | sed 's/src="//' | sed 's/"//')
    if [ "$HAS_SRI" -eq 0 ]; then
      echo "[NO SRI] $SRC"
    else
      echo "[HAS SRI] $SRC"
    fi
  done

# Check for outdated JavaScript libraries
curl -s https://target.example/ | grep -oP 'src="[^"]*"' | sed 's/src="//' | sed 's/"//' | \
  while read src; do
    if echo "$src" | grep -qiE "jquery|angular|react|vue|bootstrap|lodash"; then
      echo "Library found: $src"
      # Check version number in URL
      echo "$src" | grep -oP '\d+\.\d+\.\d+'
    fi
  done

# Use Retire.js for known vulnerability detection
# Install: npm install -g retire
retire --js --path . 2>/dev/null

# Check for external script loading without integrity
curl -s https://target.example/ | grep -oP '<link[^>]*href="https?://[^"]*"[^>]*>' | \
  grep -v "integrity=" | head -20

# Verify SRI hash is correct
EXPECTED_HASH=$(curl -s https://target.example/ | grep -oP 'integrity="sha384-([^"]*)"' | head -1 | \
  sed 's/integrity="//' | sed 's/"//')
SCRIPT_URL=$(curl -s https://target.example/ | grep -oP 'src="(https://cdn[^"]*)"' | head -1 | \
  sed 's/src="//' | sed 's/"//')
ACTUAL_HASH=$(curl -s "$SCRIPT_URL" | openssl dgst -sha384 -binary | base64)
echo "Expected: $EXPECTED_HASH"
echo "Actual:   sha384-$ACTUAL_HASH"
```

### Phase 7 — Framework-Specific Security Testing

Test for framework-specific client-side vulnerabilities.

```javascript
// === React Security Testing ===
// Check for dangerouslySetInnerHTML usage
// Search in source/source maps for: dangerouslySetInnerHTML
// Check if user input reaches dangerouslySetInnerHTML

// Test for server-side rendering XSS (Next.js)
// SSR can introduce XSS if user input is rendered without escaping
// Check getServerSideProps and getStaticProps for user input handling

// === Angular Security Testing ===
// Angular sanitizes by default, but bypasses exist:
// DomSanitizer.bypassSecurityTrustHtml()
// DomSanitizer.bypassSecurityTrustUrl()
// Search source for "bypassSecurityTrust"

// Test Angular template injection:
// {{constructor.constructor('alert(1)')()}}
// Input into fields that might be rendered in Angular templates

// === Vue Security Testing ===
// Check for v-html directive (renders raw HTML)
// <div v-html="userInput"></div> — vulnerable to XSS
// Search source for: v-html

// Check for template compilation with user input
// Vue.compile() or new Vue({template: userInput})

// === jQuery Security Testing ===
// Check for .html() with user input
// $(selector).html(userInput) — XSS
// $('<img src=x onerror=alert(1)>') — XSS via jQuery constructor
// $.ajax with user-controlled URL — SSRF/redirect
```

```bash
# Detect frameworks and versions
curl -s https://target.example/ | grep -oP '(react|angular|vue|jquery|next|nuxt)\S*\.js' | head -10

# Search for dangerous patterns in downloaded JS
echo "=== Dangerous Patterns ==="
grep -rn "dangerouslySetInnerHTML\|bypassSecurityTrust\|v-html\|\.html(\|eval(\|Function(" *.js 2>/dev/null | head -30

# Check for debug mode indicators
curl -s https://target.example/ | grep -iE "react-devtools\|__REACT\|ng\.probe\|__VUE__\|debug\s*[:=]\s*true"
```

## Quick Reference

| Test Area            | Key Tool/Technique                  | Vulnerability Type         |
|----------------------|-------------------------------------|----------------------------|
| DOM XSS              | Browser Console, DOM Invader        | Cross-Site Scripting       |
| postMessage          | Message monitoring, origin check    | Cross-origin data access   |
| localStorage         | Storage Inspector, Console          | Sensitive data exposure    |
| Service Workers      | Application tab, SW console         | Cache data leakage         |
| SRI                  | Source inspection, hash verify      | Supply chain attack        |
| Prototype Pollution  | URL parameter fuzzing               | Property injection         |
| DOM Clobbering       | HTML injection with form/id         | JavaScript logic bypass    |
| Framework-Specific   | Source analysis per framework       | Template injection, XSS    |

## Recommended Tools

| Tool | Purpose | Install |
|------|---------|---------|
| **dalfox** | XSS parameter analysis and scanning | `go install github.com/hahwul/dalfox/v2@latest` |
| **XSStrike** | Advanced XSS detection with fuzzing | `git clone https://github.com/s0md3v/XSStrike` |
| **domdig** | DOM XSS scanner for SPAs | `npm install -g domdig` |
| **Corsy** | CORS misconfiguration scanner | `git clone https://github.com/s0md3v/Corsy` |
| **LinkFinder** | Find endpoints in JavaScript files | `pip3 install LinkFinder` |
| **jsluice** | Extract URLs and secrets from JS | `go install github.com/BishopFox/jsluice/cmd/jsluice@latest` |
| **retire.js** | Vulnerable JavaScript library scanner | `npm install -g retire` |
| **Burp DOM Invader** | DOM-based XSS testing | Burp Suite built-in |

> See `/skills/00-tools-reference/SKILL.md` for full tool documentation.

## Constraints

- Client-side testing requires browser-based interaction; cURL is insufficient for DOM tests
- Source map availability varies; obfuscated code requires more analysis effort
- Service worker testing requires HTTPS (except localhost)
- IndexedDB analysis may reveal large data sets; focus on sensitive patterns
- Prototype pollution impact depends on how the polluted property is used downstream
- Framework-specific tests require knowledge of the specific framework version
- DOM XSS through complex JavaScript requires careful source-to-sink tracing
- Client-side findings are often dismissed as low severity; demonstrate real impact
- Browser extensions can interfere with testing; use a clean browser profile
- Always test in multiple browsers as client-side behavior may differ
