---
name: client-side-storage-enumeration
description: >
  Enumerating localStorage, sessionStorage, IndexedDB, WebSQL, cookie stores, and
  service worker caches. Extracting tokens, PII, configuration data, and cached API
  responses. Use when enumerating client-side storage for sensitive data in web
  applications.
---

# Client-Side Storage Enumeration

## Purpose

Systematically discover and extract all data stored in client-side storage mechanisms
by the target web application. Modern web applications store authentication tokens,
personal data, configuration settings, cached API responses, and feature flags in
browser storage. This data can reveal session tokens, PII exposure, internal API
endpoints, role information, and other sensitive details that inform further testing.

## Prerequisites

- Authorized scope with target URLs confirmed
- Google Chrome or Chromium with DevTools
- Firefox with Developer Tools
- Puppeteer or Playwright (Node.js) for automated extraction
- Python 3.8+ with `selenium` or `playwright` for scripting
- Browser extension: EditThisCookie or Cookie Editor
- Burp Suite or OWASP ZAP for traffic interception
- Target application credentials for authenticated testing

## Core Workflow

### Phase 1 -- Cookie Store Enumeration

Capture and analyze all cookies set by the application across its pages.

```bash
# Capture all cookies from initial page load
curl -sI -c - https://TARGET/ | grep -i "set-cookie"

# Follow redirects and capture cookies at each hop
curl -sLI -c cookies.txt https://TARGET/ 2>&1 | grep -i "set-cookie"

# Capture cookies from login flow
curl -s -c cookies.txt -D - -X POST https://TARGET/login \
  -H "Content-Type: application/x-www-form-urlencoded" \
  -d "username=test&password=test" | grep -i "set-cookie"

# Display captured cookies with all attributes
cat cookies.txt

# Python comprehensive cookie analysis
python3 -c "
import requests

s = requests.Session()
# Visit multiple pages to collect all cookies
pages = ['/', '/login', '/dashboard', '/api/v1/', '/settings']
target = 'https://TARGET'

for page in pages:
    try:
        s.get(f'{target}{page}', timeout=10, allow_redirects=True)
    except:
        pass

print('=== ALL COOKIES ===')
for cookie in s.cookies:
    print(f'Name: {cookie.name}')
    print(f'  Value: {cookie.value}')
    print(f'  Domain: {cookie.domain}')
    print(f'  Path: {cookie.path}')
    print(f'  Secure: {cookie.secure}')
    print(f'  Expires: {cookie.expires}')
    
    # Check for sensitive patterns in cookie values
    val = cookie.value.lower()
    if any(p in cookie.name.lower() for p in ['session', 'token', 'auth', 'jwt', 'csrf']):
        print(f'  ** SECURITY-RELEVANT COOKIE **')
    if len(cookie.value) > 100:
        print(f'  ** LARGE VALUE - may contain encoded data **')
    print()
"
```

### Phase 2 -- localStorage Enumeration

Extract all localStorage data using browser automation.

```javascript
// Browser Console - Execute in DevTools Console (F12)
// Dump all localStorage entries
console.log('=== localStorage ===');
for (let i = 0; i < localStorage.length; i++) {
    const key = localStorage.key(i);
    const value = localStorage.getItem(key);
    console.log(`Key: ${key}`);
    console.log(`Value: ${value.substring(0, 200)}`);
    console.log(`Size: ${value.length} bytes`);
    
    // Try to parse as JSON
    try {
        const parsed = JSON.parse(value);
        console.log('Parsed JSON:', parsed);
    } catch(e) {}
    
    // Check for sensitive patterns
    const lowerVal = value.toLowerCase();
    if (lowerVal.includes('token') || lowerVal.includes('password') ||
        lowerVal.includes('secret') || lowerVal.includes('key') ||
        lowerVal.includes('bearer') || lowerVal.includes('eyJ')) {
        console.warn(`** SENSITIVE DATA DETECTED in key: ${key} **`);
    }
    console.log('---');
}
```

```python
# Automated extraction with Playwright
from playwright.sync_api import sync_playwright

with sync_playwright() as p:
    browser = p.chromium.launch(headless=True)
    context = browser.new_context()
    page = context.new_page()
    
    # Navigate and authenticate
    page.goto('https://TARGET/login')
    page.fill('#username', 'test')
    page.fill('#password', 'test')
    page.click('button[type="submit"]')
    page.wait_for_load_state('networkidle')
    
    # Visit multiple pages to populate storage
    for path in ['/', '/dashboard', '/settings', '/profile']:
        try:
            page.goto(f'https://TARGET{path}')
            page.wait_for_load_state('networkidle')
        except:
            pass
    
    # Extract localStorage
    storage = page.evaluate('''() => {
        const data = {};
        for (let i = 0; i < localStorage.length; i++) {
            const key = localStorage.key(i);
            data[key] = localStorage.getItem(key);
        }
        return data;
    }''')
    
    print('=== localStorage ===')
    for key, value in storage.items():
        print(f'Key: {key}')
        print(f'Value: {value[:200]}')
        print(f'Size: {len(value)} bytes')
        print()
    
    browser.close()
```

### Phase 3 -- sessionStorage Enumeration

Extract sessionStorage which persists only for the browser tab lifetime.

```javascript
// Browser Console - Execute in DevTools Console
console.log('=== sessionStorage ===');
for (let i = 0; i < sessionStorage.length; i++) {
    const key = sessionStorage.key(i);
    const value = sessionStorage.getItem(key);
    console.log(`Key: ${key}`);
    console.log(`Value: ${value.substring(0, 200)}`);
    console.log(`Size: ${value.length} bytes`);
    
    try {
        const parsed = JSON.parse(value);
        console.log('Parsed JSON:', parsed);
    } catch(e) {}
    console.log('---');
}
```

```python
# Playwright sessionStorage extraction
# (extends Phase 2 script)
session_storage = page.evaluate('''() => {
    const data = {};
    for (let i = 0; i < sessionStorage.length; i++) {
        const key = sessionStorage.key(i);
        data[key] = sessionStorage.getItem(key);
    }
    return data;
}''')

print('=== sessionStorage ===')
for key, value in session_storage.items():
    print(f'Key: {key}')
    print(f'Value: {value[:200]}')
    print()
```

### Phase 4 -- IndexedDB Enumeration

Extract data from IndexedDB databases which can store large structured data.

```javascript
// Browser Console - Enumerate all IndexedDB databases and their contents
async function enumerateIndexedDB() {
    const databases = await indexedDB.databases();
    console.log(`Found ${databases.length} IndexedDB databases`);
    
    for (const dbInfo of databases) {
        console.log(`\n=== Database: ${dbInfo.name} (v${dbInfo.version}) ===`);
        
        const db = await new Promise((resolve, reject) => {
            const req = indexedDB.open(dbInfo.name);
            req.onsuccess = () => resolve(req.result);
            req.onerror = () => reject(req.error);
        });
        
        const storeNames = Array.from(db.objectStoreNames);
        console.log(`Object stores: ${storeNames.join(', ')}`);
        
        for (const storeName of storeNames) {
            try {
                const tx = db.transaction(storeName, 'readonly');
                const store = tx.objectStore(storeName);
                const allRecords = await new Promise((resolve, reject) => {
                    const req = store.getAll();
                    req.onsuccess = () => resolve(req.result);
                    req.onerror = () => reject(req.error);
                });
                
                console.log(`\n  Store: ${storeName} (${allRecords.length} records)`);
                for (const record of allRecords.slice(0, 10)) {
                    console.log('  Record:', JSON.stringify(record).substring(0, 300));
                }
            } catch(e) {
                console.log(`  Store: ${storeName} - Error: ${e.message}`);
            }
        }
        db.close();
    }
}
enumerateIndexedDB();
```

### Phase 5 -- Service Worker Cache Enumeration

Inspect service worker caches for cached API responses containing sensitive data.

```javascript
// Browser Console - Enumerate service worker caches
async function enumerateCaches() {
    // Check for service worker registration
    const registrations = await navigator.serviceWorker.getRegistrations();
    console.log(`Service Workers: ${registrations.length}`);
    for (const reg of registrations) {
        console.log(`  Scope: ${reg.scope}`);
        console.log(`  Script: ${reg.active?.scriptURL}`);
    }
    
    // Enumerate cache storage
    const cacheNames = await caches.keys();
    console.log(`\nCache stores: ${cacheNames.length}`);
    
    for (const name of cacheNames) {
        const cache = await caches.open(name);
        const requests = await cache.keys();
        console.log(`\n=== Cache: ${name} (${requests.length} entries) ===`);
        
        for (const request of requests.slice(0, 20)) {
            const response = await cache.match(request);
            const body = await response.text();
            console.log(`  URL: ${request.url}`);
            console.log(`  Status: ${response.status}`);
            console.log(`  Content-Type: ${response.headers.get('content-type')}`);
            console.log(`  Body (first 200): ${body.substring(0, 200)}`);
            
            // Flag API responses with potential sensitive data
            if (request.url.includes('/api/') && body.length > 0) {
                console.warn(`  ** CACHED API RESPONSE **`);
            }
            console.log('  ---');
        }
    }
}
enumerateCaches();
```

### Phase 6 -- Sensitive Data Pattern Analysis

Scan all extracted storage data for sensitive information patterns.

```python
# Analyze extracted storage data for sensitive patterns
import re
import json
import base64

sensitive_patterns = {
    'JWT Token': r'eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}',
    'Email': r'[a-zA-Z0-9._%+-]+@[a-zA-Z0-9.-]+\.[a-zA-Z]{2,}',
    'Phone': r'\+?[1-9]\d{6,14}',
    'Credit Card': r'\b(?:4\d{12}(?:\d{3})?|5[1-5]\d{14}|3[47]\d{13})\b',
    'SSN': r'\b\d{3}-\d{2}-\d{4}\b',
    'API Key': r'(?:api[_-]?key|apikey)["\s:=]+["\']?([a-zA-Z0-9_-]{20,})',
    'AWS Key': r'AKIA[0-9A-Z]{16}',
    'Private Key': r'-----BEGIN (?:RSA )?PRIVATE KEY-----',
    'Password Field': r'(?:password|passwd|pwd)["\s:=]+["\']?([^\s"\']{3,})',
    'Bearer Token': r'Bearer\s+[A-Za-z0-9_-]{10,}',
    'Base64 Blob': r'[A-Za-z0-9+/]{50,}={0,2}',
    'Internal IP': r'(?:10|172\.(?:1[6-9]|2\d|3[01])|192\.168)\.\d{1,3}\.\d{1,3}',
    'Internal URL': r'https?://(?:localhost|127\.0\.0\.1|internal|intranet|corp)',
}

# Replace with actual extracted storage data
storage_data = {
    'localStorage': {},   # Fill with Phase 2 results
    'sessionStorage': {}, # Fill with Phase 3 results
    'cookies': {},        # Fill with Phase 1 results
}

for store_type, data in storage_data.items():
    print(f'\n=== {store_type} Analysis ===')
    for key, value in data.items():
        value_str = str(value)
        for pattern_name, pattern in sensitive_patterns.items():
            matches = re.findall(pattern, value_str)
            if matches:
                print(f'  [{pattern_name}] in key "{key}": {matches[0][:50]}...')
```

### Phase 7 -- Cross-Origin Storage Leakage Assessment

Test whether storage data is accessible or leakable across origins.

```javascript
// Check for postMessage handlers that might leak storage data
// Browser Console
(function() {
    const originalAddEventListener = window.addEventListener;
    window.addEventListener = function(type, listener, options) {
        if (type === 'message') {
            console.warn('postMessage listener registered:', listener.toString().substring(0, 200));
        }
        return originalAddEventListener.call(this, type, listener, options);
    };
    
    // Test sending a message to see if storage data is returned
    window.postMessage({type: 'getStorage'}, '*');
    window.postMessage({action: 'getData'}, '*');
    window.postMessage('getToken', '*');
})();

// Check for storage event listeners (cross-tab communication)
window.addEventListener('storage', function(e) {
    console.log('Storage event:', e.key, e.newValue);
});
```

```bash
# Check for CORS misconfigurations that could enable storage theft via XSS
curl -sI -H "Origin: https://evil.com" https://TARGET/ | grep -i "access-control"

# Check if any API endpoints return storage-related data
curl -s -H "Authorization: Bearer TOKEN" https://TARGET/api/v1/me | python3 -c "
import sys, json
try:
    data = json.load(sys.stdin)
    print(json.dumps(data, indent=2))
except:
    print(sys.stdin.read()[:500])
"
```

## Quick Reference

| Task | Command/Action |
|------|---------------|
| List all cookies | `document.cookie` in console or `curl -sI -c - TARGET/` |
| Dump localStorage | `JSON.stringify(localStorage)` in console |
| Dump sessionStorage | `JSON.stringify(sessionStorage)` in console |
| List IndexedDB databases | `indexedDB.databases()` in console |
| Service Worker caches | `caches.keys()` in console |
| DevTools Storage panel | Chrome F12 > Application > Storage |
| Clear all storage | Chrome F12 > Application > Clear Storage |
| Cookie attributes | `curl -sI TARGET/ \| grep -i set-cookie` |

## Constraints

- Only enumerate storage on authorized target domains
- Do not modify or delete client-side storage data during enumeration
- Handle extracted PII and tokens according to data handling policies
- Document all storage keys and their sensitivity classification
- Use browser automation in headless mode for consistent results
- Test both authenticated and unauthenticated storage states
- Record the page/action that populated each storage entry
- Extracted credentials or tokens must be reported immediately and not reused outside scope
