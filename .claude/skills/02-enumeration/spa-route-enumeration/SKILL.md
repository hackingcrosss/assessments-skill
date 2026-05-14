---
name: spa-route-enumeration
description: >
  Client-side route discovery in React Router, Angular Router, and Vue Router SPAs,
  webpack chunk analysis, lazy-loaded route extraction, hash vs history mode detection,
  and protected route identification. Use when enumerating client-side routes in
  single-page web applications.
---

# SPA Route Enumeration

## Purpose

Discover all client-side routes defined in single-page applications built with React,
Angular, Vue, or similar frameworks. SPA routes are defined entirely in JavaScript and
are invisible to traditional directory brute-forcing tools. These routes reveal admin
panels, hidden features, debug pages, and protected functionality. Webpack chunk analysis
exposes lazy-loaded routes that only appear when specific conditions are met.

## Prerequisites

- Authorized scope with target SPA URL confirmed
- Google Chrome or Chromium with DevTools
- Node.js 16+ for JavaScript analysis
- Python 3.8+ with `requests` and `beautifulsoup4`
- Source map explorer or similar tool
- Webpack bundle analyzer concepts
- curl and jq for API inspection
- Burp Suite or browser DevTools Network tab
- linkfinder or JSLuice for JavaScript endpoint extraction

## Core Workflow

### Phase 1 -- Framework and Routing Mode Detection

Identify the SPA framework and routing configuration.

```bash
# Detect framework from HTML and JavaScript
curl -s https://TARGET/ | grep -oiE "(react|angular|vue|svelte|ember|next|nuxt|gatsby)"

# Check for framework-specific markers
python3 -c "
import requests, re

target = 'https://TARGET'
r = requests.get(target, timeout=10)
html = r.text

indicators = {
    'React': ['_reactRootContainer', '__NEXT_DATA__', 'react-root', 'data-reactroot'],
    'Angular': ['ng-app', 'ng-version', '<app-root>', 'angular.min.js'],
    'Vue': ['__vue__', 'data-v-', 'Vue.js', '__VUE__', '__NUXT__'],
    'Svelte': ['__svelte', 'svelte-', 'SvelteKit'],
    'Ember': ['ember-application', 'ember-view', 'EmberENV'],
}

for framework, markers in indicators.items():
    found = [m for m in markers if m in html]
    if found:
        print(f'{framework}: {found}')

# Detect routing mode
if '#/' in html or '#!' in html:
    print('Routing: Hash mode detected')
elif 'pushState' in html or 'popstate' in html or 'history' in html:
    print('Routing: History mode detected')
"

# Check for hash vs history mode routing
curl -s https://TARGET/ | grep -oE "(#/[a-zA-Z0-9/_-]+|history\.pushState|window\.location\.hash)"

# Test 404 handling (SPA usually returns index.html for all routes)
curl -sI https://TARGET/nonexistent-page-test-12345
curl -sI https://TARGET/admin/test
# If both return 200, it's history-mode SPA
```

### Phase 2 -- JavaScript Bundle Discovery and Download

Find and download all JavaScript bundles containing route definitions.

```bash
# Extract JavaScript file URLs from HTML
python3 -c "
import requests, re
from urllib.parse import urljoin

target = 'https://TARGET'
r = requests.get(target, timeout=10)

# Find all JS files
js_urls = set()
# Script src attributes
for match in re.findall(r'<script[^>]*src=[\"']([^\"']+\.js[^\"']*)[\"']', r.text):
    js_urls.add(urljoin(target, match))
# Dynamic imports in inline scripts
for match in re.findall(r'[\"']([^\"']*\.js(?:\?[^\"']*)?)[\"']', r.text):
    if match.endswith('.js') or '.js?' in match:
        js_urls.add(urljoin(target, match))

print(f'Found {len(js_urls)} JavaScript files:')
for url in sorted(js_urls):
    print(f'  {url}')
"

# Download all JS bundles
mkdir -p /tmp/spa-bundles
python3 -c "
import requests, re, os
from urllib.parse import urljoin

target = 'https://TARGET'
r = requests.get(target, timeout=10)
js_urls = set()
for match in re.findall(r'src=[\"']([^\"']+\.js[^\"']*)[\"']', r.text):
    js_urls.add(urljoin(target, match))

for url in js_urls:
    try:
        jr = requests.get(url, timeout=30)
        fname = url.split('/')[-1].split('?')[0]
        with open(f'/tmp/spa-bundles/{fname}', 'w') as f:
            f.write(jr.text)
        print(f'Downloaded: {fname} ({len(jr.text)} bytes)')
    except Exception as e:
        print(f'Failed: {url} ({e})')
"

# Check for source maps
for f in /tmp/spa-bundles/*.js; do
  map_url=$(grep -oE "//# sourceMappingURL=\S+" "$f" | sed 's|//# sourceMappingURL=||')
  if [ -n "$map_url" ]; then
    echo "Source map found: $f -> $map_url"
  fi
done
```

### Phase 3 -- Route Extraction from JavaScript Bundles

Parse JavaScript to extract route definitions.

```bash
python3 -c "
import re, os, json

bundle_dir = '/tmp/spa-bundles'
all_routes = set()

for fname in os.listdir(bundle_dir):
    filepath = os.path.join(bundle_dir, fname)
    with open(filepath, 'r') as f:
        content = f.read()
    
    # React Router patterns
    # <Route path='/...' />
    routes = re.findall(r'path\s*[:=]\s*[\"\'](/[a-zA-Z0-9/_:*-]+)[\"\']\s*', content)
    all_routes.update(routes)
    
    # React Router v6: { path: '...' }
    routes = re.findall(r'path\s*:\s*[\"\'](/[a-zA-Z0-9/_:*-]+)[\"\']', content)
    all_routes.update(routes)
    
    # Angular Router: { path: '...' }
    routes = re.findall(r'path\s*:\s*[\"\']([a-zA-Z0-9/_:*-]+)[\"\']', content)
    all_routes.update(['/' + r if not r.startswith('/') else r for r in routes])
    
    # Vue Router: { path: '...' }
    routes = re.findall(r'path\s*:\s*[\"\']([/a-zA-Z0-9_:*-]+)[\"\']', content)
    all_routes.update(routes)
    
    # Next.js / file-based routing patterns
    routes = re.findall(r'[\"\']/((?:api|pages|app)/[a-zA-Z0-9/_-]+)[\"\']', content)
    all_routes.update(['/' + r for r in routes])
    
    # Generic URL patterns
    routes = re.findall(r'[\"\']/((?:admin|dashboard|settings|profile|users|account|api|auth|login|register|forgot|reset|upload|export|import|reports|analytics|billing|help|docs|debug|internal|management|config|system)[/a-zA-Z0-9_-]*)[\"\']', content)
    all_routes.update(['/' + r for r in routes])

print(f'=== Discovered Routes ({len(all_routes)}) ===')
for route in sorted(all_routes):
    # Flag interesting routes
    flags = []
    if any(kw in route.lower() for kw in ['admin', 'debug', 'internal', 'config', 'system']):
        flags.append('ADMIN/DEBUG')
    if any(kw in route.lower() for kw in ['upload', 'export', 'import']):
        flags.append('FILE-OP')
    if ':' in route or '*' in route:
        flags.append('DYNAMIC')
    flag_str = f' [{\" | \".join(flags)}]' if flags else ''
    print(f'  {route}{flag_str}')
"
```

### Phase 4 -- Webpack Chunk Analysis for Lazy-Loaded Routes

Discover routes hidden in dynamically loaded webpack chunks.

```bash
python3 -c "
import re, os, requests
from urllib.parse import urljoin

target = 'https://TARGET'
bundle_dir = '/tmp/spa-bundles'

# Find webpack chunk loading patterns
chunk_urls = set()

for fname in os.listdir(bundle_dir):
    filepath = os.path.join(bundle_dir, fname)
    with open(filepath, 'r') as f:
        content = f.read()
    
    # Webpack jsonp chunk loading
    chunks = re.findall(r'[\"\'](/static/js/\d+\.[a-f0-9]+\.chunk\.js)[\"\']', content)
    chunk_urls.update(chunks)
    
    # Webpack 5 patterns
    chunks = re.findall(r'[\"\']((?:static|assets|chunks|js)/[a-zA-Z0-9._-]+\.js)[\"\']', content)
    chunk_urls.update(chunks)
    
    # Dynamic import patterns
    chunks = re.findall(r'import\([\"\'](\.?/[^\"\']+)[\"\']', content)
    chunk_urls.update(chunks)
    
    # Chunk map / manifest
    chunk_map = re.findall(r'\{(\d+:\s*[\"\']\w+[\"\']\s*(?:,\s*\d+:\s*[\"\']\w+[\"\']\s*)*)\}', content)

print(f'Found {len(chunk_urls)} webpack chunks')

# Download and analyze chunks
for chunk in sorted(chunk_urls):
    url = urljoin(target, chunk)
    try:
        r = requests.get(url, timeout=10)
        if r.status_code == 200:
            # Extract routes from chunk
            routes = re.findall(r'path\s*[:=]\s*[\"\'](/[a-zA-Z0-9/_:*-]+)[\"\']', r.text)
            if routes:
                print(f'\n{chunk}:')
                for route in routes:
                    print(f'  Route: {route}')
    except:
        pass
"

# Alternative: use linkfinder for comprehensive endpoint extraction
# linkfinder -i https://TARGET/ -o cli

# JSLuice for more accurate JS parsing
# echo "https://TARGET/" | jsluice urls
```

### Phase 5 -- Protected Route Detection

Identify routes that require authentication or specific roles.

```bash
python3 -c "
import re, os

bundle_dir = '/tmp/spa-bundles'

# Patterns indicating protected routes
auth_patterns = [
    (r'isAuthenticated|isLoggedIn|requireAuth|authRequired|PrivateRoute|ProtectedRoute|AuthGuard|canActivate', 'Auth Required'),
    (r'role\s*[=:]\s*[\"\'](admin|superadmin|manager|editor)', 'Role Required'),
    (r'permission\s*[=:]\s*[\"\'](\w+)', 'Permission Required'),
    (r'redirect.*login|navigate.*login|router\.push.*login', 'Redirects to Login'),
    (r'403|forbidden|unauthorized|not.?authorized', 'Access Denied Handling'),
]

for fname in os.listdir(bundle_dir):
    filepath = os.path.join(bundle_dir, fname)
    with open(filepath, 'r') as f:
        content = f.read()
    
    for pattern, label in auth_patterns:
        matches = re.finditer(pattern, content, re.IGNORECASE)
        for match in matches:
            # Get surrounding context
            start = max(0, match.start() - 100)
            end = min(len(content), match.end() + 100)
            context = content[start:end].replace('\n', ' ')
            
            # Try to find associated route path
            route_match = re.search(r'path\s*[:=]\s*[\"\']([/a-zA-Z0-9_:*-]+)[\"\']', content[max(0,match.start()-500):match.end()+500])
            route = route_match.group(1) if route_match else 'Unknown'
            
            print(f'[{label}] Route: {route}')
            print(f'  Context: ...{context}...')
            print()
"

# Test protected routes by accessing them without authentication
python3 -c "
import requests

target = 'https://TARGET'
routes = ['/admin', '/dashboard', '/settings', '/users', '/management',
          '/internal', '/debug', '/config', '/system', '/reports']

for route in routes:
    # Test without auth
    r_noauth = requests.get(f'{target}{route}', timeout=10, allow_redirects=False)
    print(f'{route}: HTTP {r_noauth.status_code} | Redirect: {r_noauth.headers.get(\"Location\", \"none\")} | Len: {len(r_noauth.content)}')
"
```

### Phase 6 -- API Endpoint Extraction from Routes

Extract API calls associated with each route for backend mapping.

```bash
python3 -c "
import re, os

bundle_dir = '/tmp/spa-bundles'
api_endpoints = set()

for fname in os.listdir(bundle_dir):
    filepath = os.path.join(bundle_dir, fname)
    with open(filepath, 'r') as f:
        content = f.read()
    
    # Fetch/axios API calls
    apis = re.findall(r'(?:fetch|axios|http|api)\s*[.(]\s*[\`\"\']((?:https?://[^\"\']+|/api/[^\"\'`]+))[\`\"\']', content)
    api_endpoints.update(apis)
    
    # Template literal API URLs
    apis = re.findall(r'[\`]([^`]*(?:/api/|/v[0-9]+/)[^`]*)[\`]', content)
    api_endpoints.update(apis)
    
    # GraphQL operations
    gql = re.findall(r'(?:query|mutation)\s+(\w+)', content)
    if gql:
        for op in gql:
            api_endpoints.add(f'GraphQL:{op}')

print(f'=== API Endpoints ({len(api_endpoints)}) ===')
for ep in sorted(api_endpoints):
    print(f'  {ep}')
"
```

### Phase 7 -- Route Validation and Accessibility Testing

Verify discovered routes and test accessibility.

```bash
python3 -c "
import requests

target = 'https://TARGET'

# All discovered routes from previous phases
discovered_routes = [
    # Replace with actual discovered routes
    '/', '/login', '/register', '/dashboard', '/admin',
    '/settings', '/profile', '/users', '/reports',
]

print(f'{'Route':40s} | {'No Auth':10s} | {'With Auth':10s} | {'Notes':20s}')
print('-' * 90)

auth_headers = {'Authorization': 'Bearer TOKEN_HERE'}

for route in discovered_routes:
    url = f'{target}{route}'
    
    # Test without authentication
    try:
        r1 = requests.get(url, timeout=10, allow_redirects=False)
        noauth = f'{r1.status_code} ({len(r1.content)})'
    except:
        noauth = 'ERROR'
    
    # Test with authentication
    try:
        r2 = requests.get(url, headers=auth_headers, timeout=10, allow_redirects=False)
        withauth = f'{r2.status_code} ({len(r2.content)})'
    except:
        withauth = 'ERROR'
    
    # Determine notes
    notes = ''
    if '200' in noauth and '200' in withauth:
        notes = 'Public'
    elif '302' in noauth or '301' in noauth:
        notes = 'Redirect'
    elif '200' in withauth and '200' not in noauth:
        notes = 'Auth Required'
    elif '403' in withauth:
        notes = 'Forbidden'
    
    print(f'{route:40s} | {noauth:10s} | {withauth:10s} | {notes:20s}')
"
```

## Quick Reference

| Task | Command |
|------|---------|
| Framework detection | `curl -s TARGET/ \| grep -i "react\|angular\|vue"` |
| Extract JS files | `curl -s TARGET/ \| grep -oE 'src="[^"]*\.js"'` |
| Route extraction | `grep -oE "path\s*[:=]\s*['\"][^'\"]+['\"]" bundle.js` |
| Source map check | `grep "sourceMappingURL" bundle.js` |
| Hash mode check | `curl -s TARGET/ \| grep "#/"` |
| Chunk discovery | `grep -oE "['\"][^'\"]*\.chunk\.js['\"]" main.js` |
| Protected routes | `grep -i "authguard\|PrivateRoute\|requireAuth" bundle.js` |
| API extraction | `grep -oE "fetch\(['\"][^'\"]+['\"]" bundle.js` |

## Recommended Tools

| Tool | Purpose | Install |
|------|---------|---------|
| **jsluice** | Extract URLs/paths/secrets from JS | `go install github.com/BishopFox/jsluice/cmd/jsluice@latest` |
| **xnLinkFinder** | Discover endpoints and params | `pip3 install xnLinkFinder` |
| **LinkFinder** | Endpoint extraction from JS | `pip3 install linkfinder` |
| **source-map-explorer** | Source map analysis | `npm install -g source-map-explorer` |

> See `/skills/00-tools-reference/SKILL.md` for full tool documentation.

## Constraints

- Only enumerate routes within authorized scope
- Do not modify or exploit discovered routes without authorization
- Source maps may contain original source code -- handle as sensitive
- JavaScript analysis must be done offline -- do not modify served bundles
- Document which routes are publicly accessible vs protected
- Record the framework, router library, and routing mode
- Dynamic route parameters (e.g., /users/:id) need concrete values for testing
- Lazy-loaded chunks may require specific user actions to trigger loading
