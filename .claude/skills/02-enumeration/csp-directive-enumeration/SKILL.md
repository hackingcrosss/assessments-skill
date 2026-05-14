---
name: csp-directive-enumeration
description: >
  CSP policy parsing per endpoint, trusted domain enumeration from script-src, connect-src,
  and img-src, nonce vs hash analysis, report-uri endpoint discovery, and policy
  inconsistencies across pages. Use when enumerating Content Security Policy directives
  for bypass opportunities.
---

# CSP Directive Enumeration

## Purpose

Systematically collect, parse, and analyze Content Security Policy headers across all
endpoints of the target application. CSP is a critical defense against XSS and data
injection attacks, but misconfigurations, overly permissive trusted domains, and
inconsistent policies across pages create bypass opportunities. This skill maps the
complete CSP landscape, identifies trusted domains that can be leveraged for gadget-based
bypasses, and discovers reporting infrastructure.

## Prerequisites

- Authorized scope with target URLs confirmed
- curl for header collection
- Python 3.8+ with `requests`
- Burp Suite for traffic analysis
- CSP Evaluator (csp-evaluator.withgoogle.com) for policy grading
- Knowledge of CSP directives and bypass techniques
- Browser DevTools Console for runtime CSP testing
- A CSP bypass gadget database (e.g., Sebastian Lekies' CSP bypass list)

## Core Workflow

### Phase 1 -- CSP Header Collection Across Endpoints

Gather CSP headers from every reachable page and endpoint.

```bash
# Collect CSP from main pages
for path in / /login /register /dashboard /admin /settings /profile \
  /api/v1/users /search /help /contact /terms /privacy /about \
  /404-test /error-test; do
  csp=$(curl -sI "https://TARGET${path}" | grep -i "content-security-policy")
  if [ -n "$csp" ]; then
    echo "=== ${path} ==="
    echo "$csp"
    echo ""
  else
    echo "=== ${path} === NO CSP"
  fi
done

# Check for CSP in meta tags (can override or supplement headers)
curl -s https://TARGET/ | grep -oiE "<meta[^>]*content-security-policy[^>]*>" | head -5

# Check for Content-Security-Policy-Report-Only (monitoring mode)
curl -sI https://TARGET/ | grep -i "content-security-policy-report-only"

# Collect CSP from error pages
for status in 400 401 403 404 500 502 503; do
  echo "=== Error ${status} ==="
  curl -sI "https://TARGET/trigger-${status}" | grep -i "content-security-policy"
done
```

### Phase 2 -- CSP Directive Parsing and Analysis

Parse each CSP policy into its individual directives and source lists.

```bash
python3 -c "
import requests, re

target = 'https://TARGET'
paths = ['/', '/login', '/dashboard', '/admin', '/settings', '/api/v1/users']

for path in paths:
    r = requests.get(f'{target}{path}', timeout=10, allow_redirects=False)
    
    # Get CSP from headers
    csp = r.headers.get('Content-Security-Policy', '')
    csp_ro = r.headers.get('Content-Security-Policy-Report-Only', '')
    
    # Get CSP from meta tags
    meta_csp = re.findall(r'<meta[^>]*content-security-policy[^>]*content=[\"']([^\"']+)[\"']', r.text, re.I)
    
    if csp or csp_ro or meta_csp:
        print(f'\n=== {path} ===')
        
        if csp:
            print(f'CSP (enforced):')
            directives = [d.strip() for d in csp.split(';') if d.strip()]
            for d in directives:
                parts = d.split()
                directive_name = parts[0]
                sources = parts[1:] if len(parts) > 1 else ['(empty)']
                print(f'  {directive_name}: {\" \".join(sources)}')
        
        if csp_ro:
            print(f'CSP (report-only):')
            directives = [d.strip() for d in csp_ro.split(';') if d.strip()]
            for d in directives:
                parts = d.split()
                print(f'  {parts[0]}: {\" \".join(parts[1:])}')
        
        if meta_csp:
            print(f'CSP (meta tag): {meta_csp[0][:200]}')
    else:
        print(f'\n=== {path} === NO CSP')
"
```

### Phase 3 -- Trusted Domain Enumeration and Risk Assessment

Extract and assess all trusted domains from CSP source lists.

```bash
python3 -c "
import requests, re
from collections import defaultdict

target = 'https://TARGET'
r = requests.get(target, timeout=10)
csp = r.headers.get('Content-Security-Policy', '')

if not csp:
    print('No CSP header found on root page')
    exit()

# Parse all source values
directives = {}
for directive in csp.split(';'):
    directive = directive.strip()
    if directive:
        parts = directive.split()
        name = parts[0]
        sources = parts[1:] if len(parts) > 1 else []
        directives[name] = sources

# Extract all domains
all_domains = set()
domain_usage = defaultdict(list)

for directive, sources in directives.items():
    for source in sources:
        # Extract domain from source
        domain = re.sub(r'^(https?://)?', '', source)
        domain = domain.rstrip('/')
        if domain and not domain.startswith(\"'\"):
            all_domains.add(domain)
            domain_usage[domain].append(directive)

print('=== Trusted Domains ===')
for domain in sorted(all_domains):
    used_in = ', '.join(domain_usage[domain])
    
    # Risk assessment
    risks = []
    if '*' in domain:
        risks.append('WILDCARD')
    if any(cdn in domain for cdn in ['cdn', 'cloudfront', 'jsdelivr', 'unpkg', 'cdnjs', 'googleapis']):
        risks.append('CDN (CSP bypass gadget risk)')
    if any(svc in domain for svc in ['storage.googleapis', 's3.amazonaws', 'blob.core']):
        risks.append('Cloud storage (user content)')
    if 'google' in domain and 'script-src' in used_in:
        risks.append('Google domains (JSONP bypass possible)')
    if domain.endswith('.github.io') or domain.endswith('.netlify.app'):
        risks.append('User-controlled hosting')
    
    risk_str = f' [{\" | \".join(risks)}]' if risks else ''
    print(f'  {domain:50s} Used in: {used_in}{risk_str}')

# Check for unsafe directives
print('\n=== Unsafe Directives ===')
unsafe_sources = [\"'unsafe-inline'\", \"'unsafe-eval'\", \"'unsafe-hashes'\", 'data:', 'blob:']
for directive, sources in directives.items():
    for unsafe in unsafe_sources:
        if unsafe in sources:
            print(f'  {directive} contains {unsafe}')
"
```

### Phase 4 -- Nonce and Hash Analysis

Analyze CSP nonce and hash implementations for weaknesses.

```bash
python3 -c "
import requests, re

target = 'https://TARGET'

# Fetch page multiple times to check nonce rotation
nonces = []
for i in range(5):
    r = requests.get(target, timeout=10)
    csp = r.headers.get('Content-Security-Policy', '')
    
    # Extract nonces from CSP
    found_nonces = re.findall(r\"'nonce-([A-Za-z0-9+/=]+)'\", csp)
    nonces.append(found_nonces)
    
    # Extract nonces from inline scripts
    script_nonces = re.findall(r'nonce=[\"']([A-Za-z0-9+/=]+)[\"']', r.text)
    
    print(f'Request {i+1}:')
    print(f'  CSP nonces: {found_nonces}')
    print(f'  Script tag nonces: {script_nonces}')
    
    # Check if nonces match
    if found_nonces and script_nonces:
        match = set(found_nonces) & set(script_nonces)
        if match:
            print(f'  Matching nonces: {match}')
        else:
            print(f'  ** MISMATCH between CSP and script nonces **')

# Check for nonce reuse
all_nonces = [n for group in nonces for n in group]
if len(all_nonces) > 0:
    unique = set(all_nonces)
    if len(unique) < len(all_nonces):
        print(f'\n** NONCE REUSE DETECTED: {len(all_nonces)} total, {len(unique)} unique **')
    else:
        print(f'\nNonces appear to rotate properly ({len(unique)} unique across {len(nonces)} requests)')

# Check for hashes in CSP
csp = requests.get(target, timeout=10).headers.get('Content-Security-Policy', '')
hashes = re.findall(r\"'sha(256|384|512)-[A-Za-z0-9+/=]+'\", csp)
if hashes:
    print(f'\nCSP hashes found: {len(hashes)}')
    for h in hashes:
        print(f'  sha{h}')
"

# Check nonce length (should be at least 128 bits / 16 bytes)
curl -sI https://TARGET/ | grep -oP "nonce-\K[A-Za-z0-9+/=]+" | while read n; do
  len=$(echo -n "$n" | base64 -d 2>/dev/null | wc -c)
  echo "Nonce: $n (decoded: $len bytes)"
done
```

### Phase 5 -- Report-URI and Reporting Endpoint Discovery

Locate CSP reporting infrastructure.

```bash
# Extract report-uri and report-to directives
python3 -c "
import requests, re, json

target = 'https://TARGET'
r = requests.get(target, timeout=10)

csp = r.headers.get('Content-Security-Policy', '')
csp_ro = r.headers.get('Content-Security-Policy-Report-Only', '')
report_to = r.headers.get('Report-To', '')
reporting_endpoints = r.headers.get('Reporting-Endpoints', '')

# Parse report-uri from CSP
for policy in [csp, csp_ro]:
    match = re.search(r'report-uri\s+(\S+)', policy)
    if match:
        print(f'report-uri: {match.group(1)}')
    match = re.search(r'report-to\s+(\S+)', policy)
    if match:
        print(f'report-to group: {match.group(1)}')

# Parse Report-To header
if report_to:
    print(f'Report-To header: {report_to}')
    try:
        groups = json.loads(report_to) if report_to.startswith('[') else [json.loads(report_to)]
        for group in groups:
            print(f'  Group: {group.get(\"group\", \"default\")}')
            for ep in group.get('endpoints', []):
                print(f'  Endpoint: {ep.get(\"url\")}')
    except:
        pass

if reporting_endpoints:
    print(f'Reporting-Endpoints: {reporting_endpoints}')
"

# Test CSP report endpoint
curl -s -X POST https://TARGET/csp-report \
  -H "Content-Type: application/csp-report" \
  -d '{"csp-report":{"document-uri":"https://TARGET/","violated-directive":"script-src","blocked-uri":"https://evil.com/script.js"}}'

# Common report endpoint paths
for path in /csp-report /api/csp-report /csp /report /api/report \
  /csp-violation /security/csp-report /_csp-report; do
  code=$(curl -s -o /dev/null -w "%{http_code}" -X POST "https://TARGET${path}" \
    -H "Content-Type: application/csp-report" \
    -d '{"csp-report":{}}')
  if [ "$code" != "404" ] && [ "$code" != "405" ]; then
    echo "[HTTP $code] ${path}"
  fi
done
```

### Phase 6 -- Policy Inconsistency Detection

Compare CSP policies across different pages to find gaps.

```bash
python3 -c "
import requests, re
from collections import defaultdict

target = 'https://TARGET'
paths = ['/', '/login', '/register', '/dashboard', '/admin', '/settings',
         '/profile', '/search', '/api/v1/users', '/help', '/about',
         '/404-page', '/error']

policies = {}
for path in paths:
    try:
        r = requests.get(f'{target}{path}', timeout=10, allow_redirects=False)
        csp = r.headers.get('Content-Security-Policy', 'NONE')
        policies[path] = csp
    except:
        policies[path] = 'ERROR'

# Find pages with no CSP
no_csp = [p for p, c in policies.items() if c == 'NONE']
if no_csp:
    print('=== Pages WITHOUT CSP ===')
    for p in no_csp:
        print(f'  {p}')

# Find pages with different CSP
unique_policies = defaultdict(list)
for path, csp in policies.items():
    if csp not in ['NONE', 'ERROR']:
        # Normalize for comparison
        normalized = '; '.join(sorted(d.strip() for d in csp.split(';') if d.strip()))
        unique_policies[normalized].append(path)

print(f'\n=== {len(unique_policies)} Unique CSP Policies ===')
for i, (policy, pages) in enumerate(unique_policies.items()):
    print(f'\nPolicy {i+1} (applies to {len(pages)} pages):')
    for page in pages:
        print(f'  {page}')
    
    # Parse directives for this policy
    directives = [d.strip() for d in policy.split(';') if d.strip()]
    for d in directives[:5]:
        print(f'    {d}')
    if len(directives) > 5:
        print(f'    ... and {len(directives)-5} more directives')

# Highlight the weakest policy
print('\n=== Weakest Policy Analysis ===')
for policy, pages in unique_policies.items():
    if any(unsafe in policy for unsafe in [\"unsafe-inline\", \"unsafe-eval\", \"data:\", \"*\"]):
        print(f'Weak policy on: {pages}')
        for unsafe in [\"'unsafe-inline'\", \"'unsafe-eval'\", \"'unsafe-hashes'\", 'data:', 'blob:', '*']:
            if unsafe in policy:
                print(f'  Contains: {unsafe}')
"
```

### Phase 7 -- CSP Bypass Surface Assessment

Identify specific bypass vectors based on the enumerated policy.

```bash
python3 -c "
import requests, re

target = 'https://TARGET'
r = requests.get(target, timeout=10)
csp = r.headers.get('Content-Security-Policy', '')

if not csp:
    print('No CSP -- all injection vectors available')
    exit()

print('=== CSP Bypass Assessment ===\n')

# Parse into directives
directives = {}
for d in csp.split(';'):
    d = d.strip()
    if d:
        parts = d.split()
        directives[parts[0]] = parts[1:] if len(parts) > 1 else []

# script-src analysis
script_src = directives.get('script-src', directives.get('default-src', []))
print(f'script-src: {\" \".join(script_src)}')

bypass_vectors = []

if \"'unsafe-inline'\" in script_src:
    bypass_vectors.append('unsafe-inline allows direct <script> injection')

if \"'unsafe-eval'\" in script_src:
    bypass_vectors.append('unsafe-eval allows eval(), Function(), setTimeout(string)')

if 'data:' in script_src:
    bypass_vectors.append('data: allows <script src=data:text/javascript,...>')

if '*' in script_src:
    bypass_vectors.append('Wildcard allows scripts from any domain')

# Check for known CSP bypass domains
bypass_domains = {
    '*.googleapis.com': 'Google APIs JSONP endpoints',
    'cdnjs.cloudflare.com': 'cdnjs hosts Angular (CSP bypass gadget)',
    '*.cloudflare.com': 'Cloudflare CDN may host bypass gadgets',
    '*.jsdelivr.net': 'jsDelivr serves arbitrary npm packages',
    '*.unpkg.com': 'unpkg serves arbitrary npm packages',
    '*.github.io': 'User-controlled GitHub Pages',
    '*.firebaseapp.com': 'Firebase hosting',
    '*.amazonaws.com': 'AWS may host user-controlled content',
    'accounts.google.com': 'Google accounts JSONP',
    '*.google.com': 'Various Google JSONP endpoints',
    '*.facebook.com': 'Facebook SDK bypass vectors',
}

for source in script_src:
    for pattern, risk in bypass_domains.items():
        clean_pattern = pattern.replace('*.', '')
        if clean_pattern in source or pattern == source:
            bypass_vectors.append(f'{source} -> {risk}')

# Check for nonce-based bypass (if base-uri is missing)
if any(\"'nonce-\" in s for s in script_src):
    if 'base-uri' not in directives:
        bypass_vectors.append('Nonce-based CSP without base-uri -- base tag injection possible')

# Check for missing object-src
if 'object-src' not in directives and \"'none'\" not in directives.get('default-src', []):
    bypass_vectors.append('Missing object-src -- plugin-based bypass possible')

print(f'\n=== Identified Bypass Vectors ({len(bypass_vectors)}) ===')
for v in bypass_vectors:
    print(f'  - {v}')
"
```

## Quick Reference

| Task | Command |
|------|---------|
| Get CSP header | `curl -sI TARGET/ \| grep -i content-security-policy` |
| CSP meta tag | `curl -s TARGET/ \| grep -i "content-security-policy"` |
| Parse directives | `curl -sI TARGET/ \| grep "Content-Security" \| tr ";" "\n"` |
| Extract domains | `curl -sI TARGET/ \| grep -oE "https?://[^ ;]+"` |
| Nonce extraction | `curl -sI TARGET/ \| grep -oP "nonce-[A-Za-z0-9+/=]+"` |
| Report-URI check | `curl -sI TARGET/ \| grep -i "report-uri\|report-to"` |
| CSP Evaluator | Visit csp-evaluator.withgoogle.com with the policy |
| Report-Only check | `curl -sI TARGET/ \| grep -i "report-only"` |

## Constraints

- Only analyze CSP from authorized target endpoints
- Do not attempt CSP bypass exploitation without explicit authorization
- Document the complete CSP policy for each unique page/endpoint
- CSP may differ between HTTP and HTTPS -- test both if applicable
- Report-Only policies do not block anything -- note this clearly
- Nonce analysis requires multiple requests to test rotation
- CSP bypass via trusted domains depends on the specific version of hosted libraries
- Report findings with both the vulnerability and recommended fix
