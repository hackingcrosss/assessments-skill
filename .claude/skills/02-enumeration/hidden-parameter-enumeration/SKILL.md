---
name: hidden-parameter-enumeration
description: >
  Hidden parameter discovery using Arjun, Param Miner, x8, and custom wordlists.
  GET, POST, and JSON body parameters, header injection points, and cookie parameters.
  Use when enumerating hidden or undocumented parameters in web application endpoints.
---

# Hidden Parameter Enumeration

## Purpose

Discover undocumented, hidden, or debug parameters that the application accepts but
does not advertise. Hidden parameters often enable debug modes, bypass access controls,
modify application behavior, or expose internal functionality. This skill uses automated
tools combined with manual techniques to systematically brute-force parameter names
across all input vectors including query strings, POST bodies, JSON payloads, HTTP
headers, and cookies.

## Prerequisites

- Authorized scope with target URLs confirmed
- Arjun (latest) -- `pip3 install arjun`
- Param Miner (Burp Suite extension)
- x8 -- `cargo install x8` or from GitHub releases
- ffuf for header/cookie fuzzing
- Python 3.8+ with `requests`
- Burp Suite Pro or OWASP ZAP
- SecLists parameter wordlists (`Discovery/Web-Content/burp-parameter-names.txt`)
- Custom wordlists from application JavaScript analysis

## Core Workflow

### Phase 1 -- Baseline Response Fingerprinting

Establish baseline responses for each target endpoint to detect parameter influence.

```bash
# Capture baseline for comparison
curl -s -o baseline.txt -D baseline-headers.txt "https://TARGET/api/v1/users"
wc -c baseline.txt
md5sum baseline.txt

# Record baseline response characteristics
python3 -c "
import requests, hashlib

endpoints = ['/api/v1/users', '/search', '/profile', '/settings', '/export', '/login']
target = 'https://TARGET'

for ep in endpoints:
    try:
        r = requests.get(f'{target}{ep}', timeout=10)
        body_hash = hashlib.md5(r.content).hexdigest()
        print(f'{ep}: status={r.status_code} len={len(r.content)} hash={body_hash} type={r.headers.get(\"Content-Type\", \"N/A\")}')
    except Exception as e:
        print(f'{ep}: ERROR {e}')
"
```

### Phase 2 -- Arjun Automated Parameter Discovery

Run Arjun against target endpoints for GET, POST, and JSON parameter discovery.

```bash
# Arjun with POST method and body inclusion
arjun -u "https://TARGET/api/v1/users" --include POST -t 10 -o arjun-post-include.json

# GET parameter discovery
arjun -u "https://TARGET/api/v1/users" -m GET -t 10 -o arjun-get-results.json

# POST parameter discovery
arjun -u "https://TARGET/api/v1/users" -m POST -t 10 -o arjun-post-results.json

# JSON body parameter discovery
arjun -u "https://TARGET/api/v1/users" -m JSON -t 10 -o arjun-json-results.json

# Multiple endpoints from a file
cat > endpoints.txt << 'EOF'
https://TARGET/api/v1/users
https://TARGET/api/v1/search
https://TARGET/api/v1/settings
https://TARGET/login
https://TARGET/register
https://TARGET/export
EOF

arjun -i endpoints.txt -m GET -t 10 -o arjun-bulk-results.json

# Use custom wordlist
arjun -u "https://TARGET/api/v1/users" -m GET \
  -w /usr/share/seclists/Discovery/Web-Content/burp-parameter-names.txt \
  -t 10 -o arjun-custom-results.json

# Include headers for authenticated scanning
arjun -u "https://TARGET/api/v1/users" -m GET \
  --headers "Authorization: Bearer TOKEN_HERE" \
  -t 10 -o arjun-auth-results.json
```

### Phase 3 -- x8 Deep Parameter Mining

Use x8 for more aggressive parameter discovery with response diffing.

```bash
# Basic x8 parameter discovery
x8 -u "https://TARGET/api/v1/users" -w /usr/share/seclists/Discovery/Web-Content/burp-parameter-names.txt

# x8 with POST method
x8 -u "https://TARGET/api/v1/users" -X POST \
  -w /usr/share/seclists/Discovery/Web-Content/burp-parameter-names.txt

# x8 with JSON body type
x8 -u "https://TARGET/api/v1/users" -X POST \
  -t json \
  -w /usr/share/seclists/Discovery/Web-Content/burp-parameter-names.txt

# x8 with custom headers for authentication
x8 -u "https://TARGET/api/v1/users" \
  -H "Authorization: Bearer TOKEN" \
  -H "Content-Type: application/json" \
  -w /usr/share/seclists/Discovery/Web-Content/burp-parameter-names.txt

# Test headers as parameters
x8 -u "https://TARGET/api/v1/users" \
  --param-template "header" \
  -w /usr/share/seclists/Discovery/Web-Content/burp-parameter-names.txt
```

### Phase 4 -- Manual Parameter Fuzzing with ffuf

Target specific parameter patterns and locations ffuf excels at.

```bash
# GET parameter name fuzzing
ffuf -u "https://TARGET/api/v1/users?FUZZ=true" \
  -w /usr/share/seclists/Discovery/Web-Content/burp-parameter-names.txt \
  -mc all -fc 404 -fs $(curl -s "https://TARGET/api/v1/users" | wc -c) \
  -t 10 -o ffuf-get-params.json

# POST form parameter fuzzing
ffuf -u "https://TARGET/login" \
  -X POST \
  -H "Content-Type: application/x-www-form-urlencoded" \
  -d "username=test&password=test&FUZZ=true" \
  -w /usr/share/seclists/Discovery/Web-Content/burp-parameter-names.txt \
  -mc all -fc 404 -t 10

# Header injection point fuzzing
ffuf -u "https://TARGET/api/v1/users" \
  -H "FUZZ: true" \
  -w /usr/share/seclists/Discovery/Web-Content/burp-parameter-names.txt \
  -mc all -fc 404 -t 10

# Cookie parameter fuzzing
ffuf -u "https://TARGET/api/v1/users" \
  -b "FUZZ=true" \
  -w /usr/share/seclists/Discovery/Web-Content/burp-parameter-names.txt \
  -mc all -fc 404 -t 10

# Common debug/admin parameter values
for param in debug admin test verbose trace log internal dev staging \
  _debug _admin _test _verbose _trace format callback redirect url \
  next return_to goto destination rurl view action cmd exec; do
  code=$(curl -s -o /dev/null -w "%{http_code}" "https://TARGET/api/v1/users?${param}=true")
  len=$(curl -s "https://TARGET/api/v1/users?${param}=true" | wc -c)
  echo "[HTTP $code] [Len $len] ?${param}=true"
done
```

### Phase 4b -- ParamSpider for URL-Based Parameter Mining

Extract parameters from known URL sources including web archives.

```bash
# ParamSpider for domain-wide parameter extraction
paramspider -d TARGET -o paramspider-results.txt

# Combine paramspider results with other tool findings
cat paramspider-results.txt | grep -oP '[?&]\K[^=]+' | sort -u >> all-hidden-params.txt
```

### Phase 5 -- JavaScript Source Parameter Extraction

Mine client-side code for parameter names used in API calls.

```bash
# Extract parameter names from JavaScript files
python3 -c "
import requests, re

target = 'https://TARGET'
# Get main page and find JS files
r = requests.get(target, timeout=10)
js_files = re.findall(r'src=[\"']([^\"']*\.js[^\"']*)[\"']', r.text)

all_params = set()
for js_url in js_files:
    if not js_url.startswith('http'):
        js_url = f'{target}/{js_url.lstrip(\"/\")}'
    try:
        jr = requests.get(js_url, timeout=10)
        # Extract query parameter patterns
        params = re.findall(r'[\?&]([a-zA-Z_][a-zA-Z0-9_]{1,30})=', jr.text)
        all_params.update(params)
        # Extract JSON key patterns from fetch/axios calls
        json_keys = re.findall(r'[\"']([a-zA-Z_][a-zA-Z0-9_]{1,30})[\"']\s*:', jr.text)
        all_params.update(json_keys)
    except:
        pass

print(f'Found {len(all_params)} potential parameters:')
for p in sorted(all_params):
    print(f'  {p}')
"

# Generate custom wordlist from extracted parameters
python3 -c "
import requests, re

target = 'https://TARGET'
r = requests.get(target, timeout=10)
js_files = re.findall(r'src=[\"']([^\"']*\.js[^\"']*)[\"']', r.text)
params = set()
for js_url in js_files:
    if not js_url.startswith('http'):
        js_url = f'{target}/{js_url.lstrip(\"/\")}'
    try:
        jr = requests.get(js_url, timeout=10)
        params.update(re.findall(r'[\?&]([a-zA-Z_]\w{1,30})=', jr.text))
        params.update(re.findall(r'\"([a-zA-Z_]\w{1,30})\":', jr.text))
    except:
        pass
with open('custom-params.txt', 'w') as f:
    f.write('\n'.join(sorted(params)))
print(f'Wrote {len(params)} params to custom-params.txt')
" && arjun -u "https://TARGET/api/v1/users" -w custom-params.txt -m GET
```

### Phase 6 -- JSON Body Deep Parameter Discovery

Test for nested and complex JSON parameter structures.

```bash
# Test common JSON parameter patterns
python3 -c "
import requests, json

target = 'https://TARGET/api/v1/users'
headers = {'Content-Type': 'application/json', 'Authorization': 'Bearer TOKEN'}

# Test single-level parameters
params_to_test = [
    'debug', 'admin', 'role', 'is_admin', 'verbose', 'include',
    'fields', 'expand', 'populate', 'select', 'filter', 'sort',
    'order', 'limit', 'offset', 'page', 'per_page', 'format',
    'callback', '_method', 'override', 'internal', 'raw'
]

baseline = requests.get(target, headers=headers, timeout=10)
base_len = len(baseline.content)

for param in params_to_test:
    for value in [True, 1, 'true', 'admin', '*']:
        r = requests.post(target, headers=headers,
                         json={param: value}, timeout=10)
        if len(r.content) != base_len or r.status_code != baseline.status_code:
            print(f'DIFF: {{\"{param}\": {json.dumps(value)}}} -> status={r.status_code} len={len(r.content)} (base={base_len})')
"

# Test nested JSON structures
python3 -c "
import requests, json

target = 'https://TARGET/api/v1/users'
headers = {'Content-Type': 'application/json'}

test_payloads = [
    {'__proto__': {'admin': True}},
    {'constructor': {'prototype': {'admin': True}}},
    {'options': {'debug': True}},
    {'meta': {'internal': True}},
    {'config': {'verbose': True}},
    {'settings': {'admin_mode': True}},
    {'query': {'include_deleted': True}},
]

for payload in test_payloads:
    r = requests.post(target, headers=headers, json=payload, timeout=10)
    print(f'{json.dumps(payload)}: status={r.status_code} len={len(r.content)}')
"
```

### Phase 7 -- Param Miner Integration and Validation

Use Burp Suite Param Miner for comprehensive server-side parameter mining.

```
Burp Suite Param Miner Configuration:
1. Right-click target request in Proxy History
2. Extensions > Param Miner > Guess params
3. Configure:
   - Guess GET parameters: enabled
   - Guess POST parameters: enabled
   - Guess JSON parameters: enabled
   - Guess headers: enabled
   - Guess cookies: enabled
   - Add dynamic cachebuster: enabled
   - Use custom wordlist: add extracted JS params
4. Monitor Param Miner output in Extensions tab
5. Validate each discovered parameter manually

Manual validation for each discovered parameter:
```

```bash
# Validate discovered parameters
python3 -c "
import requests

target = 'https://TARGET/api/v1/users'
discovered_params = ['debug', 'admin', 'verbose']  # Replace with actual findings

for param in discovered_params:
    values = ['true', 'false', '1', '0', 'yes', 'no', 'admin', '*', 'null']
    for val in values:
        r = requests.get(f'{target}?{param}={val}', timeout=10)
        print(f'?{param}={val}: status={r.status_code} len={len(r.content)} type={r.headers.get(\"Content-Type\", \"\")}')
"
```

## Quick Reference

| Task | Command |
|------|---------|
| Arjun GET params | `arjun -u TARGET/api/users -m GET` |
| Arjun POST include | `arjun -u TARGET/api/users --include POST` |
| Arjun JSON params | `arjun -u TARGET/api/users -m JSON` |
| x8 param discovery | `x8 -u TARGET/api/users -w wordlist.txt` |
| paramspider | `paramspider -d target.com` |
| ffuf GET fuzzing | `ffuf -u "TARGET?FUZZ=true" -w params.txt -mc all -fc 404` |
| ffuf header fuzzing | `ffuf -u TARGET -H "FUZZ: true" -w params.txt` |
| JS param extraction | `grep -oP '[\?&]\K[a-zA-Z_]\w+(?==)' main.js \| sort -u` |
| Debug param quick test | `curl -s "TARGET?debug=true&verbose=1&admin=1"` |

## Constraints

- Only test parameters within authorized scope
- Rate-limit parameter fuzzing to avoid overwhelming the target or triggering WAF
- Use a stable baseline response before diffing to avoid false positives
- Document each discovered parameter with its delivery method and impact
- Do not submit destructive values (DROP TABLE, rm -rf) during discovery
- Validate tool findings manually before reporting
- JSON parameter testing must use proper Content-Type headers
- Log all requests for reproducibility and evidence
