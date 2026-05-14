---
name: javascript-file-analysis
description: >
  JS file discovery, LinkFinder for endpoints, JSParser, secretfinder for API keys/tokens/credentials,
  JS beautification, source map analysis, webpack chunk analysis, finding hidden API routes in bundled JS.
  Use when mining JavaScript files for endpoints, secrets, or API keys.
---

# JavaScript File Analysis

## Purpose

Modern web applications bundle significant logic, API endpoints, secrets, and configuration data
into JavaScript files. Analyzing these files reveals hidden API routes, authentication tokens,
internal endpoints, cloud credentials, and application logic that is not visible through standard
web crawling. This skill covers systematic JS file discovery, automated endpoint extraction,
secret detection, source map exploitation, and webpack bundle analysis.

## Prerequisites

- **LinkFinder**: `pip install linkfinder` or `git clone https://github.com/GerbenJav);/LinkFinder.git`
- **SecretFinder**: `git clone https://github.com/m4ll0k/SecretFinder.git`
- **JSParser**: `git clone https://github.com/nicbudd/JSParser.git` (or use LinkFinder)
- **katana**: `go install github.com/projectdiscovery/katana/cmd/katana@latest` (JS-aware crawling)
- **JSFScan**: `git clone https://github.com/KathanP19/JSFScan.sh.git` (all-in-one JS scanner)
- **mantra**: `go install github.com/MrEmpy/mantra@latest` (JS endpoint extraction)
- **js-beautify**: `pip install jsbeautifier` or `npm install -g js-beautify`
- **retire.js**: `npm install -g retire`
- **curl/wget**: For downloading JS files
- **Python 3**: For running analysis tools
- **Node.js**: For source map processing
- **Burp Suite** (optional): For passive JS collection during testing
- **hakrawler/gospider**: For JS file URL discovery

## Core Workflow

### Phase 1: JavaScript File Discovery

Identify all JavaScript files loaded by the target application.

```bash
# Crawl for JS files with hakrawler
echo "https://<target-domain>" | hakrawler -d 3 -t 10 | grep "\.js$" | sort -u > js-files.txt

# Gospider for JS discovery
gospider -s "https://<target-domain>" -d 3 -t 10 --js | grep -oP 'https?://[^\s]+\.js' | sort -u > js-files.txt

# Katana with JavaScript parsing and crawling (headless Chrome support)
katana -u "https://<target-domain>" -jc -d 3 -ef css,png,jpg,svg,gif -f url | grep "\.js" | sort -u > js-files-katana.txt

# Katana headless mode for SPA/JS-heavy sites
katana -u "https://<target-domain>" -jc -hl -d 3 | grep "\.js" | sort -u >> js-files-katana.txt

# Extract JS URLs from HTML source
curl -s "https://<target-domain>/" | grep -oP '(src|href)="[^"]*\.js[^"]*"' | grep -oP '"[^"]*"' | tr -d '"'

# Find JS files in page source with regex
curl -s "https://<target-domain>/" | grep -oE '(https?:)?//[a-zA-Z0-9./_-]+\.js(\?[a-zA-Z0-9=&._-]*)?' | sort -u

# Recursive JS file discovery
curl -s "https://<target-domain>/" | grep -oP '["\x27](/?[a-zA-Z0-9._/-]+\.js(\?[^\s"]*)?)["\x27]' | \
  tr -d "\"'" | sort -u

# Wayback Machine for historical JS files
waybackurls <target-domain> | grep "\.js$" | sort -u > js-files-historical.txt

# gau for all known JS URLs
gau <target-domain> | grep "\.js$" | sort -u >> js-files-historical.txt

# Check for JS source maps
while read url; do
  map_url="${url}.map"
  status=$(curl -s -o /dev/null -w "%{http_code}" "$map_url")
  if [ "$status" = "200" ]; then
    echo "SOURCE MAP FOUND: $map_url"
  fi
done < js-files.txt

# Download all discovered JS files
mkdir -p js-downloads
while read url; do
  filename=$(echo "$url" | md5sum | cut -d' ' -f1).js
  curl -s "$url" -o "js-downloads/$filename"
  echo "$url -> $filename" >> js-downloads/mapping.txt
done < js-files.txt
```

### Phase 2: Endpoint Extraction with LinkFinder

Extract API endpoints, URLs, and paths from JavaScript files.

```bash
# LinkFinder on single URL
python3 linkfinder.py -i "https://<target-domain>/static/app.js" -o results.html

# LinkFinder on multiple JS files
python3 linkfinder.py -i "https://<target-domain>" -d -o results.html

# LinkFinder with output to CLI
python3 linkfinder.py -i "https://<target-domain>/static/app.js" -o cli

# LinkFinder on downloaded JS files
for file in js-downloads/*.js; do
  echo "=== $file ==="
  python3 linkfinder.py -i "$file" -o cli
done > linkfinder-results.txt

# JSParser alternative
python3 jsparser.py -u "https://<target-domain>/static/app.js"

# Manual regex extraction for API endpoints
grep -oP '["'\''](\/api\/[a-zA-Z0-9._/-]+)["'\'']' js-downloads/*.js | sort -u

# Extract all URL paths
grep -oP '["'\''](\/[a-zA-Z0-9._/-]{3,})["'\'']' js-downloads/*.js | sort -u

# Find REST API patterns
grep -oP '["'\''](/v[0-9]+/[a-zA-Z0-9._/-]+)["'\'']' js-downloads/*.js | sort -u

# Find GraphQL endpoints
grep -oP '["'\''](/?graphql[a-zA-Z0-9._/-]*)["'\'']' js-downloads/*.js | sort -u

# Extract full URLs
grep -oP 'https?://[a-zA-Z0-9./_?=&%-]+' js-downloads/*.js | sort -u > extracted-urls.txt

# Find internal/staging URLs
grep -oP 'https?://(dev|staging|internal|test|uat|qa)[a-zA-Z0-9./_?=&%-]+' js-downloads/*.js | sort -u

# JSFScan all-in-one JS analysis (runs LinkFinder, SecretFinder, and more)
bash JSFScan.sh -l js-files.txt -e -s -r -o jsfsccan-results/

# mantra - extract endpoints from JS files
mantra -url "https://<target-domain>/static/app.js"
cat js-files.txt | mantra > mantra-endpoints.txt
```

### Phase 3: Secret and Credential Detection

Scan JavaScript files for exposed API keys, tokens, and credentials.

```bash
# SecretFinder on URL
python3 SecretFinder.py -i "https://<target-domain>/static/app.js" -o cli

# SecretFinder on all JS files
for file in js-downloads/*.js; do
  echo "=== $file ==="
  python3 SecretFinder.py -i "$file" -o cli
done > secretfinder-results.txt

# Manual secret patterns - API keys
grep -oP '(api[_-]?key|apikey|api[_-]?secret)\s*[:=]\s*["'\'']\K[a-zA-Z0-9_-]{20,}' js-downloads/*.js

# AWS access keys
grep -oP 'AKIA[0-9A-Z]{16}' js-downloads/*.js

# AWS secret keys
grep -oP '[a-zA-Z0-9/+=]{40}' js-downloads/*.js

# Google API keys
grep -oP 'AIza[0-9A-Za-z_-]{35}' js-downloads/*.js

# Firebase config
grep -oP 'firebaseConfig\s*=\s*\{[^}]+\}' js-downloads/*.js

# Private keys
grep -l 'BEGIN.*PRIVATE KEY' js-downloads/*.js

# JWT tokens
grep -oP 'eyJ[a-zA-Z0-9_-]+\.eyJ[a-zA-Z0-9_-]+\.[a-zA-Z0-9_-]+' js-downloads/*.js

# Generic secret patterns
grep -iP '(password|passwd|pwd|secret|token|auth|bearer|credential)\s*[:=]\s*["'\''][^"'\'']{8,}["'\'']' js-downloads/*.js

# Slack tokens
grep -oP 'xox[bpors]-[0-9a-zA-Z-]+' js-downloads/*.js

# GitHub tokens
grep -oP 'gh[ps]_[a-zA-Z0-9]{36}' js-downloads/*.js

# Stripe keys
grep -oP '(sk|pk)_(test|live)_[a-zA-Z0-9]+' js-downloads/*.js

# Twilio credentials
grep -oP 'SK[a-f0-9]{32}' js-downloads/*.js

# SendGrid
grep -oP 'SG\.[a-zA-Z0-9_-]+\.[a-zA-Z0-9_-]+' js-downloads/*.js

# Comprehensive credential scan with trufflehog
trufflehog filesystem --directory=js-downloads/ --no-verification
```

### Phase 4: Source Map Exploitation

Source maps expose the original unminified source code including comments and structure.

```bash
# Download source map
curl -s "https://<target-domain>/static/app.js.map" -o app.js.map

# Check for source map reference in JS file
grep -oP '//# sourceMappingURL=\K.*' js-downloads/*.js

# Extract original sources from source map using sorcery
npm install -g source-map
node -e "
const fs = require('fs');
const { SourceMapConsumer } = require('source-map');
const map = JSON.parse(fs.readFileSync('app.js.map', 'utf8'));
console.log('Sources:', map.sources);
if (map.sourcesContent) {
  map.sources.forEach((src, i) => {
    const dir = require('path').dirname('extracted/' + src);
    fs.mkdirSync(dir, { recursive: true });
    fs.writeFileSync('extracted/' + src, map.sourcesContent[i] || '');
  });
}
"

# Unpack source map with unwebpack-sourcemap
pip install unwebpack-sourcemap
unwebpack-sourcemap app.js.map -o extracted-source/

# List files in source map
cat app.js.map | python3 -c "import json,sys; m=json.load(sys.stdin); print('\n'.join(m.get('sources',[])))"

# Search extracted sources for secrets
grep -rn "password\|secret\|api_key\|token\|credential" extracted-source/

# Search for environment configs
grep -rn "process\.env\|ENV\.\|config\." extracted-source/
```

### Phase 5: Webpack Bundle Analysis

Analyze webpack-bundled applications to understand application structure.

```bash
# Identify webpack bundles
grep -l "webpackJsonp\|__webpack_require__\|webpack_modules" js-downloads/*.js

# Beautify minified JS for analysis
js-beautify -o beautified.js js-downloads/app.js

# Beautify all downloaded JS files
for file in js-downloads/*.js; do
  js-beautify -o "${file%.js}.beautified.js" "$file"
done

# Extract webpack chunk names and routes
grep -oP 'webpackChunkName:\s*["'\'']\K[^"'\'']+' js-downloads/*.js | sort -u

# Find React/Vue router definitions
grep -oP '(path|route):\s*["'\'']\K/[^"'\'']+' js-downloads/*.js | sort -u

# Extract component names (React)
grep -oP 'React\.createElement\(\s*\K[a-zA-Z]+' js-downloads/*.js | sort | uniq -c | sort -rn

# Find lazy-loaded routes (code splitting)
grep -oP 'import\([^)]*\)' js-downloads/*.js

# Extract webpack module IDs and names
grep -oP '\d+:\s*function\s*\([^)]*\)\s*\{' js-downloads/*.js | head -50

# Identify third-party libraries and versions
retire --jspath js-downloads/ --outputformat json > retire-results.json

# Check for known vulnerable libraries
retire --jspath js-downloads/
```

### Phase 6: Dynamic Analysis and Validation

Validate discovered endpoints and test extracted secrets.

```bash
# Test discovered API endpoints
while read endpoint; do
  full_url="https://<target-domain>${endpoint}"
  status=$(curl -s -o /dev/null -w "%{http_code}" "$full_url")
  echo "$status $full_url"
done < extracted-endpoints.txt | sort

# Test extracted API keys
# AWS key validation
aws sts get-caller-identity --access-key-id <key> --secret-access-key <secret> 2>&1

# Google API key test
curl -s "https://maps.googleapis.com/maps/api/geocode/json?key=<key>&address=test"

# Validate JWT tokens
echo "<jwt-token>" | cut -d'.' -f2 | base64 -d 2>/dev/null | python3 -m json.tool

# Test Slack tokens
curl -s -H "Authorization: Bearer <token>" "https://slack.com/api/auth.test"

# Check for CORS on discovered endpoints
curl -s -H "Origin: https://evil.com" -I "https://<target-domain>/api/endpoint" | grep -i "access-control"
```

## Quick Reference

| Task | Command |
|------|---------|
| Crawl for JS files | `gospider -s "https://<target>" -d 3 --js` |
| Katana JS crawl | `katana -u URL -jc -d 3` |
| JSFScan all-in-one | `bash JSFScan.sh -l js-files.txt -e -s -r` |
| mantra endpoints | `mantra -url URL` |
| Extract endpoints | `python3 linkfinder.py -i <url> -o cli` |
| Find secrets | `python3 SecretFinder.py -i <url> -o cli` |
| Beautify JS | `js-beautify -o output.js minified.js` |
| Source map extract | `unwebpack-sourcemap app.js.map -o output/` |
| AWS key detection | `grep -oP 'AKIA[0-9A-Z]{16}' *.js` |
| Historical JS URLs | `waybackurls <domain> \| grep "\.js$"` |
| Vulnerable libs | `retire --jspath js-downloads/` |
| JWT decode | `echo <token> \| cut -d. -f2 \| base64 -d` |
| Webpack routes | `grep -oP 'path:\s*["'\''"]\K/[^"'\'']+' *.js` |

## Recommended Tools

| Tool | Purpose | Install |
|------|---------|---------|
| **jsluice** | Extract URLs/secrets from JS | `go install github.com/BishopFox/jsluice/cmd/jsluice@latest` |
| **jsleak** | Find secrets in JS | `go install github.com/channyein1337/jsleak@latest` |

> See `/skills/00-tools-reference/SKILL.md` for full tool documentation.

## Constraints

- **Legal boundaries**: Only analyze JS files served by in-scope targets
- **Obfuscation**: Heavily obfuscated JS may resist automated extraction; manual analysis required
- **False positives**: Regex-based secret detection produces false positives; always validate findings
- **Source maps in production**: Finding source maps is itself a vulnerability worth reporting
- **Dynamic loading**: Single-page apps may load JS dynamically; capture during browsing sessions
- **CDN caching**: JS files may be served from CDNs; ensure you analyze the latest versions
- **Credential validation**: Test extracted credentials carefully; excessive failed attempts may trigger alerts
- **Rate limiting**: Automated JS downloading may trigger WAF rules; add delays between requests
- **Build artifacts**: Some "secrets" in JS bundles may be public configuration (e.g., Google Maps API key with referrer restrictions)
- **Report responsibly**: Exposed secrets should be reported immediately; they may grant access to production systems
