---
name: javascript-endpoint-extraction
description: >
  Extract API endpoints, hidden routes, internal URLs, and sensitive data from JavaScript
  files using automated tools, source map exploitation, and webpack bundle analysis.
  Use when extracting API endpoints or hidden routes from JavaScript files.
---

# JavaScript Endpoint Extraction

## Purpose

Analyze JavaScript files served by web applications to extract API endpoints, hidden routes,
internal URLs, authentication tokens, configuration values, and other sensitive data embedded
in client-side code. Modern single-page applications (SPAs) built with React, Angular, Vue,
or similar frameworks compile their routing tables, API calls, and configuration into JavaScript
bundles, making them a rich source of enumeration data that reveals the full API surface and
internal application structure.

## Prerequisites

- Target web application URL identified and accessible
- Tools installed: LinkFinder, JSParser, relative-url-extractor, js-beautify, wget/curl
- Browser developer tools for manual JS analysis
- Proxy configured (Burp Suite) for JS file interception
- Node.js installed for source map processing
- Python3 for running extraction scripts
- waybackurls for historical JS file discovery (optional)

## Core Workflow

### Phase 1: JavaScript File Discovery

1. Identify all JavaScript files loaded by the application:
   ```
   # Extract JS file URLs from HTML source
   curl -s https://target.com/ | grep -oP 'src="[^"]*\.js[^"]*"' | sed 's/src="//;s/"//'

   # Include dynamically loaded scripts
   curl -s https://target.com/ | grep -oP "src='[^']*\.js[^']*'" | sed "s/src='//;s/'//"

   # Check for module scripts
   curl -s https://target.com/ | grep -oP 'type="module"[^>]*src="[^"]*"'
   ```
2. Use browser developer tools Network tab to capture all loaded JS files:
   - Open DevTools (F12) > Network tab > Filter by JS
   - Reload the page and navigate through the application
   - Export the HAR file for analysis
3. Crawl the application to find JS files on other pages:
   ```
   # Use wget to mirror and collect JS references
   wget -r -l 3 -nd -A js -P ./js-files/ https://target.com/ 2>/dev/null

   # Use gospider for comprehensive JS discovery
   gospider -s https://target.com -d 3 -c 5 --js | grep "\.js" > js-urls.txt
   ```
4. Download all discovered JavaScript files:
   ```
   while read url; do
     filename=$(echo "$url" | md5sum | cut -d' ' -f1).js
     curl -s "$url" -o "./js-files/${filename}"
     echo "${url} -> ${filename}" >> js-file-mapping.txt
   done < js-urls.txt
   ```
5. Check Wayback Machine for historical JS files:
   ```
   waybackurls target.com | grep "\.js$" | sort -u > historical-js-urls.txt
   ```

### Phase 2: Automated Endpoint Extraction with LinkFinder

1. Run LinkFinder against individual JS files:
   ```
   python3 linkfinder.py -i https://target.com/js/app.js -o cli
   ```
2. Run LinkFinder against the entire domain:
   ```
   python3 linkfinder.py -i https://target.com -d -o results.html
   ```
3. Run against all discovered JS files:
   ```
   while read url; do
     echo "=== $url ===" >> linkfinder-results.txt
     python3 linkfinder.py -i "$url" -o cli >> linkfinder-results.txt 2>/dev/null
   done < js-urls.txt
   ```
4. Filter and categorize LinkFinder results:
   ```
   # Extract API endpoints
   grep -oP '/api/[^\s"'"'"']+' linkfinder-results.txt | sort -u > api-endpoints.txt

   # Extract full URLs
   grep -oP 'https?://[^\s"'"'"']+' linkfinder-results.txt | sort -u > full-urls.txt

   # Extract relative paths
   grep -oP '/[a-zA-Z0-9_/-]+' linkfinder-results.txt | sort -u > relative-paths.txt
   ```

### Phase 3: JSParser and Alternative Extractors

1. Use JSParser for endpoint extraction:
   ```
   python3 jsparser.py -u https://target.com/js/app.js
   ```
2. Use relative-url-extractor for thorough URL extraction:
   ```
   cat ./js-files/*.js | python3 relative-url-extractor.py > extracted-urls.txt
   ```
3. Use custom regex patterns for additional extraction:
   ```
   # Extract endpoints from fetch/axios calls
   grep -oP 'fetch\(["'"'"'](/[^"'"'"']+)' ./js-files/*.js | sort -u
   grep -oP 'axios\.\w+\(["'"'"'](/[^"'"'"']+)' ./js-files/*.js | sort -u

   # Extract URL patterns from string literals
   grep -oP '["'"'"'](/api/v[0-9]+/[^"'"'"']+)["'"'"']' ./js-files/*.js | sort -u

   # Extract potential API base URLs
   grep -oP 'baseURL["\s:=]+["'"'"'](https?://[^"'"'"']+)' ./js-files/*.js | sort -u
   grep -oP 'API_URL["\s:=]+["'"'"'](https?://[^"'"'"']+)' ./js-files/*.js | sort -u
   ```
4. Extract GraphQL queries and mutations from JS:
   ```
   grep -oP 'query\s+\w+|mutation\s+\w+' ./js-files/*.js | sort -u
   grep -oP 'gql`[^`]*`' ./js-files/*.js
   ```

### Phase 4: JavaScript Beautification and Analysis

1. Beautify minified JavaScript for manual analysis:
   ```
   # Using js-beautify
   js-beautify -f ./js-files/app.min.js -o ./js-files/app.beautified.js

   # Using prettier
   npx prettier --write ./js-files/*.js

   # Online alternative: use browser DevTools Sources panel pretty-print ({})
   ```
2. Search beautified files for sensitive patterns:
   ```
   # API keys and tokens
   grep -rn 'api[_-]?key\|api[_-]?secret\|token\|bearer\|authorization' \
     ./js-files/*.js

   # Internal URLs and IPs
   grep -rn 'localhost\|127\.0\.0\.1\|192\.168\.\|10\.\|172\.\(1[6-9]\|2[0-9]\|3[01]\)\.' \
     ./js-files/*.js

   # AWS resources
   grep -rn 'amazonaws\.com\|s3://\|arn:aws' ./js-files/*.js

   # Hardcoded credentials
   grep -rn 'password\|passwd\|secret\|credential' ./js-files/*.js

   # Email addresses
   grep -oP '[a-zA-Z0-9._%+-]+@[a-zA-Z0-9.-]+\.[a-zA-Z]{2,}' ./js-files/*.js | sort -u

   # Comments with sensitive information
   grep -rn '// TODO\|// FIXME\|// HACK\|// XXX\|// BUG' ./js-files/*.js
   ```
3. Search for route definitions:
   ```
   # React Router paths
   grep -oP 'path:\s*["'"'"'](/[^"'"'"']+)' ./js-files/*.js | sort -u

   # Angular routes
   grep -oP "path:\s*'([^']+)'" ./js-files/*.js | sort -u

   # Vue Router routes
   grep -oP 'path:\s*["'"'"']([^"'"'"']+)' ./js-files/*.js | sort -u

   # Express-style routes (if embedded)
   grep -oP '\.(get|post|put|delete|patch)\(["'"'"']([^"'"'"']+)' ./js-files/*.js | sort -u
   ```

### Phase 5: Source Map Exploitation

1. Check for source map references in JS files:
   ```
   grep -r "sourceMappingURL" ./js-files/*.js
   # Typical pattern: //# sourceMappingURL=app.js.map
   ```
2. Attempt to download source maps:
   ```
   # For each JS file, try to fetch the .map file
   while read url; do
     map_url="${url}.map"
     code=$(curl -s -o /dev/null -w "%{http_code}" "$map_url")
     if [ "$code" = "200" ]; then
       echo "[*] Source map found: $map_url"
       curl -s "$map_url" -o "./sourcemaps/$(basename $map_url)"
     fi
   done < js-urls.txt
   ```
3. Extract original source code from source maps:
   ```
   # Using shuji (source map reverser)
   npx shuji ./sourcemaps/app.js.map -o ./original-source/

   # Using source-map-explorer
   npx source-map-explorer ./js-files/app.js --json > source-map-analysis.json

   # Using unwebpack-sourcemap
   python3 unwebpack_sourcemap.py --make-directory \
     ./sourcemaps/app.js.map ./recovered-source/
   ```
4. Analyze recovered source code for:
   - Complete route definitions with authentication requirements
   - API service files with all endpoints
   - Environment configuration files
   - Middleware and access control logic
   - Database query patterns
   - Internal documentation and comments

### Phase 6: Webpack Bundle Analysis

1. Identify webpack bundles by their characteristic patterns:
   ```
   # Webpack module patterns
   grep -l "webpackJsonp\|__webpack_require__\|webpack_modules" ./js-files/*.js
   ```
2. Extract webpack chunk information:
   ```
   # Find chunk loading patterns that reveal additional JS files
   grep -oP 'chunkId["\s:]+["'"'"']([^"'"'"']+)' ./js-files/*.js | sort -u
   grep -oP '"([a-f0-9]+)"\s*:' ./js-files/*.js | head -50

   # Find lazy-loaded routes (dynamic imports)
   grep -oP 'import\([^)]+\)' ./js-files/*.js
   grep -oP 'webpackChunkName:\s*["'"'"']([^"'"'"']+)' ./js-files/*.js
   ```
3. Download all webpack chunks:
   ```
   # Extract chunk URLs from the main bundle
   grep -oP 'https?://[^"'"'"']+\.chunk\.js' ./js-files/*.js | while read chunk_url; do
     echo "Downloading: $chunk_url"
     curl -s "$chunk_url" -o "./js-files/$(basename $chunk_url)"
   done
   ```
4. Use webpack-bundle-analyzer output if available:
   ```
   # If stats.json is exposed
   curl -s https://target.com/stats.json -o stats.json
   npx webpack-bundle-analyzer stats.json
   ```

### Phase 7: Consolidation and Endpoint Validation

1. Merge all extracted endpoints into a master list:
   ```
   cat api-endpoints.txt relative-paths.txt full-urls.txt | \
     sort -u > all-extracted-endpoints.txt
   ```
2. Resolve relative paths to absolute URLs:
   ```python
   from urllib.parse import urljoin
   base = "https://target.com"
   with open("all-extracted-endpoints.txt") as f:
       for line in f:
           path = line.strip()
           if path.startswith("/"):
               print(urljoin(base, path))
           elif path.startswith("http"):
               print(path)
           else:
               print(urljoin(base + "/", path))
   ```
3. Validate discovered endpoints:
   ```
   while read endpoint; do
     code=$(curl -s -o /dev/null -w "%{http_code}" "$endpoint")
     echo "$code $endpoint"
   done < resolved-endpoints.txt | sort > validated-endpoints.txt
   ```
4. Categorize endpoints by type:
   - Authentication: /api/auth/*, /api/login, /api/token
   - User management: /api/users/*, /api/profile
   - Admin functions: /api/admin/*, /api/manage/*
   - Data access: /api/data/*, /api/export/*
   - Internal/debug: /api/debug/*, /api/health, /api/status
5. Feed discovered endpoints into API testing and vulnerability scanning workflows.

## Quick Reference

| Tool                     | Purpose                            | Command                                    |
|--------------------------|------------------------------------|--------------------------------------------|
| LinkFinder               | Endpoint extraction from JS        | `linkfinder.py -i URL -o cli`              |
| JSParser                 | JS endpoint parsing                | `jsparser.py -u URL`                       |
| relative-url-extractor   | URL extraction from JS content     | `cat file.js \| relative-url-extractor.py` |
| js-beautify              | Minified JS formatting             | `js-beautify -f input.js -o output.js`     |
| shuji                    | Source map reversal                | `npx shuji file.js.map -o output/`         |
| unwebpack-sourcemap      | Webpack source map extraction      | `unwebpack_sourcemap.py map output/`       |
| gospider                 | JS file crawling                   | `gospider -s URL -d 3 --js`               |
| waybackurls              | Historical JS file discovery       | `waybackurls domain \| grep .js$`          |

## Recommended Tools

| Tool | Purpose | Install |
|------|---------|---------|
| **LinkFinder** | Endpoint extraction from JS | `pip3 install linkfinder` |
| **JSParser** | JS endpoint parsing | `pip3 install jsparser` |
| **jsluice** | Extract URLs/paths/secrets from JS | `go install github.com/BishopFox/jsluice/cmd/jsluice@latest` |
| **SecretFinder** | Find secrets in JS | `git clone https://github.com/m4ll0k/SecretFinder` |
| **jsleak** | Find links/secrets in JS | `go install github.com/channyein1337/jsleak@latest` |
| **xnLinkFinder** | Discover endpoints and params | `pip3 install xnLinkFinder` |
| **gospider** | JS file crawling | `go install github.com/jaeles-project/gospider@latest` |
| **waybackurls** | Historical JS file discovery | `go install github.com/tomnomnom/waybackurls@latest` |

> See `/skills/00-tools-reference/SKILL.md` for full tool documentation.

## Constraints

- JavaScript files can be very large; download and process them locally for efficiency
- Source maps should never be exposed in production but frequently are; always check
- Obfuscated JavaScript requires additional deobfuscation steps not covered here
- Some extracted endpoints may be deprecated or removed from the server side
- Rate limit endpoint validation to avoid triggering security controls
- API keys found in JavaScript are not necessarily exploitable; verify scope and permissions
- Historical JS files from Wayback Machine may reference endpoints that no longer exist
- Large webpack bundles may contain thousands of modules; prioritize API service modules
- Do not modify or execute extracted JavaScript code on production systems
- Document all sensitive data found in JavaScript (keys, tokens, internal URLs) for reporting
