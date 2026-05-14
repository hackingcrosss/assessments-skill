---
name: single-page-app-recon
description: >
  SPA framework detection (React/Angular/Vue/Svelte), client-side routing extraction,
  webpack bundle analysis, source map discovery, API call mapping from JS bundles,
  and state management store inspection.
  Use when performing reconnaissance on single-page web applications.
---

# Single-Page Application Reconnaissance

## Purpose

Extract deep intelligence from single-page applications by analyzing their client-side
code bundles, routing configurations, API integrations, and state management patterns.
SPAs ship their entire application logic to the browser, making JS bundles a rich
source of endpoints, secrets, business logic, and internal architecture details that
server-side scanning cannot detect.

## Prerequisites

- **curl / wget** — Fetching HTML and JS assets
- **jq** — JSON parsing for source maps and webpack manifests
- **katana** — SPA crawling with headless Chrome support (`go install github.com/projectdiscovery/katana/cmd/katana@latest`)
- **LinkFinder** — Endpoint extraction from JS (`pip install linkfinder`)
- **JSLuice** — JavaScript analysis tool (`go install github.com/BishopFox/jsluice/cmd/jsluice@latest`)
- **webpack-exploder** — Webpack chunk analysis (`npm install -g webpack-exploder`)
- **retire.js** — Vulnerable JS library detection (`npm install -g retire`)
- **Puppeteer / Playwright** — Headless browser for rendered DOM inspection
- **prettier** — JS beautification (`npm install -g prettier`)
- **source-map** — Source map parsing (`npm install -g source-map`)
- Browser developer tools for manual inspection

## Core Workflow

### Phase 1 — Framework Detection

Identify the SPA framework to tailor subsequent analysis techniques.

```bash
TARGET="https://target.example.com"

# Fetch the initial HTML and inspect for framework signatures
curl -sk "${TARGET}/" -o index.html

# React detection
grep -iE 'react|__REACT|data-reactroot|data-reactid|_reactRootContainer' index.html

# Angular detection
grep -iE 'ng-app|ng-version|angular|ng-controller|\[ng-' index.html

# Vue.js detection
grep -iE 'vue\.js|vue\.min\.js|__vue__|data-v-|v-cloak|v-bind|v-on' index.html

# Svelte detection
grep -iE 'svelte|__svelte' index.html

# Next.js / Nuxt.js detection
grep -iE '__NEXT_DATA__|__next|_next/static|__NUXT__|_nuxt/' index.html

# Check response headers for framework hints
curl -sk -I "${TARGET}/" | grep -iE "x-powered-by|server|x-framework"

# DOM-based detection with headless browser
node -e "
const puppeteer = require('puppeteer');
(async () => {
  const browser = await puppeteer.launch({headless: true, args:['--no-sandbox']});
  const page = await browser.newPage();
  await page.goto('${TARGET}/', {waitUntil:'networkidle2'});
  const fw = await page.evaluate(() => ({
    react: !!document.querySelector('[data-reactroot]') || !!window.__REACT_DEVTOOLS_GLOBAL_HOOK__,
    angular: !!window.ng || !!document.querySelector('[ng-version]'),
    vue: !!window.__VUE__,
    svelte: !!document.querySelector('[class*=\"svelte\"]')
  }));
  console.log(JSON.stringify(fw, null, 2));
  await browser.close();
})();
"
```

### Phase 1b — SPA Crawling with Katana

Use katana with headless Chrome to properly crawl SPAs that require JavaScript execution.

```bash
# Katana headless mode for SPA crawling (renders JavaScript before extracting links)
katana -u "${TARGET}/" -hl -jc -d 5 -o katana-spa-urls.txt

# Katana with form filling and scope control
katana -u "${TARGET}/" -hl -jc -d 5 -ef css,png,jpg,svg,gif,ico,woff -f url -o katana-clean.txt

# Extract JS file URLs from katana output
grep "\.js" katana-spa-urls.txt | sort -u > katana-js-files.txt

# Extract API endpoints discovered during crawling
grep -iE "/api/|/v[0-9]+/|/graphql" katana-spa-urls.txt | sort -u > katana-api-endpoints.txt
```

### Phase 1c — JS Endpoint Extraction with LinkFinder

Run LinkFinder against discovered JavaScript files for comprehensive endpoint extraction.

```bash
# LinkFinder on each discovered JS URL
while IFS= read -r js_url; do
  echo "=== $js_url ==="
  python3 -m linkfinder -i "$js_url" -o cli 2>/dev/null
done < katana-js-files.txt | sort -u > linkfinder-spa-endpoints.txt

# LinkFinder with domain-scoped discovery
python3 -m linkfinder -i "${TARGET}" -d -o cli 2>/dev/null > linkfinder-domain-endpoints.txt
```

### Phase 2 — JavaScript Bundle Enumeration

Discover and download all JS bundles that comprise the application.

```bash
# Extract script tags from HTML
grep -oP 'src="[^"]*\.js[^"]*"' index.html | sed 's/src="//;s/"//' | sort -u > js_urls.txt

# Look for webpack manifest / chunk loading patterns
grep -oP '(?:src|href)="[^"]*(?:chunk|bundle|vendor|main|app|runtime)[^"]*\.js[^"]*"' index.html \
  | sed 's/.*="//;s/"//' >> js_urls.txt

# Fetch each bundle
mkdir -p bundles
while IFS= read -r url; do
  FULL_URL="${url}"
  [[ "$url" != http* ]] && FULL_URL="${TARGET}${url}"
  FILENAME=$(echo "$url" | sed 's/[\/:]/_/g')
  curl -sk "$FULL_URL" -o "bundles/${FILENAME}"
  echo "Downloaded: ${FILENAME} ($(wc -c < "bundles/${FILENAME}") bytes)"
done < js_urls.txt

# Look for dynamically loaded chunks (webpack jsonp)
grep -ohP 'static/js/[0-9]+\.[a-f0-9]+\.chunk\.js' bundles/* | sort -u > dynamic_chunks.txt

# Check for webpack stats / build manifests
for manifest in "asset-manifest.json" "manifest.json" "build-manifest.json" \
  "webpack-manifest.json" "_next/static/buildManifest.js"; do
  STATUS=$(curl -sk -o /dev/null -w "%{http_code}" "${TARGET}/${manifest}")
  [[ "$STATUS" == "200" ]] && echo "FOUND: ${manifest}"
done
```

### Phase 3 — Source Map Discovery and Extraction

Source maps can reveal the entire original source code of the application.

```bash
# Check each JS file for sourceMappingURL
for bundle in bundles/*; do
  MAPREF=$(grep -oP '//# sourceMappingURL=\K.*' "$bundle" 2>/dev/null)
  if [[ -n "$MAPREF" ]]; then
    echo "Source map reference in $(basename $bundle): ${MAPREF}"
    # Fetch the source map
    if [[ "$MAPREF" == http* ]]; then
      curl -sk "$MAPREF" -o "bundles/$(basename $bundle).map"
    else
      curl -sk "${TARGET}/${MAPREF}" -o "bundles/$(basename $bundle).map"
    fi
  fi
done

# Try appending .map to each JS URL
while IFS= read -r url; do
  FULL_URL="${url}"
  [[ "$url" != http* ]] && FULL_URL="${TARGET}${url}"
  STATUS=$(curl -sk -o /dev/null -w "%{http_code}" "${FULL_URL}.map")
  [[ "$STATUS" == "200" ]] && echo "SOURCE MAP: ${FULL_URL}.map"
done < js_urls.txt

# Extract original sources from a source map
node -e "
const fs = require('fs');
const { SourceMapConsumer } = require('source-map');
const raw = fs.readFileSync('bundles/main.js.map', 'utf8');
const map = JSON.parse(raw);
console.log('Sources:');
map.sources.forEach(s => console.log('  ' + s));
// Extract individual files
if (map.sourcesContent) {
  map.sources.forEach((s, i) => {
    const dir = 'extracted/' + s.replace(/[^/]*$/, '');
    fs.mkdirSync(dir, {recursive: true});
    fs.writeFileSync('extracted/' + s, map.sourcesContent[i] || '');
  });
  console.log('Extracted ' + map.sources.length + ' files to extracted/');
}
"
```

### Phase 4 — Client-Side Routing Extraction

Map all routes the application exposes to understand its feature surface.

```bash
# React Router patterns
grep -ohP "path:\s*['\"][^'\"]+['\"]" bundles/* | sort -u
grep -ohP "path=['\"][^'\"]+['\"]" bundles/* | sort -u

# Angular route definitions
grep -ohP "path:\s*['\"][^'\"]*['\"]" bundles/* | sort -u
grep -ohP "loadChildren:\s*['\"][^'\"]*['\"]" bundles/* | sort -u

# Vue Router patterns
grep -ohP "path:\s*['\"/][^'\"]*['\"]" bundles/* | sort -u

# Generic path pattern extraction
grep -ohP "['\"]\/[a-zA-Z0-9_/-]+['\"]" bundles/* | sort -u | \
  grep -vE '\.(js|css|png|jpg|svg|ico|woff)' > extracted_routes.txt

# Next.js page routes from build manifest
curl -sk "${TARGET}/_next/static/$(grep -oP '_buildManifest.js' index.html | head -1)" | \
  grep -oP '"[^"]*"' | sort -u
```

### Phase 5 — API Call Mapping

Extract all API endpoints the frontend communicates with.

```bash
# Use LinkFinder on each bundle
for bundle in bundles/*; do
  python3 -m linkfinder -i "$bundle" -o cli 2>/dev/null
done | sort -u > api_endpoints.txt

# Use jsluice for comprehensive URL extraction
for bundle in bundles/*; do
  jsluice urls < "$bundle" 2>/dev/null
done | jq -r '.url' | sort -u >> api_endpoints.txt

# Manual grep for fetch/axios/XMLHttpRequest patterns
grep -ohP '(?:fetch|axios\.\w+|\.get|\.post|\.put|\.delete|\.patch)\s*\(\s*[`"'"'"'][^`"'"'"']+[`"'"'"']' \
  bundles/* | sort -u > fetch_calls.txt

# Extract GraphQL operation names from bundles
grep -ohP '(?:query|mutation|subscription)\s+\w+' bundles/* | sort -u

# Find base URL configurations
grep -ohP '(?:baseURL|BASE_URL|API_URL|apiUrl|apiBase|baseUrl)\s*[:=]\s*[`"'"'"'][^`"'"'"']+' \
  bundles/* | sort -u
```

### Phase 6 — State Management and Sensitive Data Inspection

Examine client-side state management for data model insights.

```bash
# Redux action types and reducer names
grep -ohP '(?:type:\s*["\x27]|dispatch\(\{type:\s*["\x27])[A-Z_]+' bundles/* | sort -u

# Vuex store module names
grep -ohP 'modules:\s*\{[^}]+\}' bundles/* | head -20

# Environment variables baked into bundles
grep -ohP '(?:process\.env\.\w+|REACT_APP_\w+|VUE_APP_\w+|NEXT_PUBLIC_\w+|VITE_\w+)' \
  bundles/* | sort -u

# Hardcoded secrets and tokens
grep -iohP '(?:api[_-]?key|secret|token|password|auth|credential)[\s:="'"'"']+[a-zA-Z0-9_\-/.+=]{8,}' \
  bundles/* | sort -u

# Check for debug flags
grep -ohP '(?:debug|devMode|isDev|isDebug|enableDebug)\s*[:=]\s*(?:true|!0|1)' bundles/*

# Beautify key bundles for deeper manual analysis
for bundle in bundles/*main* bundles/*app* bundles/*vendor*; do
  [[ -f "$bundle" ]] && prettier --parser babel "$bundle" > "${bundle}.pretty" 2>/dev/null
done

# Webpack chunk analysis with webpack-exploder
# Extract and analyze individual webpack modules/chunks
webpack-exploder bundles/main.js -o webpack-modules/
# Review extracted modules for hidden routes and configurations
grep -rn "path\|route\|api\|admin" webpack-modules/ | head -50
```

### Phase 7 — Vulnerable Library Detection and Reporting

Identify known-vulnerable JavaScript libraries and compile findings.

```bash
# Run retire.js against all bundles
retire --jspath bundles/ --outputformat json > retire_results.json 2>/dev/null
jq '.data[] | .results[] | {component: .component, version: .version, severity: .vulnerabilities[].severity}' \
  retire_results.json

# Check for known vulnerable library versions in bundle contents
grep -ohP '(?:jquery|angular|react|lodash|moment|bootstrap)[./](\d+\.\d+\.\d+)' bundles/* | sort -u

# Compile final report
cat <<REPORT > spa_recon_report.txt
=== SPA Reconnaissance Report ===
Target: ${TARGET}
Framework: [detected framework]
Routes discovered: $(wc -l < extracted_routes.txt)
API endpoints: $(wc -l < api_endpoints.txt)
Source maps found: $(ls bundles/*.map 2>/dev/null | wc -l)
Vulnerable libraries: $(jq '.data | length' retire_results.json 2>/dev/null || echo 0)
REPORT
```

## Quick Reference

| Task | Command / Tool |
|---|---|
| Framework detection | DOM markers + header inspection |
| SPA headless crawl | `katana -u URL -hl -jc -d 5` |
| JS endpoint extract | `python3 -m linkfinder -i URL -d -o cli` |
| Webpack chunk analysis | `webpack-exploder bundle.js -o modules/` |
| Bundle download | `curl` with extracted `<script>` paths |
| Source map extraction | Append `.map` to JS URLs; parse with `source-map` |
| Route extraction | `grep` for path definitions in bundles |
| API endpoint mapping | `linkfinder` and `jsluice` |
| Secret scanning | `grep` for API keys, tokens, env vars |
| Vuln library scan | `retire --jspath bundles/` |
| Bundle beautification | `prettier --parser babel` |

## Recommended Tools

| Tool | Purpose | Install |
|------|---------|---------|
| **jsluice** | JS extraction of URLs and secrets | `go install github.com/BishopFox/jsluice/cmd/jsluice@latest` |
| **xnLinkFinder** | Endpoint discovery from JS and pages | `pip3 install xnLinkFinder` |

> See `/skills/00-tools-reference/SKILL.md` for full tool documentation.

## Constraints

- Only analyze targets within your authorized scope
- Source map extraction exposes application source code; handle with appropriate confidentiality
- Headless browser actions generate real network traffic; monitor for unintended requests
- Large webpack bundles can be tens of megabytes; ensure adequate disk space
- Beautifying minified code is CPU-intensive; limit to key bundles
- Some SPAs use code splitting with hundreds of chunks; prioritize main/app/vendor bundles first
- Client-side routing extraction may include internal or admin routes that require authentication
- Do not attempt to access admin routes discovered through bundle analysis without authorization
- Environment variables baked into production bundles are intentionally public, but may still indicate
  misconfiguration when they contain sensitive values
