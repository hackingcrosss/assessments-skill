---
name: web-technology-stack-profiling
description: >
  Full stack fingerprinting covering frontend framework, backend language, web server,
  database, caching layer, CDN, CI/CD, and WAF. Combines Wappalyzer, WhatWeb, and
  BuiltWith techniques.
  Use when profiling the complete technology stack of a web application target.
---

# Web Technology Stack Profiling

## Purpose

Build a comprehensive technology profile of a target web application by identifying
every layer of its stack — from frontend frameworks and CDN providers down to backend
languages, databases, and security infrastructure. Accurate stack profiling directs
vulnerability research, exploit selection, and attack surface mapping to the
technologies actually in use.

## Prerequisites

- **Wappalyzer CLI** — Technology detection (`npm install -g wappalyzer`)
- **WhatWeb** — Web scanner and fingerprinter (`apt install whatweb`)
- **webanalyze** — Wappalyzer-compatible CLI (`go install github.com/rverton/webanalyze/cmd/webanalyze@latest`)
- **wafw00f** — WAF fingerprinting (`pip install wafw00f`)
- **curl** — HTTP header and response analysis
- **nmap** — Service and version detection
- **dig / host** — DNS record inspection
- **Shodan CLI** — Passive infrastructure intelligence (`pip install shodan`)
- **censys** — Certificate and host analysis (`pip install censys`)

## Core Workflow

### Phase 1 — Initial HTTP Fingerprinting

Collect raw HTTP response data that reveals server-side technologies.

```bash
TARGET="https://target.example.com"

# Full response headers
curl -sk -I "${TARGET}/" | tee headers.txt

# Key headers to inspect
grep -iE "^(server|x-powered-by|x-aspnet|x-generator|x-drupal|x-framework|x-runtime|x-version|via|x-cdn|x-cache|x-varnish|x-amz|cf-ray|x-vercel|x-netlify):" headers.txt

# Cookie names reveal frameworks
curl -sk -I "${TARGET}/" | grep -iE "^set-cookie:" | \
  grep -ioE "(PHPSESSID|JSESSIONID|ASP\.NET_SessionId|csrftoken|_rails_session|connect\.sid|laravel_session|XSRF-TOKEN|wordpress_|wp-settings)"

# Collect the full initial response for analysis
curl -sk "${TARGET}/" -D response_headers.txt -o response_body.html
```

### Phase 2 — Automated Technology Detection

Run automated fingerprinting tools for broad coverage.

```bash
# Wappalyzer CLI scan
wappalyzer "${TARGET}" 2>/dev/null | jq . > wappalyzer_results.json

# WhatWeb with aggression level 3 (stealthy but thorough)
whatweb -a 3 "${TARGET}" --log-json whatweb_results.json

# webanalyze (uses Wappalyzer rules, faster for batch scanning)
webanalyze -host "${TARGET}" -output json > webanalyze_results.json 2>/dev/null

# Parse combined results
echo "=== Wappalyzer ===" && jq '.technologies[].name' wappalyzer_results.json 2>/dev/null
echo "=== WhatWeb ===" && jq '.[].plugins | keys[]' whatweb_results.json 2>/dev/null
```

### Phase 3 — Backend Language and Framework Identification

Narrow down the server-side technology through behavioral analysis.

```bash
# Extension probing to identify backend language
EXTENSIONS=("php" "asp" "aspx" "jsp" "do" "action" "py" "rb" "pl" "cfm")
for ext in "${EXTENSIONS[@]}"; do
  STATUS=$(curl -sk -o /dev/null -w "%{http_code}" "${TARGET}/index.${ext}")
  [[ "$STATUS" != "404" ]] && echo "index.${ext} -> ${STATUS}"
done

# Default file detection
DEFAULT_FILES=(
  "wp-login.php" "administrator/" "wp-admin/" "jmx-console/"
  "elmah.axd" "phpinfo.php" "server-status" "server-info"
  "web.config" ".env" "composer.json" "package.json" "Gemfile"
  "requirements.txt" "pom.xml" "build.gradle"
)
for file in "${DEFAULT_FILES[@]}"; do
  STATUS=$(curl -sk -o /dev/null -w "%{http_code}" "${TARGET}/${file}")
  [[ "$STATUS" != "404" ]] && echo "${file} -> ${STATUS}"
done

# Error page analysis for framework disclosure
curl -sk "${TARGET}/nonexistent-$(date +%s)" -o error_page.html
grep -iE "(laravel|django|flask|rails|spring|express|asp\.net|symfony|codeigniter|yii|cakephp)" error_page.html

# HTTP method response differences
curl -sk -X OPTIONS "${TARGET}/" -I | grep -i "allow:"
curl -sk -X TRACE "${TARGET}/" -I | head -5
```

### Phase 4 — Web Server and Infrastructure Identification

Determine the web server, reverse proxy, load balancer, and hosting provider.

```bash
# Nmap service scan on web ports
nmap -sV -p 80,443,8080,8443 -oN nmap_service.txt target.example.com

# DNS records for infrastructure clues
dig target.example.com ANY +noall +answer
dig target.example.com TXT +short
dig _dmarc.target.example.com TXT +short

# Check for cloud provider via IP lookup
IP=$(dig +short target.example.com | tail -1)
whois "$IP" | grep -iE "org-name|orgname|netname|descr" | head -5

# Shodan lookup for passive intelligence
shodan host "$IP" 2>/dev/null

# SSL/TLS certificate analysis
echo | openssl s_client -connect target.example.com:443 -servername target.example.com 2>/dev/null | \
  openssl x509 -noout -issuer -subject -dates -text 2>/dev/null | \
  grep -iE "issuer|subject|dns|organization"

# Censys certificate search
censys search "target.example.com" --index-type hosts 2>/dev/null | head -20
```

### Phase 5 — CDN and Caching Layer Detection

Identify content delivery networks and caching infrastructure.

```bash
# CDN detection via headers
curl -sk -I "${TARGET}/" | grep -iE "^(cf-ray|x-cdn|x-cache|x-amz-cf|x-akamai|x-fastly|x-vercel|server: cloudflare|server: AmazonS3|x-served-by|x-timer|x-edge)"

# Multiple origin resolution to detect CDN IPs
for ns in 8.8.8.8 1.1.1.1 9.9.9.9; do
  echo "DNS via ${ns}:"
  dig @${ns} target.example.com +short
done

# Cache behavior analysis
curl -sk -I "${TARGET}/static/main.js" | grep -iE "^(cache-control|age|x-cache|cf-cache-status|x-varnish|via|etag|last-modified|expires):"

# CDN bypass attempt via direct IP
curl -sk -I "https://${IP}/" -H "Host: target.example.com" | head -20

# Check for edge/origin separation
curl -sk -I "${TARGET}/" -H "Pragma: no-cache" -H "Cache-Control: no-cache" | \
  diff - <(curl -sk -I "${TARGET}/") || echo "Different responses with cache bypass"
```

### Phase 6 — WAF and Security Infrastructure Detection

Identify web application firewalls and security layers.

```bash
# wafw00f automated detection
wafw00f "${TARGET}" -o wafw00f_results.txt

# Manual WAF detection via malicious payload responses
# Compare response for normal vs suspicious requests
NORMAL=$(curl -sk -o /dev/null -w "%{http_code}:%{size_download}" "${TARGET}/")
MALICIOUS=$(curl -sk -o /dev/null -w "%{http_code}:%{size_download}" \
  "${TARGET}/?id=1' OR '1'='1")
echo "Normal: ${NORMAL}, Suspicious: ${MALICIOUS}"

# Check for WAF-specific headers and cookies
curl -sk -I "${TARGET}/?test=<script>alert(1)</script>" | \
  grep -iE "^(x-sucuri|x-distil|x-cdn77|cf-ray|x-anodot|server: imunify|x-waf|x-firewall)"

# Rate limit detection
for i in $(seq 1 30); do
  STATUS=$(curl -sk -o /dev/null -w "%{http_code}" "${TARGET}/")
  echo "Request ${i}: ${STATUS}"
  [[ "$STATUS" == "429" || "$STATUS" == "403" ]] && break
done

# Bot protection detection
curl -sk -A "Mozilla/5.0 (compatible; Googlebot/2.1)" "${TARGET}/" -o /dev/null -w "%{http_code}\n"
curl -sk -A "sqlmap/1.0" "${TARGET}/" -o /dev/null -w "%{http_code}\n"
```

### Phase 7 — Consolidation and Stack Profile Report

Compile all findings into a structured technology profile.

```bash
cat <<'PROFILE' > stack_profile.json
{
  "target": "TARGET_PLACEHOLDER",
  "scan_date": "DATE_PLACEHOLDER",
  "frontend": {
    "framework": "",
    "js_libraries": [],
    "css_framework": "",
    "build_tool": ""
  },
  "backend": {
    "language": "",
    "framework": "",
    "web_server": "",
    "application_server": ""
  },
  "infrastructure": {
    "hosting_provider": "",
    "cdn": "",
    "waf": "",
    "load_balancer": "",
    "dns_provider": ""
  },
  "data": {
    "database": "",
    "caching": "",
    "search_engine": "",
    "message_queue": ""
  },
  "security": {
    "tls_version": "",
    "certificate_issuer": "",
    "hsts": false,
    "csp_present": false,
    "waf_detected": ""
  },
  "confidence_notes": []
}
PROFILE

# Populate with detected values from prior phases and validate
# Cross-reference Wappalyzer, WhatWeb, and manual findings for accuracy
```

## Quick Reference

| Task | Command / Tool |
|---|---|
| Automated fingerprint | `wappalyzer URL` / `whatweb -a 3 URL` |
| WAF detection | `wafw00f URL` |
| Service scan | `nmap -sV -p 80,443 host` |
| Header analysis | `curl -sk -I URL` |
| DNS recon | `dig host ANY` |
| CDN detection | Inspect CF-Ray, X-Cache, Via headers |
| SSL cert analysis | `openssl s_client` + `x509` |
| Passive intel | `shodan host IP` |

## Constraints

- Aggressive scanning (WhatWeb -a 4, nmap -A) generates significant traffic; match aggression to engagement rules
- WAF probing with malicious payloads may trigger blocks; perform early to avoid tainting IP reputation
- Automated tools have false positives; always cross-reference findings from multiple sources
- CDN bypass via direct IP access may violate scope if the origin server is managed by a different party
- Shodan and Censys queries are passive and generally safe but may reveal infrastructure you are not authorized to test
- Cookie-based framework detection can be misleading if the application uses custom session names
- TLS certificate details from CT logs may expose related subdomains; verify scope before expanding
- Version-specific vulnerability lookups require accurate version numbers; avoid assumptions from header data alone
