---
name: web-archive-mining
description: >
  Wayback Machine CDX API, waybackurls tool, gau (GetAllURLs), historical URL analysis,
  finding removed pages/endpoints, JS file history, parameter discovery from archives.
  Use when mining web archives for historical endpoints, removed pages, or parameter discovery.
---

# Web Archive Mining

## Purpose

Web archives preserve historical snapshots of websites, including pages, endpoints, JavaScript
files, and parameters that have been removed from the current live site. Mining these archives
reveals deprecated API endpoints that may still be functional, removed admin panels, old JavaScript
files containing secrets, historical parameter names useful for fuzzing, and application structure
that has evolved over time. Archive data often exposes what developers thought they had deleted.

## Prerequisites

- **waybackurls**: `go install github.com/tomnomnom/waybackurls@latest`
- **gau** (GetAllURLs): `go install github.com/lc/gau/v2/cmd/gau@latest`
- **waymore**: `pip install waymore` or `git clone https://github.com/xnl-h4ck3r/waymore.git`
- **curl**: For direct CDX API queries
- **unfurl**: `go install github.com/tomnomnom/unfurl@latest`
- **anew**: `go install github.com/tomnomnom/anew@latest`
- **Python 3**: For custom archive processing scripts
- **jq**: `sudo apt install jq`
- **Target domain list**: Domains and subdomains to mine

## Core Workflow

### Phase 1: Wayback Machine URL Collection

Extract all archived URLs for the target domain from the Wayback Machine.

```bash
# waybackurls - simple and fast
waybackurls <target-domain> > wayback-urls.txt

# waybackurls with subdomains
waybackurls *.<target-domain> > wayback-urls-all.txt

# waybackurls with timestamp information
waybackurls -dates <target-domain> > wayback-urls-dated.txt

# Direct CDX API query
curl -s "https://web.archive.org/cdx/search/cdx?url=*.<target-domain>/*&output=json&fl=original,statuscode,timestamp&collapse=urlkey" | \
  python3 -c "import json,sys; [print(r[0]) for r in json.load(sys.stdin)[1:]]" > cdx-urls.txt

# CDX API with filters
# Only successful responses
curl -s "https://web.archive.org/cdx/search/cdx?url=<target-domain>/*&output=text&fl=original&filter=statuscode:200&collapse=urlkey"

# CDX API with date range
curl -s "https://web.archive.org/cdx/search/cdx?url=<target-domain>/*&output=text&fl=original,timestamp&from=20200101&to=20231231&collapse=urlkey"

# CDX API for specific file types
curl -s "https://web.archive.org/cdx/search/cdx?url=<target-domain>/*&output=text&fl=original&filter=mimetype:application/javascript&collapse=urlkey"

# Batch subdomain archive mining
while read subdomain; do
  echo "Mining: $subdomain"
  waybackurls "$subdomain" >> all-wayback-urls.txt
done < subdomains.txt
sort -u all-wayback-urls.txt -o all-wayback-urls.txt
```

### Phase 2: Multi-Source URL Collection with gau

gau aggregates URLs from Wayback Machine, Common Crawl, AlienVault OTX, and URLScan.

```bash
# gau basic usage
gau <target-domain> > gau-urls.txt

# gau with all providers
gau --providers wayback,commoncrawl,otx,urlscan <target-domain> > gau-urls.txt

# gau with subdomain inclusion
gau --subs <target-domain> > gau-urls-subs.txt

# gau with output filtering by extension
gau <target-domain> | grep -iE "\.(js|json|xml|config|yaml|yml|env|bak|old|sql|log)$" > gau-interesting-extensions.txt

# gau with date filtering
gau --from 202001 --to 202312 <target-domain> > gau-urls-daterange.txt

# gau with thread control
gau --threads 5 <target-domain> > gau-urls.txt

# Combine waybackurls and gau, deduplicate
cat wayback-urls.txt gau-urls.txt | sort -u > all-archive-urls.txt

# waymore - comprehensive archive mining
python3 waymore.py -i <target-domain> -mode U -oU waymore-urls.txt

# waymore with response body downloading
python3 waymore.py -i <target-domain> -mode R -oR waymore-responses/

# waymore configuration
python3 waymore.py -i <target-domain> -mode U -oU waymore-urls.txt -t 10 -p 5
```

### Phase 2b: Live Crawling with Katana and Gospider

Complement archive data with live crawling to capture current endpoints that archives may miss.

```bash
# Katana for JS-aware live crawling alongside archive mining
katana -u "https://<target-domain>" -d 5 -jc -o katana-live-urls.txt

# Katana headless mode for SPA/JS-heavy sites
katana -u "https://<target-domain>" -d 3 -jc -hl -o katana-headless-urls.txt

# Katana with field selection for clean output
katana -u "https://<target-domain>" -d 3 -jc -f url -ef css,png,jpg,svg,gif,ico,woff -o katana-clean-urls.txt

# Gospider for JS-aware crawling with link parsing
gospider -s "https://<target-domain>" -d 3 -t 10 --js --sitemap --robots -o gospider-output/

# Gospider with concurrent sites
gospider -S targets.txt -d 3 -t 5 --js -o gospider-multi/

# Combine live crawl results with archive data
cat katana-live-urls.txt gospider-output/* gau-urls.txt wayback-urls.txt | sort -u > all-combined-urls.txt
```

### Phase 3: URL Analysis and Categorization

Process collected URLs to identify high-value targets.

```bash
# Count URLs by extension
cat all-archive-urls.txt | unfurl format '%p' | grep -oP '\.[a-z0-9]+$' | sort | uniq -c | sort -rn | head -30

# Extract unique paths
cat all-archive-urls.txt | unfurl format '%p' | sort -u > unique-paths.txt

# Extract parameters
cat all-archive-urls.txt | unfurl keys | sort | uniq -c | sort -rn > parameter-frequency.txt

# Extract unique parameter names
cat all-archive-urls.txt | unfurl keys | sort -u > unique-params.txt

# Find API endpoints
grep -iE "/(api|v[0-9]|rest|graphql|json|xml)" all-archive-urls.txt | sort -u > api-endpoints.txt

# Find admin/backend URLs
grep -iE "/(admin|dashboard|manage|control|panel|backend|cms|wp-admin|phpmyadmin)" all-archive-urls.txt | sort -u > admin-urls.txt

# Find authentication endpoints
grep -iE "/(login|logout|signin|signup|register|auth|oauth|sso|forgot|reset|password)" all-archive-urls.txt | sort -u > auth-urls.txt

# Find file upload/download endpoints
grep -iE "/(upload|download|file|export|import|attach|document)" all-archive-urls.txt | sort -u > file-endpoints.txt

# Find configuration and sensitive files
grep -iE "\.(env|config|conf|ini|yml|yaml|json|xml|sql|bak|backup|old|orig|swp|log|git)" all-archive-urls.txt | sort -u > sensitive-files.txt

# Find JavaScript files
grep -iE "\.js(\?|$)" all-archive-urls.txt | sort -u > js-files.txt

# Find potential secrets in URL parameters
grep -iE "(key|token|secret|password|api_key|apikey|auth|access|session|jwt)" all-archive-urls.txt | sort -u > potential-secrets-in-urls.txt

# Domain and subdomain extraction from URLs
cat all-archive-urls.txt | unfurl format '%d' | sort -u > domains-from-archives.txt
```

### Phase 4: Historical Page Retrieval

Download and analyze archived versions of interesting pages.

```bash
# Retrieve specific archived page
curl -s "https://web.archive.org/web/2022/https://<target-domain>/admin/" | head -100

# Get the latest available snapshot
curl -sI "https://web.archive.org/web/https://<target-domain>/removed-page" | grep "Location"

# Download archived JavaScript file
curl -sL "https://web.archive.org/web/2022/https://<target-domain>/static/app.js" -o archived-app.js

# Compare archived JS with current
curl -s "https://<target-domain>/static/app.js" -o current-app.js
diff archived-app.js current-app.js

# Retrieve multiple timestamps of the same page
curl -s "https://web.archive.org/cdx/search/cdx?url=<target-domain>/interesting-page&output=json&fl=timestamp" | \
  python3 -c "import json,sys; [print(r[0]) for r in json.load(sys.stdin)[1:]]" | while read ts; do
  echo "=== Timestamp: $ts ==="
  curl -s "https://web.archive.org/web/${ts}/https://<target-domain>/interesting-page" | head -30
  echo ""
done

# Download robots.txt history
for year in 2018 2019 2020 2021 2022 2023; do
  echo "=== $year ==="
  curl -s "https://web.archive.org/web/${year}/https://<target-domain>/robots.txt"
  echo ""
done > robots-history.txt

# Download archived sitemap.xml
curl -s "https://web.archive.org/web/2022/https://<target-domain>/sitemap.xml" | \
  grep -oP '<loc>\K[^<]+' > historical-sitemap-urls.txt

# Find pages that existed but are now 404
while read url; do
  status=$(curl -s -o /dev/null -w "%{http_code}" "$url" 2>/dev/null)
  if [ "$status" = "404" ] || [ "$status" = "403" ]; then
    echo "REMOVED: $url (now $status)"
  fi
done < <(head -200 unique-paths.txt | while read path; do echo "https://<target-domain>$path"; done) > removed-pages.txt
```

### Phase 5: JavaScript File History Mining

Analyze historical JavaScript files for secrets and endpoints that may have been removed.

```bash
# Get all archived versions of a JS file
curl -s "https://web.archive.org/cdx/search/cdx?url=<target-domain>/static/app.js&output=json&fl=timestamp,digest&collapse=digest" | \
  python3 -c "import json,sys; [print(r[0],r[1]) for r in json.load(sys.stdin)[1:]]"

# Download unique versions of JS files
mkdir -p archived-js
curl -s "https://web.archive.org/cdx/search/cdx?url=<target-domain>/*.js&output=json&fl=original,timestamp,digest&collapse=digest" | \
  python3 -c "
import json, sys
data = json.load(sys.stdin)
for row in data[1:]:
    url, ts, digest = row
    print(f'{ts} {digest} {url}')
" | head -50 | while read ts digest url; do
  filename="archived-js/${ts}_${digest}.js"
  curl -sL "https://web.archive.org/web/${ts}id_/${url}" -o "$filename"
  echo "Downloaded: $filename"
done

# Search archived JS for secrets
for file in archived-js/*.js; do
  secrets=$(grep -oP '(AKIA[0-9A-Z]{16}|AIza[0-9A-Za-z_-]{35}|sk_(test|live)_[a-zA-Z0-9]+|xox[bpors]-[0-9a-zA-Z-]+)' "$file" 2>/dev/null)
  if [ -n "$secrets" ]; then
    echo "SECRETS IN: $file"
    echo "$secrets"
  fi
done

# Search archived JS for endpoints not in current version
for file in archived-js/*.js; do
  grep -oP '["'\''](/api/[a-zA-Z0-9._/-]+)["'\'']' "$file" 2>/dev/null
done | sort -u > archived-api-endpoints.txt

# Compare archived endpoints with current
comm -23 <(sort archived-api-endpoints.txt) <(sort current-api-endpoints.txt) > removed-api-endpoints.txt
```

### Phase 6: Parameter Discovery and Fuzzing Preparation

Extract parameters from archived URLs for comprehensive parameter fuzzing.

```bash
# Extract all unique parameters
cat all-archive-urls.txt | unfurl keys | sort -u > all-params.txt

# Extract parameter key-value pairs
cat all-archive-urls.txt | unfurl keypairs | sort -u > all-param-values.txt

# Find parameters by frequency (most common = most interesting)
cat all-archive-urls.txt | unfurl keys | sort | uniq -c | sort -rn | head -50

# Extract parameters per endpoint
cat all-archive-urls.txt | while read url; do
  path=$(echo "$url" | unfurl format '%p')
  params=$(echo "$url" | unfurl keys | tr '\n' ',')
  if [ -n "$params" ]; then
    echo "$path: $params"
  fi
done | sort -u > endpoint-params.txt

# Generate Arjun-compatible parameter wordlist
cat all-params.txt > arjun-params.txt

# Find hidden parameters (appear in archives but not current site)
# Extract params from archived URLs for a specific endpoint
grep "/api/users" all-archive-urls.txt | unfurl keys | sort -u > archived-api-users-params.txt

# Extract interesting parameter patterns
grep -iE "(id|user|email|role|admin|debug|test|verbose|internal|token|key|secret)" all-params.txt

# Generate parameterized URL list for testing
cat all-archive-urls.txt | grep "?" | unfurl format '%s://%d%p' | sort -u > parameterized-paths.txt
```

### Phase 7: Results Consolidation

```bash
# Generate comprehensive archive mining report
echo "=== Web Archive Mining Report ===" > archive-report.txt
echo "Target: <target-domain>" >> archive-report.txt
echo "Date: $(date)" >> archive-report.txt
echo "" >> archive-report.txt

echo "--- URL Statistics ---" >> archive-report.txt
echo "Total archived URLs: $(wc -l < all-archive-urls.txt)" >> archive-report.txt
echo "Unique paths: $(wc -l < unique-paths.txt)" >> archive-report.txt
echo "Unique parameters: $(wc -l < all-params.txt)" >> archive-report.txt
echo "API endpoints: $(wc -l < api-endpoints.txt 2>/dev/null)" >> archive-report.txt
echo "Admin URLs: $(wc -l < admin-urls.txt 2>/dev/null)" >> archive-report.txt
echo "JS files: $(wc -l < js-files.txt 2>/dev/null)" >> archive-report.txt
echo "Sensitive files: $(wc -l < sensitive-files.txt 2>/dev/null)" >> archive-report.txt
echo "" >> archive-report.txt

echo "--- High-Value Findings ---" >> archive-report.txt
echo "Removed pages (now 404):" >> archive-report.txt
cat removed-pages.txt >> archive-report.txt 2>/dev/null
echo "" >> archive-report.txt
echo "Removed API endpoints:" >> archive-report.txt
cat removed-api-endpoints.txt >> archive-report.txt 2>/dev/null
echo "" >> archive-report.txt
echo "Secrets found in archived JS:" >> archive-report.txt
# Include JS secret findings
echo "" >> archive-report.txt

echo "--- Parameter Wordlist ---" >> archive-report.txt
echo "Top 20 parameters:" >> archive-report.txt
head -20 parameter-frequency.txt >> archive-report.txt 2>/dev/null

# Create actionable target lists
echo "" >> archive-report.txt
echo "--- Actionable Target Lists ---" >> archive-report.txt
echo "Files generated:" >> archive-report.txt
echo "  - removed-pages.txt: Pages to test if still accessible via other methods" >> archive-report.txt
echo "  - removed-api-endpoints.txt: API endpoints to test if still functional" >> archive-report.txt
echo "  - all-params.txt: Parameter wordlist for fuzzing" >> archive-report.txt
echo "  - sensitive-files.txt: Potentially sensitive files to check" >> archive-report.txt
echo "  - admin-urls.txt: Admin interfaces to test" >> archive-report.txt
```

## Quick Reference

| Task | Command |
|------|---------|
| Wayback URLs | `waybackurls <domain>` |
| Multi-source URLs | `gau <domain>` |
| Katana live crawl | `katana -u URL -d 5 -jc` |
| Gospider JS-aware crawl | `gospider -s URL -d 3 --js` |
| CDX API query | `curl "https://web.archive.org/cdx/search/cdx?url=<domain>/*&output=text"` |
| waymore comprehensive | `python3 waymore.py -i <domain> -mode U` |
| Extract parameters | `cat urls.txt \| unfurl keys \| sort -u` |
| Find API endpoints | `grep -iE "/api/" urls.txt` |
| Historical robots.txt | `curl "https://web.archive.org/web/2022/https://<domain>/robots.txt"` |
| Find removed pages | Compare archived URLs against current 404 responses |
| JS file history | CDX API with `collapse=digest` for unique versions |
| Parameter frequency | `cat urls.txt \| unfurl keys \| sort \| uniq -c \| sort -rn` |

## Recommended Tools

| Tool | Purpose | Install |
|------|---------|---------|
| **waymore** | Enhanced wayback fetching | `pip3 install waymore` |
| **anew** | Deduplicate lines | `go install github.com/tomnomnom/anew@latest` |
| **uro** | URL declutter | `pip3 install uro` |
| **unfurl** | URL component extraction | `go install github.com/tomnomnom/unfurl@latest` |

> See `/skills/00-tools-reference/SKILL.md` for full tool documentation.

## Constraints

- **Rate limiting**: Wayback Machine CDX API and web.archive.org rate-limit requests; add delays
- **Incomplete archives**: Not all pages are archived; coverage depends on crawler frequency
- **Stale data**: Archived content may be very outdated; validate against current state
- **Large datasets**: Popular domains can have millions of archived URLs; filter and sample
- **JavaScript rendering**: Wayback Machine may not have rendered JavaScript-heavy pages completely
- **Robots.txt compliance**: Archives may have respected robots.txt exclusions, missing blocked content
- **CDN URLs**: Archives may contain CDN-specific URLs that do not work directly
- **Legal considerations**: Accessing archived content is generally legal, but verify with engagement rules
- **Parameter context**: Extracted parameters need endpoint context to be useful for testing
- **False positives**: Archived URLs may reference endpoints that never existed (e.g., from JS string matching)
