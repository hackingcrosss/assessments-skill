---
name: sitemap-rss-feed-recon
description: >
  Deep sitemap.xml parsing including nested sitemaps, RSS/Atom feed analysis,
  URL extraction, content change frequency analysis, hidden path discovery via
  feed entries, and sitemap index enumeration.
  Use when performing reconnaissance through sitemap and feed analysis of web applications.
---

# Sitemap and RSS Feed Reconnaissance

## Purpose

Extract intelligence from sitemaps, RSS feeds, and Atom feeds that web applications
publish for search engines and content syndication. These structured data sources
enumerate URLs that the application considers indexable — including pages that may
not be linked from the main navigation, archived content with different security
postures, API documentation paths, and administrative interfaces accidentally exposed
to crawlers. Sitemaps and feeds are low-noise, high-signal reconnaissance sources.

## Prerequisites

- **curl** — HTTP retrieval of sitemaps and feeds
- **xmllint** — XML parsing and XPath queries (`apt install libxml2-utils`)
- **jq** — JSON parsing (for JSON sitemaps and feed formats)
- **xsltproc** — XML transformation (optional, for complex feed parsing)
- **httpx** — Parallel URL validation
- **unfurl** — URL parsing and extraction (`go install github.com/tomnomnom/unfurl@latest`)
- **grep / ripgrep / awk / sort** — Text processing utilities
- Spreadsheet or analysis tool for change frequency analysis

## Core Workflow

### Phase 1 — Sitemap Discovery

Locate all sitemaps through standard paths, robots.txt references, and common patterns.

```bash
TARGET="https://target.example.com"
mkdir -p sitemap_recon

# Standard sitemap locations
SITEMAP_PATHS=(
  "/sitemap.xml"
  "/sitemap_index.xml"
  "/sitemap-index.xml"
  "/sitemapindex.xml"
  "/sitemap/"
  "/sitemap.xml.gz"
  "/sitemap1.xml"
  "/sitemap_1.xml"
  "/post-sitemap.xml"
  "/page-sitemap.xml"
  "/category-sitemap.xml"
  "/product-sitemap.xml"
  "/news-sitemap.xml"
  "/video-sitemap.xml"
  "/image-sitemap.xml"
  "/wp-sitemap.xml"
  "/wp-sitemap-posts-post-1.xml"
  "/wp-sitemap-posts-page-1.xml"
  "/sitemap_news.xml"
  "/sitemaps/sitemap.xml"
  "/main-sitemap.xml"
  "/.sitemap.xml"
)

echo "=== Sitemap Discovery ==="
for path in "${SITEMAP_PATHS[@]}"; do
  STATUS=$(curl -sk -o /dev/null -w "%{http_code}" "${TARGET}${path}")
  if [[ "$STATUS" == "200" ]]; then
    echo "FOUND: ${TARGET}${path}"
    curl -sk "${TARGET}${path}" -o "sitemap_recon/$(echo $path | tr '/' '_').xml"
  fi
done | tee sitemap_recon/discovered_sitemaps.txt

# Check robots.txt for sitemap declarations
echo ""
echo "=== robots.txt Sitemap References ==="
curl -sk "${TARGET}/robots.txt" -o sitemap_recon/robots.txt
grep -i "sitemap:" sitemap_recon/robots.txt | tee -a sitemap_recon/discovered_sitemaps.txt

# Extract sitemap URLs from robots.txt
grep -ioP 'sitemap:\s*\K\S+' sitemap_recon/robots.txt | while read -r url; do
  echo "Fetching: ${url}"
  FNAME=$(echo "$url" | sed 's/[\/:]/_/g')
  curl -sk "$url" -o "sitemap_recon/${FNAME}"
done

# Handle gzipped sitemaps
find sitemap_recon/ -name "*.gz" -exec gunzip {} \; 2>/dev/null
```

### Phase 2 — Sitemap Index Processing and Nested Sitemap Extraction

Parse sitemap index files to discover all child sitemaps.

```bash
echo "=== Sitemap Index Processing ==="

# Process each discovered sitemap for nested references
for file in sitemap_recon/*.xml; do
  [[ ! -f "$file" ]] && continue

  echo "--- Processing: $(basename $file) ---"

  # Check if this is a sitemap index
  if grep -q "sitemapindex" "$file" 2>/dev/null; then
    echo "TYPE: Sitemap Index"

    # Extract child sitemap URLs
    xmllint --xpath "//*[local-name()='loc']/text()" "$file" 2>/dev/null | \
      tr ' ' '\n' | while read -r child_url; do
      [[ -z "$child_url" ]] && continue
      echo "  Child sitemap: ${child_url}"
      FNAME=$(echo "$child_url" | sed 's/[\/:]/_/g')
      curl -sk "$child_url" -o "sitemap_recon/${FNAME}"
    done

    # Also extract lastmod dates for child sitemaps
    xmllint --xpath "//*[local-name()='sitemap']" "$file" 2>/dev/null | \
      grep -oP '<loc>[^<]+</loc>\s*<lastmod>[^<]+</lastmod>' | \
      sed 's/<[^>]*>//g' | paste - - | head -20
  else
    echo "TYPE: URL Sitemap"
    URL_COUNT=$(grep -c "<loc>" "$file" 2>/dev/null || echo 0)
    echo "  URLs: ${URL_COUNT}"
  fi
done

# Handle gzipped child sitemaps
find sitemap_recon/ -name "*.gz" -exec gunzip {} \; 2>/dev/null

# Count total sitemaps
TOTAL_SITEMAPS=$(ls sitemap_recon/*.xml 2>/dev/null | wc -l)
echo ""
echo "Total sitemaps collected: ${TOTAL_SITEMAPS}"
```

### Phase 3 — URL Extraction and Analysis

Extract all URLs from sitemaps and analyze their patterns.

```bash
echo "=== URL Extraction ==="

# Extract all URLs from all sitemaps
for file in sitemap_recon/*.xml; do
  [[ ! -f "$file" ]] && continue
  xmllint --xpath "//*[local-name()='loc']/text()" "$file" 2>/dev/null
done | sort -u > sitemap_recon/all_urls.txt

TOTAL_URLS=$(wc -l < sitemap_recon/all_urls.txt)
echo "Total unique URLs extracted: ${TOTAL_URLS}"

# URL path analysis
echo ""
echo "=== Path Pattern Analysis ==="
# Extract unique path prefixes
cat sitemap_recon/all_urls.txt | unfurl paths 2>/dev/null | \
  awk -F/ '{print "/" $2}' | sort | uniq -c | sort -rn | head -30

# File extension analysis
echo ""
echo "--- File Extensions ---"
grep -oP '\.[a-zA-Z0-9]{1,10}(?:\?|$)' sitemap_recon/all_urls.txt | \
  sed 's/\?$//' | sort | uniq -c | sort -rn | head -20

# Parameter analysis
echo ""
echo "--- URL Parameters ---"
cat sitemap_recon/all_urls.txt | unfurl keys 2>/dev/null | sort | uniq -c | sort -rn | head -20

# Identify potentially interesting paths
echo ""
echo "=== Interesting URLs ==="

# Admin/internal paths
grep -iP '(admin|backend|internal|dashboard|management|config|settings|debug|test|staging|dev)' \
  sitemap_recon/all_urls.txt | head -20

# API endpoints
grep -iP '(/api/|/v[0-9]+/|/graphql|/rest/|/json/|/xml/|/rpc/)' \
  sitemap_recon/all_urls.txt | head -20

# Authentication-related
grep -iP '(login|logout|register|signup|auth|oauth|callback|password|reset|verify|confirm|activate)' \
  sitemap_recon/all_urls.txt | head -20

# File paths
grep -iP '\.(pdf|doc|xls|csv|json|xml|txt|log|bak|sql|conf|yml|yaml|env)(\?|$)' \
  sitemap_recon/all_urls.txt | head -20

# Old/archived content
grep -iP '(archive|old|legacy|deprecated|backup|temp|2019|2020|2021|2022)' \
  sitemap_recon/all_urls.txt | head -20
```

### Phase 4 — Change Frequency and Priority Analysis

Analyze lastmod, changefreq, and priority metadata for intelligence about content importance.

```bash
echo "=== Content Change Frequency Analysis ==="

# Extract URL, lastmod, changefreq, and priority
for file in sitemap_recon/*.xml; do
  [[ ! -f "$file" ]] && continue
  # Skip sitemap index files
  grep -q "sitemapindex" "$file" && continue

  python3 -c "
import xml.etree.ElementTree as ET
import sys

try:
    tree = ET.parse('$file')
    root = tree.getroot()
    ns = {'sm': 'http://www.sitemaps.org/schemas/sitemap/0.9'}

    for url in root.findall('.//sm:url', ns):
        loc = url.find('sm:loc', ns)
        lastmod = url.find('sm:lastmod', ns)
        changefreq = url.find('sm:changefreq', ns)
        priority = url.find('sm:priority', ns)

        print('\t'.join([
            loc.text if loc is not None else '',
            lastmod.text if lastmod is not None else '',
            changefreq.text if changefreq is not None else '',
            priority.text if priority is not None else ''
        ]))
except Exception as e:
    print(f'Error parsing $file: {e}', file=sys.stderr)
" 2>/dev/null
done > sitemap_recon/url_metadata.tsv

# Recently modified pages (potential active development)
echo ""
echo "--- Recently Modified Pages ---"
sort -t$'\t' -k2 -r sitemap_recon/url_metadata.tsv | head -20

# High-priority pages
echo ""
echo "--- High Priority Pages (>= 0.8) ---"
awk -F'\t' '$4 >= 0.8 {print $4, $1}' sitemap_recon/url_metadata.tsv | sort -rn | head -20

# Change frequency distribution
echo ""
echo "--- Change Frequency Distribution ---"
awk -F'\t' '{print $3}' sitemap_recon/url_metadata.tsv | sort | uniq -c | sort -rn

# Pages that change frequently (potential dynamic content)
echo ""
echo "--- Frequently Changing Pages ---"
grep -P "\t(always|hourly|daily)\t" sitemap_recon/url_metadata.tsv | head -20

# Stale pages (not modified in over a year)
echo ""
echo "--- Stale Pages (potential legacy content) ---"
LAST_YEAR=$(date -d "1 year ago" +%Y-%m-%d 2>/dev/null || date -v-1y +%Y-%m-%d 2>/dev/null)
awk -F'\t' -v cutoff="$LAST_YEAR" '$2 < cutoff && $2 != "" {print $2, $1}' \
  sitemap_recon/url_metadata.tsv | sort | head -20
```

### Phase 5 — RSS and Atom Feed Discovery and Analysis

Locate and parse RSS/Atom feeds for additional URL intelligence.

```bash
echo "=== Feed Discovery ==="

# Common feed locations
FEED_PATHS=(
  "/feed" "/feed/" "/feeds" "/rss" "/rss.xml" "/rss/"
  "/atom" "/atom.xml" "/feed.xml" "/feed/rss" "/feed/atom"
  "/blog/feed" "/blog/rss" "/news/feed" "/news/rss"
  "/index.xml" "/index.rss" "/index.atom"
  "/feeds/posts/default" "/feeds/all"
  "/?feed=rss2" "/?feed=atom"
  "/wp-feed.php" "/category/feed"
  "/comments/feed" "/tag/feed"
  "/sitemap.rss"
)

for path in "${FEED_PATHS[@]}"; do
  RESP=$(curl -sk -o /dev/null -w "%{http_code}:%{content_type}" "${TARGET}${path}")
  STATUS="${RESP%%:*}"
  CTYPE="${RESP##*:}"
  if [[ "$STATUS" == "200" ]] && echo "$CTYPE" | grep -qiP "(xml|rss|atom|feed)"; then
    echo "FEED: ${TARGET}${path} (${CTYPE})"
    curl -sk "${TARGET}${path}" -o "sitemap_recon/feed_$(echo $path | tr '/' '_').xml"
  fi
done | tee sitemap_recon/discovered_feeds.txt

# Also check for feed links in HTML
curl -sk "${TARGET}/" | grep -oP '<link[^>]*type=["\x27](application/(rss|atom)\+xml|text/xml)["\x27][^>]*href=["\x27]([^"\x27]+)["\x27]' | \
  grep -oP 'href=["\x27]\K[^"\x27]+' | tee -a sitemap_recon/discovered_feeds.txt

# Check for JSON Feed
curl -sk "${TARGET}/feed.json" -o /dev/null -w "%{http_code}\n"
curl -sk "${TARGET}/feed/json" -o /dev/null -w "%{http_code}\n"

echo ""
echo "=== Feed Content Analysis ==="
for feed in sitemap_recon/feed_*.xml; do
  [[ ! -f "$feed" ]] && continue
  echo "--- $(basename $feed) ---"

  # Extract feed items/entries
  # RSS format
  xmllint --xpath "//item/link/text()" "$feed" 2>/dev/null | tr ' ' '\n' | head -10

  # Atom format
  xmllint --xpath "//*[local-name()='entry']/*[local-name()='link']/@href" "$feed" 2>/dev/null | \
    grep -oP 'href="[^"]*"' | sed 's/href="//;s/"$//' | head -10

  # Extract author information
  xmllint --xpath "//author/text() | //dc:creator/text() | //*[local-name()='author']/*[local-name()='name']/text()" \
    "$feed" 2>/dev/null | sort -u | head -5

  # Extract categories/tags
  xmllint --xpath "//category/text() | //category/@term" "$feed" 2>/dev/null | sort -u | head -10
done
```

### Phase 6 — Hidden Path Discovery via Feed Analysis

Extract URLs and paths from feeds that may not appear in main navigation.

```bash
echo "=== Hidden Path Discovery ==="

# Extract all URLs from feeds
for feed in sitemap_recon/feed_*.xml; do
  [[ ! -f "$feed" ]] && continue
  # Links in RSS items
  xmllint --xpath "//item/link/text()" "$feed" 2>/dev/null
  # Links in Atom entries
  xmllint --xpath "//*[local-name()='entry']/*[local-name()='link']/@href" "$feed" 2>/dev/null | \
    grep -oP '"[^"]*"' | tr -d '"'
  # Links embedded in content/description
  grep -oP 'https?://[^\s<>"]+' "$feed" 2>/dev/null
done | sort -u > sitemap_recon/feed_urls.txt

FEED_URL_COUNT=$(wc -l < sitemap_recon/feed_urls.txt)
echo "Total URLs from feeds: ${FEED_URL_COUNT}"

# Find URLs in feeds that are NOT in sitemaps
comm -23 <(sort sitemap_recon/feed_urls.txt) <(sort sitemap_recon/all_urls.txt) \
  > sitemap_recon/feed_only_urls.txt
FEED_ONLY=$(wc -l < sitemap_recon/feed_only_urls.txt)
echo "URLs in feeds but NOT in sitemaps: ${FEED_ONLY}"

# Analyze feed-only URLs for interesting paths
echo ""
echo "--- Feed-Only URLs (potentially hidden content) ---"
cat sitemap_recon/feed_only_urls.txt | head -30

# Extract unique path prefixes from feed-only URLs
echo ""
echo "--- Unique Path Prefixes (feed-only) ---"
cat sitemap_recon/feed_only_urls.txt | unfurl paths 2>/dev/null | \
  awk -F/ '{print "/" $2 "/" $3}' | sort | uniq -c | sort -rn | head -20

# Check for draft or unpublished content hints
grep -iP '(draft|preview|unpublished|pending|private|hidden|internal)' \
  sitemap_recon/feed_only_urls.txt

# Combine all discovered URLs
cat sitemap_recon/all_urls.txt sitemap_recon/feed_urls.txt | sort -u > sitemap_recon/combined_urls.txt
echo ""
echo "Total combined unique URLs: $(wc -l < sitemap_recon/combined_urls.txt)"
```

### Phase 7 — URL Validation and Reporting

Validate discovered URLs and compile the final reconnaissance report.

```bash
# Validate a sample of URLs
echo "=== URL Validation ==="
head -100 sitemap_recon/combined_urls.txt | httpx -silent -status-code -content-length \
  -o sitemap_recon/validated_urls.txt 2>/dev/null

# Status code distribution
echo "--- Status Code Distribution ---"
awk '{print $2}' sitemap_recon/validated_urls.txt 2>/dev/null | sort | uniq -c | sort -rn

# Identify redirects (may point to different structure)
grep " 301\| 302\| 307\| 308" sitemap_recon/validated_urls.txt 2>/dev/null | head -10

# Identify pages requiring authentication
grep " 401\| 403" sitemap_recon/validated_urls.txt 2>/dev/null | head -10

# Compile report
cat <<REPORT > sitemap_recon/sitemap_feed_report.txt
=== Sitemap & RSS Feed Reconnaissance Report ===
Target: ${TARGET}
Date: $(date -u +%Y-%m-%dT%H:%M:%SZ)

--- Discovery Summary ---
Sitemaps found: $(wc -l < sitemap_recon/discovered_sitemaps.txt 2>/dev/null || echo 0)
Feeds found: $(wc -l < sitemap_recon/discovered_feeds.txt 2>/dev/null || echo 0)
Total unique URLs from sitemaps: ${TOTAL_URLS}
Total unique URLs from feeds: ${FEED_URL_COUNT}
Feed-only URLs (not in sitemaps): ${FEED_ONLY}
Combined unique URLs: $(wc -l < sitemap_recon/combined_urls.txt)

--- Content Structure ---
Top path prefixes: [from path analysis]
File types: [from extension analysis]
URL parameters: [from parameter analysis]

--- Interesting URLs ---
Admin/internal paths: [count and list]
API endpoints: [count and list]
Authentication pages: [count and list]
Legacy/archived content: [count and list]
Document files: [count and list]

--- Content Freshness ---
Most recently modified: [date and URL]
Frequently changing: [count]
Stale content (>1yr): [count]

--- Feed Intelligence ---
Authors discovered: [list]
Categories/tags: [list]
Content not in sitemap: [count and notable examples]

--- robots.txt Summary ---
Disallowed paths: [list from robots.txt]
Allowed user agents: [list]
Crawl-delay: [value if present]

--- Recommendations for Further Testing ---
1. Validate all admin/internal URLs for access control
2. Test legacy/archived content for outdated security controls
3. Use discovered API endpoints for API security testing
4. Check disallowed paths in robots.txt (security by obscurity)
5. Monitor frequently changing pages for new functionality deployment
6. Test document files for sensitive information disclosure
REPORT

# Also extract and analyze robots.txt
echo ""
echo "=== robots.txt Analysis ==="
if [[ -f "sitemap_recon/robots.txt" ]]; then
  echo "--- Disallowed Paths ---"
  grep -i "disallow:" sitemap_recon/robots.txt | sed 's/[Dd]isallow:\s*//' | sort -u

  echo ""
  echo "--- Allowed Paths ---"
  grep -i "allow:" sitemap_recon/robots.txt | grep -vi "disallow" | sed 's/[Aa]llow:\s*//' | sort -u

  echo ""
  echo "--- Crawl Delay ---"
  grep -i "crawl-delay" sitemap_recon/robots.txt

  echo ""
  echo "--- User Agents ---"
  grep -i "user-agent:" sitemap_recon/robots.txt | sed 's/[Uu]ser-[Aa]gent:\s*//' | sort -u
fi
```

## Quick Reference

| Task | Command / Tool |
|---|---|
| Sitemap discovery | `curl` common paths + robots.txt parsing |
| Index processing | `xmllint --xpath` for nested sitemap extraction |
| URL extraction | `xmllint` for loc elements from all sitemaps |
| Feed discovery | `curl` common feed paths + HTML link tags |
| Feed parsing | `xmllint` for RSS items and Atom entries |
| URL validation | `httpx -status-code` for batch checking |
| Path analysis | `unfurl paths` for URL decomposition |
| Change frequency | Parse lastmod/changefreq from sitemap metadata |

## Constraints

- Large sitemaps can contain millions of URLs; process in batches and prioritize analysis on interesting patterns
- Gzipped sitemaps must be decompressed before XML parsing; ensure adequate disk space
- Some sitemaps are dynamically generated and may contain different content over time; note the retrieval timestamp
- Feed content may include full article text with embedded links; parse comprehensively but focus on URLs
- URL validation with httpx generates real requests to the target; rate limit appropriately
- robots.txt Disallow directives are not security controls; they indicate content the site prefers not indexed, making them valuable reconnaissance targets
- Sitemap URLs are intended for search engines; they may include paths with different caching or security policies than user-facing navigation
- Change frequency metadata is advisory and may not reflect actual update patterns
- Some CMS platforms generate sitemaps that include unpublished or draft URLs; verify accessibility before reporting
- Never rely solely on sitemaps for URL discovery; they represent what the application wants crawled, not the full application surface
