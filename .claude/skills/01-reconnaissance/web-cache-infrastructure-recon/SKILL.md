---
name: web-cache-infrastructure-recon
description: >
  CDN/cache layer identification, cache key analysis, cache-control/vary header
  mapping, X-Cache header fingerprinting, cache partitioning behavior, and edge
  server detection.
  Use when performing reconnaissance on web caching infrastructure.
---

# Web Cache Infrastructure Reconnaissance

## Purpose

Map and analyze the caching infrastructure between clients and the origin server.
Web caches (CDNs, reverse proxies, application-level caches) introduce a distinct
layer of attack surface — cache poisoning, cache deception, and cache-based DoS all
depend on understanding exactly what gets cached, how cache keys are constructed,
what headers influence caching behavior, and where cache boundaries exist. Thorough
cache reconnaissance is essential before testing these attack classes.

## Prerequisites

- **curl** — HTTP header analysis and cache behavior probing
- **httpx** — Parallel header collection across endpoints
- **Param Miner** (Burp extension) — Unkeyed header/parameter discovery
- **nuclei** — Cache poisoning detection templates
- **jq** — JSON parsing
- **diff** — Response comparison for cache detection
- **dig** — DNS analysis for CDN identification
- Multiple user agents and IP sources for cache partition testing

## Core Workflow

### Phase 1 — Cache Layer Identification

Determine what caching layers exist between the client and the origin.

```bash
TARGET="https://target.example.com"
mkdir -p cache_recon

# Collect all cache-related response headers
echo "=== Cache Header Collection ==="
HEADERS=$(curl -sk -I "${TARGET}/" 2>/dev/null)
echo "$HEADERS" | tee cache_recon/baseline_headers.txt

# Cache-specific headers to inspect
echo ""
echo "=== Cache Indicator Headers ==="
echo "$HEADERS" | grep -iE "^(x-cache|x-cache-hits|x-cache-status|cf-cache-status|x-varnish|x-drupal-cache|x-proxy-cache|x-fastly|x-served-by|x-timer|x-edge|x-cdn|x-amz-cf|via|age|x-akamai|x-nf-request-id|x-vercel-cache|x-middleware-cache|cdn-cache|x-litespeed-cache|x-nginx-cache|x-rack-cache|x-iinfo)" | tee cache_recon/cache_headers.txt

# CDN identification via DNS
echo ""
echo "=== CDN DNS Identification ==="
IP=$(dig +short "${TARGET#https://}" | tail -1)
dig +short "${TARGET#https://}" CNAME
echo "Resolved IP: ${IP}"
whois "$IP" 2>/dev/null | grep -iE "orgname|netname" | head -3

# CDN fingerprinting by header signatures
detect_cdn() {
  local headers="$1"
  echo "$headers" | grep -qi "cf-ray" && echo "CDN: Cloudflare"
  echo "$headers" | grep -qi "x-amz-cf" && echo "CDN: AWS CloudFront"
  echo "$headers" | grep -qi "x-fastly" && echo "CDN: Fastly"
  echo "$headers" | grep -qi "x-akamai" && echo "CDN: Akamai"
  echo "$headers" | grep -qi "x-served-by.*cache" && echo "CDN: Fastly (Varnish)"
  echo "$headers" | grep -qi "x-varnish" && echo "Cache: Varnish"
  echo "$headers" | grep -qi "x-vercel" && echo "CDN: Vercel"
  echo "$headers" | grep -qi "x-nf-request-id" && echo "CDN: Netlify"
  echo "$headers" | grep -qi "x-edge-location" && echo "CDN: Generic Edge"
  echo "$headers" | grep -qi "server: cloudflare" && echo "CDN: Cloudflare (server header)"
  echo "$headers" | grep -qi "server: AmazonS3" && echo "Origin: Amazon S3"
  echo "$headers" | grep -qi "x-litespeed" && echo "Cache: LiteSpeed"
}
detect_cdn "$HEADERS"

# Check for multiple cache layers (Via header parsing)
echo ""
echo "=== Via Header Analysis ==="
VIA=$(echo "$HEADERS" | grep -i "^via:" | tr -d '\r')
if [[ -n "$VIA" ]]; then
  echo "Via: ${VIA}"
  echo "Cache hops: $(echo "$VIA" | tr ',' '\n' | wc -l)"
fi
```

### Phase 2 — Cache-Control and Caching Policy Analysis

Map caching directives across different endpoints and content types.

```bash
echo "=== Cache Policy per Endpoint ==="

# Test various content types and paths
CACHE_PATHS=(
  "/"
  "/index.html"
  "/api/users"
  "/api/data"
  "/static/main.js"
  "/static/style.css"
  "/images/logo.png"
  "/login"
  "/account/profile"
  "/graphql"
  "/search?q=test"
  "/robots.txt"
  "/sitemap.xml"
)

for path in "${CACHE_PATHS[@]}"; do
  RESP_HEADERS=$(curl -sk -I "${TARGET}${path}" 2>/dev/null)
  CC=$(echo "$RESP_HEADERS" | grep -i "^cache-control:" | sed 's/^[^:]*: //' | tr -d '\r')
  AGE=$(echo "$RESP_HEADERS" | grep -i "^age:" | sed 's/^[^:]*: //' | tr -d '\r')
  XCACHE=$(echo "$RESP_HEADERS" | grep -i "^x-cache" | sed 's/^[^:]*: //' | tr -d '\r')
  VARY=$(echo "$RESP_HEADERS" | grep -i "^vary:" | sed 's/^[^:]*: //' | tr -d '\r')
  ETAG=$(echo "$RESP_HEADERS" | grep -i "^etag:" | sed 's/^[^:]*: //' | tr -d '\r')

  echo "--- ${path} ---"
  echo "  Cache-Control: ${CC:-not set}"
  echo "  Age: ${AGE:-not set}"
  echo "  X-Cache: ${XCACHE:-not set}"
  echo "  Vary: ${VARY:-not set}"
  echo "  ETag: ${ETAG:-not set}"
done | tee cache_recon/cache_policies.txt

# Identify endpoints that cache authenticated responses (dangerous)
echo ""
echo "=== Authenticated Response Caching Check ==="
# Send request with auth cookie, check if cached
curl -sk -I "${TARGET}/api/profile" -H "Cookie: session=test_value" | \
  grep -iE "^(cache-control|x-cache|age|vary):" | tee cache_recon/auth_cache.txt

# Check if Vary includes Cookie/Authorization
grep -i "vary" cache_recon/cache_policies.txt | grep -viE "cookie|authorization" && \
  echo "WARNING: Some endpoints may not vary on authentication headers"
```

### Phase 3 — Cache Key Analysis

Determine what components constitute the cache key for stored responses.

```bash
echo "=== Cache Key Analysis ==="

# Test if query string is part of cache key
CACHEBUSTER="cb=$(date +%s)"
curl -sk -I "${TARGET}/?${CACHEBUSTER}" | grep -iE "^(x-cache|age|cf-cache-status):"
sleep 2
curl -sk -I "${TARGET}/?${CACHEBUSTER}" | grep -iE "^(x-cache|age|cf-cache-status):"
echo "If second request shows HIT, query string is in cache key"

# Test if specific query parameters affect cache key
echo ""
echo "--- Query Parameter Cache Key Testing ---"
# Request 1: establish cache
curl -sk -o /dev/null "${TARGET}/page?a=1&${CACHEBUSTER}" 2>/dev/null
sleep 1
# Request 2: same params
R1=$(curl -sk -I "${TARGET}/page?a=1&${CACHEBUSTER}" 2>/dev/null | grep -i "x-cache")
# Request 3: different params
R2=$(curl -sk -I "${TARGET}/page?a=2&${CACHEBUSTER}" 2>/dev/null | grep -i "x-cache")
echo "Same params: ${R1}"
echo "Diff params: ${R2}"

# Test if HTTP method affects cache key
echo ""
echo "--- Method Cache Key Testing ---"
curl -sk -I "${TARGET}/" | grep -i "x-cache"
curl -sk -X HEAD "${TARGET}/" -I | grep -i "x-cache"

# Test if Host header affects cache key
echo ""
echo "--- Host Header Cache Key Testing ---"
curl -sk -I "${TARGET}/" -H "Host: target.example.com" | grep -i "x-cache"
curl -sk -I "${TARGET}/" -H "Host: other.example.com" | grep -i "x-cache"

# Test if scheme (HTTP vs HTTPS) affects cache key
echo ""
echo "--- Scheme Cache Key Testing ---"
HTTP_TARGET=$(echo "$TARGET" | sed 's/https/http/')
curl -sk -I "${HTTP_TARGET}/" 2>/dev/null | grep -i "x-cache"
curl -sk -I "${TARGET}/" | grep -i "x-cache"
```

### Phase 4 — Unkeyed Header and Parameter Discovery

Find headers and parameters that influence the response but are not part of the cache key.

```bash
echo "=== Unkeyed Input Discovery ==="

# Test common headers that may be unkeyed
UNKEYED_HEADERS=(
  "X-Forwarded-Host:evil.com"
  "X-Forwarded-Scheme:http"
  "X-Forwarded-Proto:http"
  "X-Forwarded-Port:443"
  "X-Original-URL:/admin"
  "X-Rewrite-URL:/admin"
  "X-Host:evil.com"
  "X-Forwarded-Server:evil.com"
  "X-HTTP-Method-Override:POST"
  "X-Original-Host:evil.com"
  "Forwarded:host=evil.com"
  "X-Custom-Header:test"
  "Transfer-Encoding:chunked"
)

# Get baseline response
BASELINE=$(curl -sk "${TARGET}/" 2>/dev/null | md5sum | awk '{print $1}')
echo "Baseline hash: ${BASELINE}"

for entry in "${UNKEYED_HEADERS[@]}"; do
  HEADER="${entry%%:*}"
  VALUE="${entry##*:}"
  RESP_HASH=$(curl -sk "${TARGET}/" -H "${HEADER}: ${VALUE}" 2>/dev/null | md5sum | awk '{print $1}')
  if [[ "$RESP_HASH" != "$BASELINE" ]]; then
    echo "*** UNKEYED RESPONSE CHANGE: ${HEADER}: ${VALUE} ***"
    # Verify it's cached with the modified response
    sleep 1
    CACHED=$(curl -sk "${TARGET}/" 2>/dev/null | md5sum | awk '{print $1}')
    [[ "$CACHED" == "$RESP_HASH" ]] && echo "  *** CACHED: Potential cache poisoning via ${HEADER} ***"
  fi
done

# Test unkeyed query parameters
echo ""
echo "--- Unkeyed Parameter Testing ---"
PARAMS=("utm_source=test" "utm_campaign=test" "fbclid=test"
  "gclid=test" "ref=test" "callback=test" "cb=test"
  "_=test" "debug=1" "preview=1")

for param in "${PARAMS[@]}"; do
  # Check if adding this param returns cached content from base URL
  XCACHE=$(curl -sk -I "${TARGET}/?${param}" 2>/dev/null | grep -i "x-cache")
  [[ -n "$XCACHE" ]] && echo "Param '${param}': ${XCACHE}"
done
```

### Phase 5 — Cache Partitioning and Segmentation Testing

Determine how the cache segments responses for different users, devices, and contexts.

```bash
echo "=== Cache Partition Testing ==="

# Test User-Agent based partitioning
echo "--- User-Agent Partitioning ---"
UAS=(
  "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36"
  "Mozilla/5.0 (iPhone; CPU iPhone OS 16_0 like Mac OS X)"
  "Mozilla/5.0 (compatible; Googlebot/2.1)"
  "curl/7.88.0"
)

for ua in "${UAS[@]}"; do
  XCACHE=$(curl -sk -I "${TARGET}/" -H "User-Agent: ${ua}" 2>/dev/null | grep -i "x-cache")
  VARY=$(curl -sk -I "${TARGET}/" -H "User-Agent: ${ua}" 2>/dev/null | grep -i "vary")
  echo "UA: ${ua:0:40}..."
  echo "  X-Cache: ${XCACHE}"
  echo "  Vary: ${VARY}"
done

# Test Accept-Language partitioning
echo ""
echo "--- Language Partitioning ---"
LANGS=("en-US" "fr-FR" "de-DE" "ja-JP" "zh-CN")
for lang in "${LANGS[@]}"; do
  XCACHE=$(curl -sk -I "${TARGET}/" -H "Accept-Language: ${lang}" 2>/dev/null | grep -i "x-cache")
  echo "Lang ${lang}: ${XCACHE}"
done

# Test Accept-Encoding partitioning
echo ""
echo "--- Encoding Partitioning ---"
ENCODINGS=("gzip" "br" "deflate" "identity" "gzip, br")
for enc in "${ENCODINGS[@]}"; do
  XCACHE=$(curl -sk -I "${TARGET}/" -H "Accept-Encoding: ${enc}" 2>/dev/null | grep -i "x-cache")
  echo "Encoding '${enc}': ${XCACHE}"
done

# Test cookie-based partitioning
echo ""
echo "--- Cookie Partitioning ---"
curl -sk -I "${TARGET}/" | grep -i "x-cache"
curl -sk -I "${TARGET}/" -H "Cookie: session=abc123" | grep -i "x-cache"
curl -sk -I "${TARGET}/" -H "Cookie: session=xyz789" | grep -i "x-cache"
```

### Phase 6 — Edge Server and Geographic Distribution Mapping

Identify the edge server infrastructure and geographic distribution.

```bash
echo "=== Edge Server Mapping ==="

# Multiple DNS resolutions from different resolvers
RESOLVERS=("8.8.8.8" "1.1.1.1" "9.9.9.9" "208.67.222.222" "8.26.56.26")
HOST="${TARGET#https://}"

for resolver in "${RESOLVERS[@]}"; do
  IP=$(dig @${resolver} +short "$HOST" | tail -1)
  echo "Resolver ${resolver} -> ${IP}"
done

# Check edge server identification headers
echo ""
echo "--- Edge Server Headers ---"
curl -sk -I "${TARGET}/" | grep -iE "^(x-served-by|x-edge|x-cache-hits|x-timer|server|cf-ray|x-amz-cf-id|x-amz-cf-pop)"

# Edge location from Cloudflare cf-ray
CF_RAY=$(curl -sk -I "${TARGET}/" | grep -i "cf-ray" | awk '{print $2}' | tr -d '\r')
if [[ -n "$CF_RAY" ]]; then
  POP=$(echo "$CF_RAY" | sed 's/.*-//')
  echo "Cloudflare POP: ${POP}"
fi

# Fastly edge identification
SERVED_BY=$(curl -sk -I "${TARGET}/" | grep -i "x-served-by" | sed 's/^[^:]*: //' | tr -d '\r')
[[ -n "$SERVED_BY" ]] && echo "Fastly node: ${SERVED_BY}"

# Cache hit ratio estimation (repeated requests)
echo ""
echo "--- Cache Hit Ratio Estimation ---"
HITS=0
TOTAL=20
for i in $(seq 1 $TOTAL); do
  XCACHE=$(curl -sk -I "${TARGET}/static/main.js" 2>/dev/null | \
    grep -ioP '(?:x-cache|cf-cache-status):\s*\K\w+' | head -1)
  [[ "$XCACHE" == "HIT" || "$XCACHE" == "hit" ]] && HITS=$((HITS + 1))
done
echo "Hit ratio: ${HITS}/${TOTAL} ($(( HITS * 100 / TOTAL ))%)"
```

### Phase 7 — Consolidation and Cache Architecture Report

Compile all cache infrastructure findings.

```bash
cat <<REPORT > cache_recon/cache_infrastructure_report.txt
=== Web Cache Infrastructure Reconnaissance Report ===
Target: ${TARGET}
Date: $(date -u +%Y-%m-%dT%H:%M:%SZ)

--- Cache Layer Stack ---
CDN Provider: [identified CDN]
Reverse Proxy: [Varnish/Nginx/HAProxy/None]
Application Cache: [Redis/Memcached/None]
Edge Locations: [identified POPs]

--- Cache Headers Present ---
$(cat cache_recon/cache_headers.txt 2>/dev/null)

--- Per-Endpoint Cache Policy ---
$(cat cache_recon/cache_policies.txt 2>/dev/null)

--- Cache Key Components ---
Query string: [included/excluded]
Host header: [included/excluded]
HTTP method: [included/excluded]
Scheme: [included/excluded]
Cookies: [included/excluded/varies]

--- Unkeyed Inputs Discovered ---
[List headers/params that change response but are not in cache key]

--- Cache Partitioning ---
User-Agent partitioning: [yes/no]
Language partitioning: [yes/no]
Encoding partitioning: [yes/no]
Cookie partitioning: [yes/no]

--- Authenticated Response Caching ---
API endpoints cached with auth: [yes/no]
Vary on Cookie/Authorization: [yes/no/partial]

--- Security Implications ---
1. Cache poisoning potential: [high/medium/low] via [unkeyed inputs]
2. Cache deception potential: [high/medium/low] via [path confusion]
3. Authenticated response caching: [safe/dangerous]
4. CDN bypass feasibility: [direct IP access possible/blocked]
5. Cache-based DoS: [amplification potential]

--- Recommendations for Further Testing ---
- Test cache poisoning with discovered unkeyed headers
- Test web cache deception with path-based cache rules
- Verify authenticated responses are not cached
- Check for cache key normalization issues
- Test request smuggling for cache poisoning
REPORT
```

## Quick Reference

| Task | Command / Tool |
|---|---|
| CDN identification | DNS CNAME + header fingerprinting |
| Cache header collection | `curl -I` for X-Cache, Age, Cache-Control |
| Cache key testing | Vary query string/host/method and check X-Cache |
| Unkeyed header discovery | Compare response hashes with/without headers |
| Partition testing | Vary User-Agent, Accept-Language, Cookie |
| Edge server mapping | Multiple DNS resolvers + CF-Ray/X-Served-By |
| Hit ratio estimation | Repeated requests counting HIT responses |
| Param Miner | Burp extension for automated unkeyed discovery |

## Recommended Tools

| Tool | Purpose | Install |
|------|---------|---------|
| **toxicache** | Web cache poisoning scanner | `go install github.com/xhzeem/toxicache@latest` |

> See `/skills/00-tools-reference/SKILL.md` for full tool documentation.

## Constraints

- Cache poisoning testing can affect all users served from the same edge; test only on isolated or staging environments unless explicitly authorized
- Cache busting via random query parameters helps isolate testing but may not work if query strings are stripped from cache keys
- CDN configurations vary per edge location; test from multiple geographic vantage points when possible
- Age headers may be unreliable across multiple cache layers; cross-reference with X-Cache-Hits
- Unkeyed header testing generates many requests; rate limit to avoid overwhelming the target
- Cache purging may be required after poisoning tests; coordinate with the application team
- Some CDNs normalize URLs before caching; test path normalization (trailing slashes, case changes, encoding)
- Authenticated response caching is a serious vulnerability but may require specific conditions to exploit; document the exact scenario
- The Vary header controls cache partitioning; a missing Vary header on dynamic content is itself a finding
