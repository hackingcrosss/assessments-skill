---
name: robots-sitemap-analysis
description: >
  robots.txt parsing, disallow path testing, sitemap.xml mining, finding hidden paths/directories,
  security.txt discovery, humans.txt, crossdomain.xml, clientaccesspolicy.xml analysis.
  Use when analyzing webserver metafiles for information leakage.
---

# Robots and Sitemap Analysis

## Purpose

Web server metafiles like robots.txt, sitemap.xml, security.txt, and cross-domain policy files
reveal internal application structure, hidden directories, administrative interfaces, and security
configurations. These files are intended for search engines and browsers but frequently expose
information valuable to attackers. Disallowed paths in robots.txt often point to sensitive areas
that the organization wants hidden from search engines but has not properly access-controlled.
This skill covers systematic extraction and analysis of all common web metafiles.

## Prerequisites

- **curl**: Pre-installed on most systems
- **wget**: `sudo apt install wget`
- **Python 3**: For XML parsing and automation
- **xmllint**: `sudo apt install libxml2-utils`
- **Burp Suite** (optional): For passive metafile collection
- **ffuf/gobuster**: For testing discovered paths
- **Wayback Machine access**: For historical metafile analysis
- **Target URL list**: Domains and subdomains to analyze

## Core Workflow

### Phase 1: robots.txt Analysis

Fetch and analyze robots.txt for disallowed paths, sitemap references, and crawl directives.

```bash
# Fetch robots.txt
curl -s "https://<target-domain>/robots.txt"

# Fetch with HTTP and HTTPS comparison
curl -s "http://<target-domain>/robots.txt" > robots-http.txt
curl -s "https://<target-domain>/robots.txt" > robots-https.txt
diff robots-http.txt robots-https.txt

# Check for robots.txt on all subdomains
while read subdomain; do
  content=$(curl -s -o /dev/null -w "%{http_code}" "https://$subdomain/robots.txt")
  if [ "$content" = "200" ]; then
    echo "=== $subdomain ===" >> all-robots.txt
    curl -s "https://$subdomain/robots.txt" >> all-robots.txt
    echo "" >> all-robots.txt
  fi
done < subdomains.txt

# Extract Disallow paths
curl -s "https://<target-domain>/robots.txt" | grep -i "disallow:" | awk '{print $2}' | sort -u

# Extract Allow paths
curl -s "https://<target-domain>/robots.txt" | grep -i "allow:" | awk '{print $2}' | sort -u

# Extract Sitemap references
curl -s "https://<target-domain>/robots.txt" | grep -i "sitemap:" | awk '{print $2}'

# Extract all unique paths
curl -s "https://<target-domain>/robots.txt" | grep -oP '(Allow|Disallow):\s*\K/[^\s]*' | sort -u > robots-paths.txt

# Test each disallowed path for accessibility
while read path; do
  status=$(curl -s -o /dev/null -w "%{http_code}" "https://<target-domain>$path")
  echo "$status $path"
done < robots-paths.txt | sort

# Check historical robots.txt via Wayback Machine
curl -s "https://web.archive.org/web/20*/https://<target-domain>/robots.txt" | \
  grep -oP 'web/\d+' | head -20

# Download historical robots.txt snapshots
for timestamp in 20200101 20210101 20220101 20230101; do
  echo "=== $timestamp ==="
  curl -s "https://web.archive.org/web/${timestamp}id_/https://<target-domain>/robots.txt"
  echo ""
done > robots-historical.txt

# Compare current vs historical to find removed paths
diff <(curl -s "https://<target-domain>/robots.txt" | grep -i disallow | sort) \
     <(curl -s "https://web.archive.org/web/2022/https://<target-domain>/robots.txt" 2>/dev/null | grep -i disallow | sort)
```

### Phase 2: Sitemap.xml Mining

Parse sitemap.xml files to discover application URLs, content structure, and hidden sections.

```bash
# Fetch sitemap.xml
curl -s "https://<target-domain>/sitemap.xml" | xmllint --format - 2>/dev/null

# Check common sitemap locations
for path in /sitemap.xml /sitemap_index.xml /sitemap.xml.gz /sitemaps.xml /sitemap1.xml /post-sitemap.xml /page-sitemap.xml /category-sitemap.xml; do
  status=$(curl -s -o /dev/null -w "%{http_code}" "https://<target-domain>$path")
  if [ "$status" = "200" ]; then
    echo "FOUND: https://<target-domain>$path"
  fi
done

# Extract URLs from sitemap
curl -s "https://<target-domain>/sitemap.xml" | grep -oP '<loc>\K[^<]+' | sort -u > sitemap-urls.txt

# Handle sitemap index (contains references to other sitemaps)
curl -s "https://<target-domain>/sitemap.xml" | grep -oP '<loc>\K[^<]+' | while read sitemap_url; do
  echo "=== $sitemap_url ==="
  curl -s "$sitemap_url" | grep -oP '<loc>\K[^<]+' >> all-sitemap-urls.txt
done

# Extract last modification dates
curl -s "https://<target-domain>/sitemap.xml" | grep -oP '<(loc|lastmod)>\K[^<]+' | paste - -

# Handle gzipped sitemaps
curl -s "https://<target-domain>/sitemap.xml.gz" | gunzip | grep -oP '<loc>\K[^<]+'

# Find unique URL paths/patterns
cat sitemap-urls.txt | sed 's|https\?://[^/]*||' | sort -u | head -100

# Identify interesting URL patterns
cat sitemap-urls.txt | grep -iE "(admin|dashboard|login|api|internal|config|debug|test|staging)"

# Count URLs per directory
cat sitemap-urls.txt | sed 's|https\?://[^/]*||' | cut -d'/' -f2 | sort | uniq -c | sort -rn

# Extract URL parameters from sitemap URLs
cat sitemap-urls.txt | grep -oP '\?\K[^#]+' | tr '&' '\n' | cut -d'=' -f1 | sort -u
```

### Phase 3: security.txt Discovery

security.txt (RFC 9116) contains security contact information, bug bounty programs, and security policies.

```bash
# Check standard locations for security.txt
curl -s "https://<target-domain>/.well-known/security.txt"
curl -s "https://<target-domain>/security.txt"

# Extract key fields
curl -s "https://<target-domain>/.well-known/security.txt" | grep -iE "^(Contact|Encryption|Acknowledgments|Policy|Hiring|Expires|Preferred-Languages|Canonical):"

# Check for PGP key reference
curl -s "https://<target-domain>/.well-known/security.txt" | grep -i "encryption"

# Check for bug bounty program reference
curl -s "https://<target-domain>/.well-known/security.txt" | grep -iE "(bounty|hackerone|bugcrowd|intigriti|synack)"

# Batch check across all subdomains
while read subdomain; do
  for path in /.well-known/security.txt /security.txt; do
    content=$(curl -s "https://$subdomain$path" 2>/dev/null)
    if echo "$content" | grep -qi "contact:"; then
      echo "FOUND: https://$subdomain$path"
      echo "$content"
      echo "---"
    fi
  done
done < subdomains.txt > security-txt-results.txt
```

### Phase 4: Additional Metafile Discovery

Analyze other metafiles that reveal application configuration and security settings.

```bash
# humans.txt - developer/team information
curl -s "https://<target-domain>/humans.txt"

# crossdomain.xml - Flash cross-domain policy
curl -s "https://<target-domain>/crossdomain.xml"
# Look for: allow-access-from domain="*" (overly permissive)

# clientaccesspolicy.xml - Silverlight cross-domain policy
curl -s "https://<target-domain>/clientaccesspolicy.xml"

# .well-known directory enumeration
for file in security.txt openid-configuration assetlinks.json apple-app-site-association \
  change-password dnt-policy.txt host-meta host-meta.json mta-sts.txt nodeinfo \
  traffic-advice webfinger; do
  status=$(curl -s -o /dev/null -w "%{http_code}" "https://<target-domain>/.well-known/$file")
  if [ "$status" = "200" ]; then
    echo "FOUND: /.well-known/$file"
  fi
done

# Apple app association file
curl -s "https://<target-domain>/.well-known/apple-app-site-association" | python3 -m json.tool 2>/dev/null

# Android assetlinks
curl -s "https://<target-domain>/.well-known/assetlinks.json" | python3 -m json.tool 2>/dev/null

# OpenID configuration (identity provider)
curl -s "https://<target-domain>/.well-known/openid-configuration" | python3 -m json.tool 2>/dev/null

# BrowserConfig.xml (IE/Edge)
curl -s "https://<target-domain>/browserconfig.xml"

# Web manifest
curl -s "https://<target-domain>/manifest.json" | python3 -m json.tool 2>/dev/null
curl -s "https://<target-domain>/site.webmanifest" | python3 -m json.tool 2>/dev/null
```

### Phase 5: Cross-Domain Policy Analysis

Assess cross-domain policies for overly permissive configurations.

```bash
# Parse crossdomain.xml for security issues
python3 << 'PYEOF'
import requests
import xml.etree.ElementTree as ET

url = "https://<target-domain>/crossdomain.xml"
try:
    r = requests.get(url, timeout=10, verify=False)
    if r.status_code == 200:
        root = ET.fromstring(r.text)
        for policy in root.findall('.//allow-access-from'):
            domain = policy.get('domain', '')
            secure = policy.get('secure', 'true')
            print(f"Allow from: {domain} (secure={secure})")
            if domain == '*':
                print("WARNING: Wildcard domain - overly permissive!")
        for header in root.findall('.//allow-http-request-headers-from'):
            domain = header.get('domain', '')
            headers = header.get('headers', '')
            print(f"Allow headers from: {domain} headers={headers}")
except Exception as e:
    print(f"Error: {e}")
PYEOF

# Check clientaccesspolicy.xml for issues
curl -s "https://<target-domain>/clientaccesspolicy.xml" | grep -i "domain"

# Identify CORS misconfigurations from metafiles
curl -s -H "Origin: https://evil.com" -I "https://<target-domain>/" | grep -i "access-control"
```

### Phase 6: Path Testing and Validation

Test discovered paths from metafiles for actual accessibility and content.

```bash
# Test all robots.txt disallowed paths
while read path; do
  full_url="https://<target-domain>$path"
  status=$(curl -s -o /dev/null -w "%{http_code}" "$full_url")
  size=$(curl -s "$full_url" | wc -c)
  echo "$status ${size}B $full_url"
done < robots-paths.txt | sort > path-test-results.txt

# Highlight accessible sensitive paths
grep "^200\|^301\|^302" path-test-results.txt | grep -iE "(admin|config|backup|dump|sql|log|debug)"

# Test with authentication bypass attempts
while read path; do
  # Direct access
  s1=$(curl -s -o /dev/null -w "%{http_code}" "https://<target-domain>$path")
  # With trailing slash
  s2=$(curl -s -o /dev/null -w "%{http_code}" "https://<target-domain>$path/")
  # URL-encoded
  encoded=$(python3 -c "import urllib.parse; print(urllib.parse.quote('$path'))")
  s3=$(curl -s -o /dev/null -w "%{http_code}" "https://<target-domain>$encoded")
  echo "$s1 / $s2 / $s3 - $path"
done < robots-paths.txt

# Feed discovered paths to directory bruter for deeper enumeration
cat robots-paths.txt | while read path; do
  dir=$(dirname "$path")
  if [ "$dir" != "." ] && [ "$dir" != "/" ]; then
    echo "$dir"
  fi
done | sort -u > discovered-dirs.txt

# Fuzz under discovered directories
while read dir; do
  ffuf -u "https://<target-domain>${dir}/FUZZ" -w /usr/share/wordlists/dirb/common.txt -mc 200,301,302,403 -o "ffuf-${dir//\//_}.json" 2>/dev/null
done < discovered-dirs.txt
```

### Phase 7: Report Generation

```bash
# Consolidate all metafile findings
echo "=== Web Metafile Analysis Report ===" > metafile-report.txt
echo "Target: <target-domain>" >> metafile-report.txt
echo "Date: $(date)" >> metafile-report.txt
echo "" >> metafile-report.txt

echo "--- robots.txt ---" >> metafile-report.txt
echo "Disallowed paths:" >> metafile-report.txt
grep -i "disallow" robots-paths.txt >> metafile-report.txt 2>/dev/null
echo "" >> metafile-report.txt

echo "--- Sitemap URLs ---" >> metafile-report.txt
echo "Total URLs: $(wc -l < sitemap-urls.txt 2>/dev/null)" >> metafile-report.txt
echo "Interesting URLs:" >> metafile-report.txt
grep -iE "(admin|api|internal|debug)" sitemap-urls.txt >> metafile-report.txt 2>/dev/null
echo "" >> metafile-report.txt

echo "--- Accessible Sensitive Paths ---" >> metafile-report.txt
grep "^200" path-test-results.txt >> metafile-report.txt 2>/dev/null
echo "" >> metafile-report.txt

echo "--- Cross-Domain Policies ---" >> metafile-report.txt
echo "crossdomain.xml:" >> metafile-report.txt
curl -s "https://<target-domain>/crossdomain.xml" >> metafile-report.txt 2>/dev/null
```

## Quick Reference

| Task | Command |
|------|---------|
| Fetch robots.txt | `curl -s "https://<target>/robots.txt"` |
| Extract disallowed | `grep -i disallow robots.txt \| awk '{print $2}'` |
| Fetch sitemap.xml | `curl -s "https://<target>/sitemap.xml"` |
| Extract sitemap URLs | `grep -oP '<loc>\K[^<]+' sitemap.xml` |
| security.txt check | `curl -s "https://<target>/.well-known/security.txt"` |
| crossdomain.xml | `curl -s "https://<target>/crossdomain.xml"` |
| .well-known enum | Loop through known files in .well-known/ |
| Historical robots | Wayback Machine CDX API query |
| Path testing | `curl -s -o /dev/null -w "%{http_code}" <url>` |
| humans.txt | `curl -s "https://<target>/humans.txt"` |

## Constraints

- **robots.txt is advisory**: Disallow directives are suggestions for crawlers, not access controls
- **Not comprehensive**: robots.txt may not list all sensitive paths; combine with directory bruting
- **Sitemap size**: Large sitemaps may contain thousands of URLs; filter and prioritize
- **Cached content**: Wayback Machine may have cached content from disallowed paths
- **Dynamic sitemaps**: Some sitemaps are generated dynamically and may require specific User-Agent strings
- **Gzipped content**: Handle compressed sitemaps and metafiles appropriately
- **Authentication required**: Some metafiles may only be accessible after authentication
- **Virtual hosts**: Different virtual hosts on the same server may have different metafiles
- **Rate limiting**: Bulk path testing may trigger WAF rules; add delays for production targets
- **False security**: Relying on robots.txt for security is a common misconfiguration worth documenting
