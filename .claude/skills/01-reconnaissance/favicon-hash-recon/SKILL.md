---
name: favicon-hash-recon
description: >
  Favicon hash calculation (mmh3), Shodan favicon search, identifying technologies/frameworks
  via favicon, custom favicon databases, favfreak tool.
  Use when identifying web technologies via favicon hashes or finding related infrastructure.
---

# Favicon Hash Reconnaissance

## Purpose

Favicon hashes provide a unique fingerprint for web applications and frameworks. By calculating the
MurmurHash3 (mmh3) of a favicon, you can search engines like Shodan and Censys to discover all
servers running the same application or framework worldwide. This technique is valuable for
identifying related infrastructure, discovering hidden admin panels, finding forgotten instances
of applications, and mapping an organization's complete web footprint based on shared favicons.

## Prerequisites

- **Python 3** with mmh3 library: `pip install mmh3 requests`
- **Shodan CLI**: `pip install shodan` (requires API key)
- **Censys CLI**: `pip install censys` (requires API key)
- **favfreak**: `git clone https://github.com/devanshbatham/FavFreak.git && pip install -r requirements.txt`
- **curl**: For downloading favicons
- **base64**: Standard system utility
- **Shodan account**: Free or paid API key from shodan.io
- **FOFA account** (optional): For additional favicon searching

## Core Workflow

### Phase 1: Favicon Discovery and Download

Locate and download the favicon from target web applications.

```bash
# Standard favicon location
curl -sL "https://<target-domain>/favicon.ico" -o favicon.ico

# Check if favicon exists
curl -sI "https://<target-domain>/favicon.ico" | head -5

# Extract favicon URL from HTML (may not be at /favicon.ico)
curl -s "https://<target-domain>/" | grep -oP '(rel="(shortcut )?icon"[^>]*href="|href="[^"]*"[^>]*rel="(shortcut )?icon")[^"]*' | grep -oP 'href="\K[^"]+'

# Alternative: look for link tags with icon relation
curl -s "https://<target-domain>/" | grep -iE 'rel="(shortcut |apple-touch-)?icon"' | grep -oP 'href="\K[^"]+'

# Download from extracted URL
curl -sL "https://<target-domain>/path/to/favicon.png" -o favicon.png

# Check multiple common favicon paths
for path in /favicon.ico /favicon.png /apple-touch-icon.png /apple-touch-icon-precomposed.png /static/favicon.ico /assets/favicon.ico /images/favicon.ico; do
  status=$(curl -sL -o /dev/null -w "%{http_code}" "https://<target-domain>$path")
  if [ "$status" = "200" ]; then
    echo "FOUND: https://<target-domain>$path"
  fi
done

# Download all found favicons
mkdir -p favicons
curl -sL "https://<target-domain>/favicon.ico" -o favicons/favicon.ico
```

### Phase 2: Hash Calculation

Calculate the MurmurHash3 hash used by Shodan for favicon searching.

```python
#!/usr/bin/env python3
"""Calculate favicon hash for Shodan searching."""
import mmh3
import requests
import codecs
import sys

def get_favicon_hash(url):
    """Download favicon and calculate mmh3 hash."""
    try:
        response = requests.get(url, timeout=10, verify=False)
        if response.status_code == 200:
            favicon = codecs.encode(response.content, "base64")
            hash_value = mmh3.hash(favicon)
            return hash_value
    except Exception as e:
        print(f"Error: {e}", file=sys.stderr)
    return None

if __name__ == "__main__":
    url = sys.argv[1] if len(sys.argv) > 1 else "https://target.com/favicon.ico"
    h = get_favicon_hash(url)
    if h:
        print(f"Favicon hash: {h}")
        print(f"Shodan query: http.favicon.hash:{h}")
        print(f"FOFA query: icon_hash=\"{h}\"")
```

```bash
# Quick one-liner hash calculation
python3 -c "
import mmh3, codecs, requests
r = requests.get('https://<target-domain>/favicon.ico', verify=False)
print(mmh3.hash(codecs.encode(r.content, 'base64')))
"

# Hash from local file
python3 -c "
import mmh3, codecs
with open('favicon.ico', 'rb') as f:
    print(mmh3.hash(codecs.encode(f.read(), 'base64')))
"

# Batch hash calculation for multiple targets
while read domain; do
  hash=$(python3 -c "
import mmh3, codecs, requests
try:
    r = requests.get('https://$domain/favicon.ico', verify=False, timeout=5)
    if r.status_code == 200:
        print(mmh3.hash(codecs.encode(r.content, 'base64')))
except: pass
" 2>/dev/null)
  if [ -n "$hash" ]; then
    echo "$domain: $hash"
  fi
done < domains.txt > favicon-hashes.txt
```

### Phase 3: Shodan Favicon Searching

Use calculated hashes to discover related infrastructure on Shodan.

```bash
# Shodan CLI search by favicon hash
shodan search "http.favicon.hash:<hash-value>"

# Shodan search with additional filters
shodan search "http.favicon.hash:<hash-value> org:<target-org>"

# Shodan search limiting to specific country
shodan search "http.favicon.hash:<hash-value> country:US"

# Shodan count for scale assessment
shodan count "http.favicon.hash:<hash-value>"

# Shodan download results
shodan download results "http.favicon.hash:<hash-value>"
shodan parse --fields ip_str,port,org results.json.gz

# Shodan search via API
curl -s "https://api.shodan.io/shodan/host/search?key=<API_KEY>&query=http.favicon.hash:<hash-value>"

# Shodan web interface queries (manual)
# https://www.shodan.io/search?query=http.favicon.hash:<hash-value>

# Find all instances of specific application by known hash
# Example known hashes:
# JIRA: 116323821
# Confluence: -305179312
# GitLab: -1455827863
# Jenkins: 81586312
# Grafana: -1399433489
# Kibana: 1497819917
# phpMyAdmin: -980588964
# WordPress: -1582024024

shodan search "http.favicon.hash:116323821"   # Find JIRA instances
shodan search "http.favicon.hash:81586312"     # Find Jenkins instances
```

### Phase 4: Alternative Search Engines

Search Censys, FOFA, and ZoomEye for additional coverage.

```bash
# Censys search (web interface)
# https://search.censys.io/search?q=services.http.response.favicons.md5_hash:<md5-hash>

# Censys CLI search
censys search "services.http.response.favicons.md5_hash:<md5-hash>"

# Calculate MD5 hash for Censys
md5sum favicon.ico

# FOFA search (web interface)
# https://fofa.info/result?qbase64=<base64-encoded-query>
# Query: icon_hash="<mmh3-hash>"

# ZoomEye search
# https://www.zoomeye.org/searchResult?q=iconhash:<hash>

# Hunter.io for additional correlation
# https://hunter.how/search?query=favicon.hash:<hash>

# Compare results across engines
echo "=== Cross-Engine Favicon Search ===" > favicon-search-results.txt
echo "Hash: <hash-value>" >> favicon-search-results.txt
echo "" >> favicon-search-results.txt
echo "Shodan results:" >> favicon-search-results.txt
shodan count "http.favicon.hash:<hash-value>" >> favicon-search-results.txt
echo "" >> favicon-search-results.txt
```

### Phase 5: FavFreak Batch Analysis

Use FavFreak for automated favicon analysis across many targets.

```bash
# FavFreak from URL list
cat subdomains.txt | python3 favfreak.py -o favfreak-output

# FavFreak with custom output
cat urls.txt | python3 favfreak.py -o results/

# Generate URL list from subdomain list
while read sub; do
  echo "https://$sub/favicon.ico"
done < subdomains.txt > favicon-urls.txt

# Group targets by favicon hash (identify related infrastructure)
cat favfreak-output/*.json | python3 -c "
import json, sys, collections
hashes = collections.defaultdict(list)
for line in sys.stdin:
    try:
        data = json.loads(line)
        for url, h in data.items():
            hashes[h].append(url)
    except: pass
for h, urls in sorted(hashes.items(), key=lambda x: len(x[1]), reverse=True):
    if len(urls) > 1:
        print(f'Hash {h} ({len(urls)} hosts):')
        for u in urls:
            print(f'  {u}')
"
```

### Phase 6: Technology Identification via Favicon

Map favicon hashes to known technologies and frameworks.

```bash
# Common technology favicon hashes database
# Build your own or use known references

# Check against known application hashes
python3 << 'PYEOF'
KNOWN_HASHES = {
    116323821: "Atlassian JIRA",
    -305179312: "Atlassian Confluence",
    -1455827863: "GitLab",
    81586312: "Jenkins",
    -1399433489: "Grafana",
    1497819917: "Kibana",
    -980588964: "phpMyAdmin",
    -1582024024: "WordPress",
    -335242539: "Apache Tomcat",
    -656811182: "Spring Boot",
    1485257654: "Fortinet FortiGate",
    -1193961279: "Citrix NetScaler",
    988422585: "SonarQube",
    491618267: "Sophos",
    -1588080585: "Exchange OWA",
    442749392: "Webmin",
    116323821: "JIRA",
    -244067125: "F5 BIG-IP",
}

import mmh3, codecs, sys

with open(sys.argv[1], 'rb') as f:
    h = mmh3.hash(codecs.encode(f.read(), 'base64'))

tech = KNOWN_HASHES.get(h, "Unknown")
print(f"Hash: {h}")
print(f"Technology: {tech}")
PYEOF

# Batch technology identification
while read domain; do
  python3 -c "
import mmh3, codecs, requests
try:
    r = requests.get('https://$domain/favicon.ico', verify=False, timeout=5)
    if r.status_code == 200:
        h = mmh3.hash(codecs.encode(r.content, 'base64'))
        print(f'$domain: {h}')
except: pass
" 2>/dev/null
done < domains.txt

# Compare favicons visually (download and inspect)
for domain in domain1.com domain2.com domain3.com; do
  curl -sL "https://$domain/favicon.ico" -o "favicons/${domain}.ico"
done
# Use file command to check format
file favicons/*.ico
```

### Phase 7: Results Analysis and Reporting

```bash
# Consolidate all findings
echo "=== Favicon Hash Reconnaissance Report ===" > favicon-report.txt
echo "Date: $(date)" >> favicon-report.txt
echo "" >> favicon-report.txt

# List all unique hashes found
echo "--- Unique Favicon Hashes ---" >> favicon-report.txt
sort -u favicon-hashes.txt >> favicon-report.txt
echo "" >> favicon-report.txt

# Infrastructure discovered via Shodan
echo "--- Related Infrastructure ---" >> favicon-report.txt
while read line; do
  hash=$(echo "$line" | awk -F': ' '{print $2}')
  domain=$(echo "$line" | awk -F': ' '{print $1}')
  count=$(shodan count "http.favicon.hash:$hash" 2>/dev/null)
  echo "$domain (hash: $hash) - $count instances found" >> favicon-report.txt
done < favicon-hashes.txt

# Identify non-target infrastructure sharing the same favicon
echo "" >> favicon-report.txt
echo "--- Technology Fingerprints ---" >> favicon-report.txt
# Include technology identification results
```

## Quick Reference

| Task | Command |
|------|---------|
| Download favicon | `curl -sL "https://<target>/favicon.ico" -o favicon.ico` |
| Calculate mmh3 hash | Python: `mmh3.hash(codecs.encode(data, 'base64'))` |
| Shodan search | `shodan search "http.favicon.hash:<hash>"` |
| Shodan count | `shodan count "http.favicon.hash:<hash>"` |
| MD5 for Censys | `md5sum favicon.ico` |
| FavFreak batch | `cat urls.txt \| python3 favfreak.py -o output/` |
| Find JIRA instances | `shodan search "http.favicon.hash:116323821"` |
| Find Jenkins | `shodan search "http.favicon.hash:81586312"` |
| FOFA query | `icon_hash="<hash>"` |
| Extract favicon URL | `curl -s <url> \| grep -i 'rel="icon"'` |

## Constraints

- **API key requirements**: Shodan, Censys, and FOFA require API keys; free tiers have rate limits
- **Hash collisions**: Different favicons can produce the same mmh3 hash; verify visually
- **CDN interference**: CDNs may serve generic or cached favicons that do not represent the actual application
- **Dynamic favicons**: Some applications generate favicons dynamically or use data URIs
- **Custom favicons**: Organizations may customize default application favicons, breaking hash matching
- **Rate limits**: Search engine APIs have query limits; batch queries efficiently
- **Scope boundaries**: Infrastructure discovered via favicon search may belong to third parties; verify ownership
- **False associations**: Shared favicons (e.g., default Apache) do not imply organizational relationship
- **SVG favicons**: Modern sites may use SVG favicons which require different hashing approaches
- **Historical accuracy**: Search engine indexes may be stale; discovered hosts may no longer be running the identified service
