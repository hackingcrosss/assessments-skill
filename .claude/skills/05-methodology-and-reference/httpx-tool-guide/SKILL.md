---
name: httpx-tool-guide
description: >
  ProjectDiscovery httpx for HTTP probing: status codes, tech detection,
  content-length analysis, CDN detection, favicon hashing, screenshot
  capture, pipeline integration with nuclei/subfinder. Use when using httpx
  for web application reconnaissance and probing.
---

# httpx Tool Guide

## Purpose

Provide a practical guide for using ProjectDiscovery's httpx as an HTTP
probing and reconnaissance tool during web application security assessments.
This skill covers installation, probing techniques, technology detection,
output formatting, and pipeline integration with other ProjectDiscovery
tools for efficient large-scale reconnaissance.

## Prerequisites

- Go 1.21+ installed (for source installation) or download binary
- httpx installed: `go install -v github.com/projectdiscovery/httpx/cmd/httpx@latest`
- Input sources: subdomain lists, IP ranges, or URLs
- subfinder, nuclei, and naabu (optional, for pipeline integration)
- Written authorization for all target domains
- Sufficient bandwidth for large-scale probing

## Core Workflow

### Phase 1 — Installation and Basic Probing

Install httpx and perform initial HTTP probing.

```bash
# Install httpx
go install -v github.com/projectdiscovery/httpx/cmd/httpx@latest

# Or download pre-built binary
wget https://github.com/projectdiscovery/httpx/releases/latest/download/httpx_linux_amd64.zip
unzip httpx_linux_amd64.zip
chmod +x httpx
sudo mv httpx /usr/local/bin/

# Verify installation
httpx -version

# Basic probe — check if hosts are alive
echo "target.example" | httpx

# Probe multiple hosts from file
httpx -l hosts.txt

# Probe with full URL output
cat hosts.txt | httpx -silent

# Probe specific ports
echo "target.example" | httpx -ports 80,443,8080,8443,8000,3000,9090

# Probe common web ports
echo "target.example" | httpx -ports http,https

# Probe with custom port range
echo "target.example" | httpx -ports 1-10000

# Follow redirects and show final URL
echo "target.example" | httpx -follow-redirects -location

# Probe with specific HTTP method
echo "target.example" | httpx -method HEAD
echo "target.example" | httpx -method OPTIONS
```

### Phase 2 — Response Analysis and Filtering

Extract detailed information from HTTP responses.

```bash
# Status code, content length, and title
cat hosts.txt | httpx -status-code -content-length -title -silent

# Full response details
cat hosts.txt | httpx -status-code -content-length -title -web-server \
  -tech-detect -content-type -silent

# Filter by status code
cat hosts.txt | httpx -mc 200,301,302 -silent
cat hosts.txt | httpx -fc 404,503 -silent

# Filter by content length (find unique responses)
cat hosts.txt | httpx -ml 0 -silent         # Empty responses
cat hosts.txt | httpx -fl 0 -silent         # Exclude empty responses

# Filter by regex in response body
cat hosts.txt | httpx -match-regex "admin|dashboard|login" -silent

# Filter by title
cat hosts.txt | httpx -match-string "Login" -silent

# Extract response headers
cat hosts.txt | httpx -include-response-header -silent

# Show response hash for deduplication
cat hosts.txt | httpx -hash md5 -silent

# Word count and line count filtering
cat hosts.txt | httpx -word-count -line-count -silent

# Content type filtering
cat hosts.txt | httpx -match-regex "application/json" -content-type -silent
```

### Phase 3 — Technology Detection and Fingerprinting

Identify web technologies, frameworks, and servers.

```bash
# Technology detection (Wappalyzer-based)
cat hosts.txt | httpx -tech-detect -silent

# Web server identification
cat hosts.txt | httpx -web-server -silent

# Favicon hash for technology fingerprinting
cat hosts.txt | httpx -favicon -silent

# Calculate favicon hash manually for matching
echo "https://target.example" | httpx -favicon-hash

# CDN detection
cat hosts.txt | httpx -cdn -silent

# CDN provider identification
cat hosts.txt | httpx -cdn -cdn-name -silent

# TLS certificate information
cat hosts.txt | httpx -tls-grab -tls-probe -silent

# Extract specific TLS details
cat hosts.txt | httpx -tls-grab -json | jq '.tls.subject_cn'

# ASN information
cat hosts.txt | httpx -asn -silent

# IP address resolution
cat hosts.txt | httpx -ip -silent

# CNAME extraction
cat hosts.txt | httpx -cname -silent

# Jarm fingerprinting for TLS server identification
cat hosts.txt | httpx -jarm -silent

# Full fingerprinting pipeline
cat hosts.txt | httpx -status-code -title -web-server -tech-detect \
  -cdn -favicon -ip -asn -silent -o fingerprint-results.txt
```

### Phase 4 — Screenshot Capture and Visual Analysis

Capture screenshots for visual reconnaissance.

```bash
# Capture screenshots of all live hosts
cat hosts.txt | httpx -screenshot -silent -screenshot-timeout 10

# Screenshots saved to ./output/screenshot/ by default

# Custom screenshot output directory
cat hosts.txt | httpx -screenshot -srd /path/to/screenshots -silent

# Combined with other flags for context
cat hosts.txt | httpx -screenshot -title -status-code -tech-detect \
  -silent -o visual-recon.txt

# Screenshot with headless Chrome options
cat hosts.txt | httpx -screenshot -system-chrome -silent

# Use screenshots to identify:
# - Login pages (credential testing targets)
# - Admin panels (high-value targets)
# - Default installations (known vulnerability targets)
# - Custom error pages (information disclosure)
# - Parked/abandoned domains (subdomain takeover candidates)
```

### Phase 5 — JSON Output and Data Processing

Structure output for automated processing and analysis.

```bash
# JSON output for detailed analysis
cat hosts.txt | httpx -json -o results.json

# Extract specific fields from JSON output
cat hosts.txt | httpx -json | jq '{url: .url, status: .status_code, title: .title, tech: .tech}'

# JSON Lines format for streaming processing
cat hosts.txt | httpx -jsonl -o results.jsonl

# CSV output
cat hosts.txt | httpx -csv -o results.csv

# Extract unique technologies found
cat hosts.txt | httpx -tech-detect -json | jq -r '.tech[]?' | sort -u

# Extract all URLs with specific status codes
cat hosts.txt | httpx -json | jq -r 'select(.status_code == 200) | .url'

# Build target-specific intelligence
cat hosts.txt | httpx -json -status-code -title -web-server -tech-detect \
  -content-length -ip -cdn | jq '{
    url: .url,
    status: .status_code,
    title: .title,
    server: .webserver,
    tech: .tech,
    length: .content_length,
    ip: .host,
    cdn: .cdn_name
  }' > intelligence.json

# Group by technology
cat results.json | jq -r '.tech[]?' | sort | uniq -c | sort -rn

# Group by web server
cat results.json | jq -r '.webserver // "unknown"' | sort | uniq -c | sort -rn

# Find anomalous response sizes
cat results.json | jq -r '[.url, .content_length] | @tsv' | sort -t$'\t' -k2 -n
```

### Phase 6 — Pipeline Integration

Chain httpx with other tools for comprehensive reconnaissance.

```bash
# subfinder -> httpx -> nuclei (full recon pipeline)
subfinder -d target.example -silent | httpx -silent | nuclei -t http/ -silent

# subfinder -> httpx with details -> nuclei
subfinder -d target.example -silent | \
  httpx -status-code -title -tech-detect -silent | tee alive-hosts.txt | \
  awk '{print $1}' | nuclei -t http/ -silent -o nuclei-results.txt

# naabu (port scan) -> httpx (HTTP probe)
naabu -host target.example -p 80,443,8080,8443 -silent | httpx -silent

# Full discovery pipeline with output
subfinder -d target.example -all -silent | \
  dnsx -silent | \
  naabu -p 80,443,8080,8443,3000,9090 -silent | \
  httpx -status-code -title -tech-detect -favicon -screenshot \
  -json -o full-recon.json

# Katana (web crawler) -> httpx (validate endpoints)
katana -u https://target.example -silent | httpx -silent

# Probe and immediately scan with nuclei
echo "target.example" | httpx -silent | nuclei -automatic-scan

# Mass subdomain takeover check
subfinder -d target.example -silent | httpx -status-code -follow-redirects \
  -title -json | jq 'select(.status_code == 404 or .title == "") | .url'

# httpx with custom headers (for authenticated probing)
cat hosts.txt | httpx -H "Authorization: Bearer <token>" \
  -H "Cookie: session=<value>" -status-code -silent

# Parallel probing with rate limiting
cat large-hosts.txt | httpx -threads 50 -rate-limit 100 -silent

# Retry failed probes
cat hosts.txt | httpx -retries 3 -timeout 10 -silent
```

### Phase 7 — Advanced Techniques and Automation

```bash
# Virtual host discovery
cat vhost-wordlist.txt | while read vhost; do
  echo "$vhost.target.example"
done | httpx -status-code -content-length -title -silent | \
  sort -t' ' -k3 -n | uniq

# HTTP method enumeration across hosts
for method in GET POST PUT DELETE PATCH OPTIONS HEAD; do
  echo "=== $method ==="
  cat hosts.txt | httpx -method $method -status-code -silent
done

# Response comparison for change detection
cat hosts.txt | httpx -hash md5 -silent > snapshot-$(date +%Y%m%d).txt
# Compare snapshots to detect changes
diff snapshot-20260413.txt snapshot-20260414.txt

# Custom request bodies
echo "https://target.example/api/search" | httpx -method POST \
  -body '{"query":"test"}' -H "Content-Type: application/json" -silent

# Probe with custom resolvers
cat hosts.txt | httpx -resolvers resolvers.txt -silent

# Extract paths from JavaScript files
cat hosts.txt | httpx -path "/robots.txt,/sitemap.xml,/.well-known/security.txt" \
  -status-code -content-length -silent

# Probe with TLS impersonation
cat hosts.txt | httpx -tls-impersonate -silent

# Output to multiple formats simultaneously
cat hosts.txt | httpx -status-code -title -tech-detect \
  -json -o results.json \
  -csv -o results.csv \
  -silent
```

## Quick Reference

| Flag                | Purpose                              | Example                      |
|---------------------|--------------------------------------|------------------------------|
| `-l`                | Input file                           | `-l hosts.txt`               |
| `-status-code`      | Show HTTP status code                | `-sc` (shorthand)            |
| `-content-length`   | Show response length                 | `-cl` (shorthand)            |
| `-title`            | Show page title                      | `-title`                     |
| `-tech-detect`      | Detect technologies                  | `-td` (shorthand)            |
| `-web-server`       | Show server header                   | `-server`                    |
| `-screenshot`       | Capture screenshots                  | `-ss` (shorthand)            |
| `-favicon`          | Show favicon hash                    | `-fh` (shorthand)            |
| `-cdn`              | Detect CDN                           | `-cdn`                       |
| `-json`             | JSON output                          | `-json -o out.json`          |
| `-mc`               | Match status codes                   | `-mc 200,301`                |
| `-fc`               | Filter status codes                  | `-fc 404,500`                |
| `-threads`          | Concurrent threads                   | `-threads 50`                |
| `-rate-limit`       | Requests per second                  | `-rl 100`                    |
| `-follow-redirects` | Follow HTTP redirects                | `-fr`                        |
| `-H`                | Custom header                        | `-H "Auth: Bearer x"`       |

## Constraints

- httpx is a reconnaissance tool, not a vulnerability scanner — pair with nuclei
- Large-scale probing generates significant traffic; use rate limiting
- Screenshot capture requires Chrome/Chromium installed on the system
- Technology detection depends on response content and may miss server-side only tech
- CDN detection is heuristic-based and may produce false positives
- Some WAFs may block httpx user-agent; use `-H "User-Agent: ..."` to customize
- Favicon hashing requires the favicon to be accessible at standard paths
- TLS certificate information requires successful TLS handshake
- JSON output files can grow large for massive target lists — use streaming processing
- Always verify httpx results with manual inspection before reporting
