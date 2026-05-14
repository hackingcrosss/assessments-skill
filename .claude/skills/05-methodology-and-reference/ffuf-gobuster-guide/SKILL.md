---
name: ffuf-gobuster-guide
description: ffuf comprehensive usage (directory/file/VHOST/parameter fuzzing, recursive, rate limiting, filtering), gobuster modes (dir/dns/vhost/fuzz/s3), wordlist selection (SecLists, dirsearch), output filtering, auto-calibration. Use when performing directory/file/VHOST fuzzing or brute-forcing.
---

# ffuf and Gobuster Guide

## Purpose

Provide comprehensive guidance for content discovery and fuzzing using ffuf and Gobuster. Covers directory and file brute-forcing, VHOST enumeration, parameter discovery, recursive scanning, response filtering, auto-calibration, and wordlist selection. Enables penetration testers to efficiently discover hidden content, endpoints, and virtual hosts during web application assessments.

## Prerequisites

- ffuf installed (`go install github.com/ffuf/ffuf/v2@latest`)
- Gobuster installed (`go install github.com/OJ/gobuster/v3@latest`)
- SecLists wordlist collection (`git clone https://github.com/danielmiessler/SecLists.git`)
- Network access to target web applications (authorized scope)
- Burp Suite or similar proxy for request analysis (optional)
- Written authorization for content discovery and fuzzing

## Core Workflow

### Phase 1 - ffuf Directory and File Fuzzing

1. Select appropriate wordlist for the target technology
2. Configure fuzzing parameters and output filtering
3. Execute directory and file discovery scans
4. Analyze and follow up on discovered content

```bash
# Basic directory fuzzing
ffuf -u https://target.com/FUZZ -w /usr/share/seclists/Discovery/Web-Content/directory-list-2.3-medium.txt

# File extension fuzzing
ffuf -u https://target.com/FUZZ \
  -w /usr/share/seclists/Discovery/Web-Content/raft-medium-files.txt \
  -e .php,.asp,.aspx,.jsp,.html,.js,.txt,.bak,.old,.config

# Multiple wordlists with different FUZZ keywords
ffuf -u https://target.com/FUZZ1/FUZZ2 \
  -w /usr/share/seclists/Discovery/Web-Content/raft-small-directories.txt:FUZZ1 \
  -w /usr/share/seclists/Discovery/Web-Content/raft-small-files.txt:FUZZ2

# Recursive fuzzing
ffuf -u https://target.com/FUZZ \
  -w /usr/share/seclists/Discovery/Web-Content/common.txt \
  -recursion -recursion-depth 3 \
  -recursion-strategy greedy

# Output filtering (critical for reducing noise)
# Filter by status code
ffuf -u https://target.com/FUZZ -w wordlist.txt -fc 404,403,500

# Filter by response size (bytes)
ffuf -u https://target.com/FUZZ -w wordlist.txt -fs 1234

# Filter by word count
ffuf -u https://target.com/FUZZ -w wordlist.txt -fw 42

# Filter by line count
ffuf -u https://target.com/FUZZ -w wordlist.txt -fl 10

# Filter by regex on response
ffuf -u https://target.com/FUZZ -w wordlist.txt -fr "Not Found|Error"

# Match (opposite of filter) - only show matching results
ffuf -u https://target.com/FUZZ -w wordlist.txt -mc 200,301,302
ffuf -u https://target.com/FUZZ -w wordlist.txt -ms 500-1000

# Auto-calibration (automatically detect and filter common responses)
ffuf -u https://target.com/FUZZ -w wordlist.txt -ac
ffuf -u https://target.com/FUZZ -w wordlist.txt -acc "404"  # Custom calibration keyword

# Output formats
ffuf -u https://target.com/FUZZ -w wordlist.txt -o results.json -of json
ffuf -u https://target.com/FUZZ -w wordlist.txt -o results.csv -of csv
ffuf -u https://target.com/FUZZ -w wordlist.txt -o results.html -of html
ffuf -u https://target.com/FUZZ -w wordlist.txt -o results.md -of md
```

### Phase 2 - ffuf VHOST and Subdomain Fuzzing

1. Configure VHOST discovery with appropriate Host header fuzzing
2. Set up subdomain enumeration via DNS or Host header
3. Filter false positives from default responses
4. Validate discovered virtual hosts

```bash
# VHOST discovery via Host header
ffuf -u https://TARGET_IP/ -w /usr/share/seclists/Discovery/DNS/subdomains-top1million-5000.txt \
  -H "Host: FUZZ.target.com" -ac

# VHOST with custom filtering (filter default response size)
ffuf -u https://TARGET_IP/ -w subdomains.txt \
  -H "Host: FUZZ.target.com" -fs 4242

# Subdomain discovery via DNS
ffuf -u https://FUZZ.target.com/ \
  -w /usr/share/seclists/Discovery/DNS/subdomains-top1million-20000.txt \
  -ac

# VHOST with HTTPS and SNI
ffuf -u https://TARGET_IP/ -w subdomains.txt \
  -H "Host: FUZZ.target.com" \
  -ac -sni FUZZ.target.com

# Multiple VHOST patterns
ffuf -u http://TARGET_IP/ -w subdomains.txt \
  -H "Host: FUZZ.target.com" \
  -H "Host: FUZZ-admin.target.com" \
  -ac

# VHOST with authentication
ffuf -u https://TARGET_IP/ -w subdomains.txt \
  -H "Host: FUZZ.target.com" \
  -H "Cookie: session=AUTH_COOKIE" \
  -ac
```

### Phase 3 - ffuf Parameter and Value Fuzzing

1. Discover hidden GET and POST parameters
2. Fuzz parameter values for vulnerabilities
3. Test for injection points in API endpoints
4. Discover hidden form fields and API parameters

```bash
# GET parameter name fuzzing
ffuf -u "https://target.com/page?FUZZ=test" \
  -w /usr/share/seclists/Discovery/Web-Content/burp-parameter-names.txt \
  -ac

# POST parameter name fuzzing
ffuf -u https://target.com/api/endpoint \
  -w /usr/share/seclists/Discovery/Web-Content/burp-parameter-names.txt \
  -X POST -d "FUZZ=test" \
  -H "Content-Type: application/x-www-form-urlencoded" \
  -ac

# JSON parameter fuzzing
ffuf -u https://target.com/api/endpoint \
  -w params.txt \
  -X POST -d '{"FUZZ": "test"}' \
  -H "Content-Type: application/json" \
  -ac

# Parameter value fuzzing (e.g., IDOR)
ffuf -u "https://target.com/api/user/FUZZ" \
  -w <(seq 1 10000) \
  -H "Authorization: Bearer TOKEN" \
  -mc 200 -ac

# Header value fuzzing
ffuf -u https://target.com/admin \
  -w /usr/share/seclists/Discovery/Web-Content/common.txt \
  -H "X-Custom-Header: FUZZ" \
  -ac

# Fuzz with request from file (Burp-style)
# Create request file with FUZZ keyword
ffuf -request request.txt -request-proto https \
  -w wordlist.txt -ac

# Two-position fuzzing (username:password)
ffuf -u https://target.com/login \
  -X POST -d "user=FUZZ1&pass=FUZZ2" \
  -w users.txt:FUZZ1 -w passwords.txt:FUZZ2 \
  -H "Content-Type: application/x-www-form-urlencoded" \
  -fc 401 -mode clusterbomb

# Fuzzing modes:
# clusterbomb - all combinations of wordlists (default for multi-FUZZ)
# pitchfork   - parallel iteration of wordlists (line by line)
# sniper      - single wordlist, one position at a time
```

### Phase 4 - ffuf Advanced Configuration

1. Configure rate limiting and threading
2. Set up proxy and authentication
3. Handle cookies and session management
4. Tune performance for different environments

```bash
# Rate limiting
ffuf -u https://target.com/FUZZ -w wordlist.txt \
  -rate 100                    # 100 requests per second

# Threading
ffuf -u https://target.com/FUZZ -w wordlist.txt \
  -t 50                        # 50 concurrent threads (default 40)

# Timeout and delay
ffuf -u https://target.com/FUZZ -w wordlist.txt \
  -timeout 10                  # 10 second timeout per request

# Proxy configuration
ffuf -u https://target.com/FUZZ -w wordlist.txt \
  -x http://127.0.0.1:8080    # Through Burp Suite

# Replay proxy (send only matching results through proxy)
ffuf -u https://target.com/FUZZ -w wordlist.txt \
  -replay-proxy http://127.0.0.1:8080 -ac

# Custom headers and cookies
ffuf -u https://target.com/FUZZ -w wordlist.txt \
  -H "Authorization: Bearer eyJ..." \
  -H "X-Custom: value" \
  -b "session=abc123; token=xyz"

# Custom User-Agent
ffuf -u https://target.com/FUZZ -w wordlist.txt \
  -H "User-Agent: Mozilla/5.0 (Windows NT 10.0; Win64; x64)"

# Follow redirects
ffuf -u https://target.com/FUZZ -w wordlist.txt -r

# HTTP method specification
ffuf -u https://target.com/FUZZ -w wordlist.txt -X PUT

# Input from stdin
cat wordlist.txt | ffuf -u https://target.com/FUZZ -w -

# Silent mode with only results
ffuf -u https://target.com/FUZZ -w wordlist.txt -s

# Color output control
ffuf -u https://target.com/FUZZ -w wordlist.txt -c  # Colorize (default)

# Maximum execution time
ffuf -u https://target.com/FUZZ -w wordlist.txt -maxtime 300     # 5 minutes total
ffuf -u https://target.com/FUZZ -w wordlist.txt -maxtime-job 60  # Per job timeout
```

### Phase 5 - Gobuster Directory and DNS Modes

1. Run directory brute-forcing with appropriate options
2. Perform DNS subdomain enumeration
3. Use VHOST discovery mode
4. Leverage S3 bucket enumeration

```bash
# Gobuster directory mode
gobuster dir -u https://target.com \
  -w /usr/share/seclists/Discovery/Web-Content/directory-list-2.3-medium.txt \
  -t 50 -o gobuster_dir.txt

# Directory mode with extensions
gobuster dir -u https://target.com \
  -w /usr/share/seclists/Discovery/Web-Content/common.txt \
  -x php,asp,aspx,jsp,html,txt,bak,old \
  -t 50 -o gobuster_dir_ext.txt

# Directory with authentication
gobuster dir -u https://target.com \
  -w wordlist.txt \
  -c "session=COOKIE_VALUE" \
  -H "Authorization: Bearer TOKEN"

# Directory with status code filtering
gobuster dir -u https://target.com \
  -w wordlist.txt \
  -s "200,204,301,302,307,401,403" \
  -b "404,500"

# Follow redirects
gobuster dir -u https://target.com -w wordlist.txt -r

# Wildcard detection and handling
gobuster dir -u https://target.com -w wordlist.txt --wildcard

# DNS subdomain enumeration
gobuster dns -d target.com \
  -w /usr/share/seclists/Discovery/DNS/subdomains-top1million-5000.txt \
  -t 50 -o gobuster_dns.txt

# DNS with custom resolver
gobuster dns -d target.com -w subdomains.txt \
  -r 8.8.8.8 -t 50

# DNS with wildcard handling
gobuster dns -d target.com -w subdomains.txt --wildcard

# VHOST enumeration
gobuster vhost -u https://target.com \
  -w /usr/share/seclists/Discovery/DNS/subdomains-top1million-5000.txt \
  -t 50 -o gobuster_vhost.txt

# VHOST with append domain
gobuster vhost -u https://target.com \
  -w subdomains.txt --append-domain

# S3 bucket enumeration
gobuster s3 -w /usr/share/seclists/Discovery/Web-Content/common.txt \
  -o gobuster_s3.txt

# Fuzz mode (similar to ffuf)
gobuster fuzz -u "https://target.com/FUZZ" \
  -w wordlist.txt -b "404,403"

# TLS/certificate mode
gobuster dir -u https://target.com -w wordlist.txt -k  # Skip TLS verification

# Proxy support
gobuster dir -u https://target.com -w wordlist.txt \
  --proxy http://127.0.0.1:8080
```

### Phase 6 - Wordlist Selection and Management

1. Choose wordlists appropriate for the target technology
2. Generate custom wordlists from target content
3. Combine and deduplicate wordlists
4. Create technology-specific extension lists

```bash
# SecLists recommended wordlists by use case:

# General directory discovery:
# /usr/share/seclists/Discovery/Web-Content/directory-list-2.3-medium.txt  (220k entries)
# /usr/share/seclists/Discovery/Web-Content/directory-list-2.3-small.txt   (87k entries)
# /usr/share/seclists/Discovery/Web-Content/common.txt                     (4.7k entries - fast)
# /usr/share/seclists/Discovery/Web-Content/raft-medium-directories.txt    (30k entries)

# File discovery:
# /usr/share/seclists/Discovery/Web-Content/raft-medium-files.txt
# /usr/share/seclists/Discovery/Web-Content/raft-medium-words.txt

# API endpoint discovery:
# /usr/share/seclists/Discovery/Web-Content/api/api-endpoints.txt
# /usr/share/seclists/Discovery/Web-Content/api/api-seen-in-wild.txt

# Technology-specific:
# /usr/share/seclists/Discovery/Web-Content/CMS/wordpress.fuzz.txt
# /usr/share/seclists/Discovery/Web-Content/CMS/joomla-tests.txt
# /usr/share/seclists/Discovery/Web-Content/CGIs.txt
# /usr/share/seclists/Discovery/Web-Content/IIS.fuzz.txt
# /usr/share/seclists/Discovery/Web-Content/apache.txt
# /usr/share/seclists/Discovery/Web-Content/nginx.txt
# /usr/share/seclists/Discovery/Web-Content/tomcat.txt

# DNS/Subdomain:
# /usr/share/seclists/Discovery/DNS/subdomains-top1million-5000.txt   (fast)
# /usr/share/seclists/Discovery/DNS/subdomains-top1million-20000.txt  (medium)
# /usr/share/seclists/Discovery/DNS/subdomains-top1million-110000.txt (thorough)

# Parameter names:
# /usr/share/seclists/Discovery/Web-Content/burp-parameter-names.txt

# Generate custom wordlist from target
cewl https://target.com -d 3 -m 5 -w custom_wordlist.txt

# Combine wordlists and deduplicate
cat wordlist1.txt wordlist2.txt | sort -u > combined.txt

# Technology-specific extension lists
# PHP:  .php,.php3,.php4,.php5,.phtml,.phar,.inc,.bak,.old,.config
# ASP:  .asp,.aspx,.ashx,.asmx,.config,.bak
# Java: .jsp,.jsf,.do,.action,.java,.class,.jar,.war
# Node: .js,.json,.ts,.map,.env,.config
# Python: .py,.pyc,.pyo,.wsgi,.cfg
# Ruby: .rb,.erb,.yml,.yaml,.config
```

### Phase 7 - Workflow Integration and Comparison

1. Chain discovery tools for comprehensive coverage
2. Compare ffuf and Gobuster for different use cases
3. Integrate results with other tools
4. Document findings systematically

```bash
# Comprehensive discovery workflow:

# Step 1: Quick scan with common wordlist
ffuf -u https://target.com/FUZZ \
  -w /usr/share/seclists/Discovery/Web-Content/common.txt \
  -ac -o quick_scan.json -of json

# Step 2: Technology-specific scan based on Step 1 findings
ffuf -u https://target.com/FUZZ \
  -w /usr/share/seclists/Discovery/Web-Content/CMS/wordpress.fuzz.txt \
  -ac -o wp_scan.json -of json

# Step 3: Deep scan with extensions
ffuf -u https://target.com/FUZZ \
  -w /usr/share/seclists/Discovery/Web-Content/raft-medium-words.txt \
  -e .php,.txt,.bak,.old,.config \
  -ac -o deep_scan.json -of json

# Step 4: Recursive on discovered directories
ffuf -u https://target.com/admin/FUZZ \
  -w /usr/share/seclists/Discovery/Web-Content/common.txt \
  -e .php,.txt -ac -o admin_scan.json -of json

# Tool comparison guide:
#
# | Feature          | ffuf              | Gobuster         |
# |------------------|--------------------|--------------------|
# | Speed            | Very fast          | Fast               |
# | Auto-calibration | Yes (-ac)          | No                 |
# | Regex filtering  | Yes (-fr)          | No                 |
# | Replay proxy     | Yes                | No                 |
# | Recursive        | Yes                | No                 |
# | Multi-wordlist   | Yes (FUZZ1,FUZZ2)  | No                 |
# | POST fuzzing     | Yes                | Limited            |
# | S3 enumeration   | No                 | Yes (s3 mode)      |
# | DNS brute        | Limited            | Yes (dns mode)     |
# | Output formats   | JSON,CSV,HTML,MD   | Text               |
# | Request file     | Yes (-request)     | No                 |
# | Clustering modes | Yes                | No                 |
#
# Recommendation:
# - Use ffuf for web content fuzzing, parameter discovery, and complex scenarios
# - Use Gobuster for simple directory/DNS/VHOST enumeration
# - Use both for comprehensive coverage with different wordlists
```

## Quick Reference

| Item | Detail |
|------|--------|
| ffuf Basic Dir | `ffuf -u URL/FUZZ -w wordlist.txt -ac` |
| ffuf VHOST | `ffuf -u http://IP/ -H "Host: FUZZ.domain" -w subs.txt -ac` |
| ffuf Params | `ffuf -u "URL?FUZZ=test" -w params.txt -ac` |
| ffuf Filter Size | `-fs SIZE` (exclude by response size) |
| ffuf Filter Code | `-fc 404,403` (exclude by status code) |
| ffuf Match Code | `-mc 200,301` (include only these codes) |
| ffuf Auto-calibrate | `-ac` (auto-detect and filter default responses) |
| ffuf Recursion | `-recursion -recursion-depth 3` |
| Gobuster Dir | `gobuster dir -u URL -w wordlist.txt -t 50` |
| Gobuster DNS | `gobuster dns -d domain -w subs.txt -t 50` |
| Gobuster VHOST | `gobuster vhost -u URL -w subs.txt` |
| Quick Wordlist | `common.txt` (~4.7k, fast initial scan) |
| Medium Wordlist | `directory-list-2.3-medium.txt` (~220k, thorough) |
| Param Wordlist | `burp-parameter-names.txt` |

## Constraints

- Always obtain authorization before performing content discovery against targets
- Rate limit scans against production systems to avoid performance degradation
- Auto-calibration (-ac) may not catch all false positive patterns; validate results manually
- Large wordlists with extensions multiply the number of requests exponentially
- Recursive fuzzing can generate enormous numbers of requests; set depth limits
- DNS brute-forcing may trigger rate limiting from DNS resolvers
- Gobuster does not support auto-calibration; manual filtering is required
- Never brute-force authentication endpoints without explicit authorization
- Monitor target response times during scanning and reduce rate if degradation occurs
- Document all discovered content and coordinate with the client before accessing sensitive paths
