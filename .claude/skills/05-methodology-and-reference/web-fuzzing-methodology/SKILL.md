---
name: web-fuzzing-methodology
description: >
  Web input fuzzing methodology: parameter fuzzing, header fuzzing, path
  fuzzing, file format fuzzing, ffuf/wfuzz/Burp Intruder techniques, custom
  wordlist generation, mutation strategies. Use when performing systematic
  fuzzing of web application inputs.
---

# Web Fuzzing Methodology

## Purpose

Provide a structured methodology for fuzzing web application inputs to
discover hidden content, bypass security controls, and identify injection
vulnerabilities. This skill covers parameter, header, path, and file format
fuzzing using ffuf, wfuzz, and Burp Intruder with guidance on wordlist
selection and custom payload generation.

## Prerequisites

- ffuf installed: `go install github.com/ffuf/ffuf/v2@latest`
- wfuzz installed: `pip3 install wfuzz`
- Burp Suite with Intruder configured
- SecLists wordlists: `git clone https://github.com/danielmiessler/SecLists.git`
- Custom wordlist tools: CeWL, crunch, or similar
- Target application URL and authentication credentials
- Written authorization for fuzzing activities

## Core Workflow

### Phase 1 — Target Analysis and Wordlist Selection

Analyze the target to select appropriate fuzzing strategies and wordlists.

```bash
# Identify the technology stack to select relevant wordlists
curl -sI https://target.example/ | grep -iE "server|x-powered-by|x-aspnet"

# Map known URL patterns
curl -s https://target.example/robots.txt
curl -s https://target.example/sitemap.xml

# Generate target-specific wordlist with CeWL
cewl https://target.example -d 3 -m 5 -w target-wordlist.txt

# Common wordlist locations (SecLists)
# Directories:    /SecLists/Discovery/Web-Content/directory-list-2.3-medium.txt
# Files:          /SecLists/Discovery/Web-Content/raft-large-files.txt
# Parameters:     /SecLists/Discovery/Web-Content/burp-parameter-names.txt
# API endpoints:  /SecLists/Discovery/Web-Content/api/api-endpoints.txt
# Subdomains:     /SecLists/Discovery/DNS/subdomains-top1million-5000.txt
# Usernames:      /SecLists/Usernames/top-usernames-shortlist.txt
# Passwords:      /SecLists/Passwords/Common-Credentials/top-1000.txt
# XSS payloads:   /SecLists/Fuzzing/XSS/XSS-BruteLogic.txt
# SQLi payloads:  /SecLists/Fuzzing/SQLi/Generic-SQLi.txt
# LFI payloads:   /SecLists/Fuzzing/LFI/LFI-gracefulsecurity-linux.txt

# Create combined wordlist from multiple sources
cat /SecLists/Discovery/Web-Content/common.txt \
    /SecLists/Discovery/Web-Content/raft-medium-words.txt | \
    sort -u > combined-wordlist.txt

# Generate wordlist mutations
# Add common extensions to directory wordlist
for ext in php asp aspx jsp html txt xml json; do
  sed "s/$/.${ext}/" /SecLists/Discovery/Web-Content/common.txt
done > wordlist-with-extensions.txt
```

### Phase 2 — Directory and Path Fuzzing

Discover hidden directories, files, and endpoints.

```bash
# Basic directory fuzzing with ffuf
ffuf -u https://target.example/FUZZ -w /SecLists/Discovery/Web-Content/directory-list-2.3-medium.txt \
  -mc 200,301,302,403 -o dir-results.json -of json

# Recursive directory fuzzing
ffuf -u https://target.example/FUZZ -w /SecLists/Discovery/Web-Content/common.txt \
  -recursion -recursion-depth 3 -mc 200,301,302

# File discovery with extensions
ffuf -u https://target.example/FUZZ -w /SecLists/Discovery/Web-Content/raft-large-files.txt \
  -e .php,.asp,.aspx,.jsp,.html,.js,.txt,.xml,.json,.bak,.old,.conf \
  -mc 200,301,302,403

# Backup file discovery
ffuf -u https://target.example/FUZZ -w /SecLists/Discovery/Web-Content/common.txt \
  -e .bak,.old,.orig,.save,.swp,.tmp,~,.copy,.backup,.zip,.tar.gz \
  -mc 200

# Filter by response size to eliminate default pages
ffuf -u https://target.example/FUZZ -w wordlist.txt \
  -mc all -fs 1234  # Filter out responses of size 1234 (default 404 page)

# Filter by word count
ffuf -u https://target.example/FUZZ -w wordlist.txt \
  -mc all -fw 42  # Filter responses with 42 words

# Filter by line count
ffuf -u https://target.example/FUZZ -w wordlist.txt \
  -mc all -fl 10

# Auto-calibrate filters
ffuf -u https://target.example/FUZZ -w wordlist.txt -ac

# wfuzz equivalent
wfuzz -c -z file,/SecLists/Discovery/Web-Content/common.txt \
  --hc 404 https://target.example/FUZZ

# Virtual host discovery
ffuf -u https://target.example/ -w /SecLists/Discovery/DNS/subdomains-top1million-5000.txt \
  -H "Host: FUZZ.target.example" -mc 200 -fs 1234
```

### Phase 3 — Parameter Fuzzing

Discover hidden parameters and test input handling.

```bash
# GET parameter name discovery
ffuf -u "https://target.example/page?FUZZ=test" \
  -w /SecLists/Discovery/Web-Content/burp-parameter-names.txt \
  -mc 200 -fs 1234 -ac

# POST parameter name discovery
ffuf -u https://target.example/api/action \
  -X POST -H "Content-Type: application/x-www-form-urlencoded" \
  -d "FUZZ=test" \
  -w /SecLists/Discovery/Web-Content/burp-parameter-names.txt \
  -mc 200 -fs 1234

# JSON parameter discovery
ffuf -u https://target.example/api/action \
  -X POST -H "Content-Type: application/json" \
  -d '{"FUZZ":"test"}' \
  -w /SecLists/Discovery/Web-Content/burp-parameter-names.txt \
  -mc 200 -fs 1234

# Parameter value fuzzing (e.g., for ID enumeration)
ffuf -u "https://target.example/api/users/FUZZ" \
  -w <(seq 1 1000) -mc 200

# Multi-position fuzzing (username and password)
ffuf -u https://target.example/login \
  -X POST -d "username=FUZZ1&password=FUZZ2" \
  -w usernames.txt:FUZZ1 -w passwords.txt:FUZZ2 \
  -mode clusterbomb -mc 200,302

# wfuzz parameter fuzzing
wfuzz -c -z file,/SecLists/Discovery/Web-Content/burp-parameter-names.txt \
  --hc 404 "https://target.example/page?FUZZ=test"

# Arjun for automated parameter discovery
arjun -u https://target.example/endpoint -m GET POST
```

### Phase 4 — Header Fuzzing

Test HTTP header injection and discover header-based behaviors.

```bash
# Header name fuzzing
ffuf -u https://target.example/ \
  -H "FUZZ: test_value" \
  -w /SecLists/Discovery/Web-Content/BurpSuite-ParamMiner/uppercase-headers.txt \
  -mc all -ac

# Host header fuzzing for virtual hosts
ffuf -u https://target.example/ \
  -H "Host: FUZZ" \
  -w /SecLists/Discovery/DNS/subdomains-top1million-5000.txt \
  -mc 200 -fs 1234

# X-Forwarded-For bypass testing
for ip in 127.0.0.1 10.0.0.1 172.16.0.1 192.168.1.1 localhost; do
  CODE=$(curl -s -o /dev/null -w "%{http_code}" \
    -H "X-Forwarded-For: $ip" https://target.example/admin)
  echo "$ip: $CODE"
done

# Header value fuzzing for injection
ffuf -u https://target.example/ \
  -H "X-Custom-Header: FUZZ" \
  -w /SecLists/Fuzzing/special-chars.txt -mc all -ac

# Content-Type fuzzing
for ct in "application/json" "application/xml" "text/plain" \
  "application/x-www-form-urlencoded" "multipart/form-data" \
  "application/javascript" "text/html"; do
  CODE=$(curl -s -o /dev/null -w "%{http_code}" \
    -H "Content-Type: $ct" -X POST \
    -d "test=data" https://target.example/api/endpoint)
  echo "$ct: $CODE"
done

# Accept header fuzzing
ffuf -u https://target.example/api/data \
  -H "Accept: FUZZ" \
  -w <(echo -e "application/json\napplication/xml\ntext/html\ntext/csv\napplication/pdf") \
  -mc all -ac
```

### Phase 5 — Injection Payload Fuzzing

Fuzz with security-specific payloads for vulnerability discovery.

```bash
# XSS payload fuzzing
ffuf -u "https://target.example/search?q=FUZZ" \
  -w /SecLists/Fuzzing/XSS/XSS-BruteLogic.txt \
  -mc 200 -mr "<script|onerror|onload|alert"

# SQL injection fuzzing
ffuf -u "https://target.example/api/users?id=FUZZ" \
  -w /SecLists/Fuzzing/SQLi/Generic-SQLi.txt \
  -mc all -ac -fs 1234

# Path traversal fuzzing
ffuf -u "https://target.example/file?path=FUZZ" \
  -w /SecLists/Fuzzing/LFI/LFI-gracefulsecurity-linux.txt \
  -mc 200 -fs 0

# SSTI payload fuzzing
ffuf -u "https://target.example/template?name=FUZZ" \
  -w /SecLists/Fuzzing/template-engines-special-vars.txt \
  -mc 200 -ac

# Command injection fuzzing
ffuf -u "https://target.example/api/ping?host=FUZZ" \
  -w /SecLists/Fuzzing/command-injection-commix.txt \
  -mc all -ac

# wfuzz with encoders for bypass
wfuzz -c -z file,/SecLists/Fuzzing/XSS/XSS-BruteLogic.txt,urlencode \
  --hc 404 "https://target.example/search?q=FUZZ"

# Double URL encoding
wfuzz -c -z file,payloads.txt,urlencode-urlencode \
  --hc 404 "https://target.example/path?input=FUZZ"

# Burp Intruder equivalent: use Sniper/Battering Ram/Pitchfork/Cluster Bomb
# attacks with payload processing rules (URL encode, Base64, Hash, etc.)
```

### Phase 6 — Custom Wordlist Generation

Build target-specific wordlists for more effective fuzzing.

```bash
# Extract words from target website
cewl https://target.example -d 3 -m 4 -w cewl-words.txt

# Extract words with email addresses
cewl https://target.example -d 3 -m 4 -e --email_file emails.txt -w cewl-words.txt

# Generate mutations from discovered words
# Add common suffixes
while read word; do
  echo "$word"
  echo "${word}1"
  echo "${word}123"
  echo "${word}_admin"
  echo "${word}_test"
  echo "${word}_backup"
  echo "${word}-old"
  echo "${word}-new"
  echo "${word}2024"
  echo "${word}2025"
  echo "${word}2026"
done < cewl-words.txt | sort -u > mutated-wordlist.txt

# Extract JavaScript endpoints for targeted fuzzing
curl -s https://target.example/app.js | \
  grep -oP '["'"'"']/[a-zA-Z0-9_/.-]+["'"'"']' | \
  tr -d "\"'" | sort -u > js-endpoints.txt

# Extract API paths from Swagger/OpenAPI
curl -s https://target.example/swagger.json | \
  jq -r '.paths | keys[]' > api-paths.txt

# Combine all sources
cat cewl-words.txt js-endpoints.txt api-paths.txt \
    /SecLists/Discovery/Web-Content/common.txt | \
    sort -u > comprehensive-wordlist.txt

# Generate numeric ranges
seq 1 10000 > numeric-range.txt

# Generate UUID-like patterns
python3 -c "
import uuid
for _ in range(1000):
    print(uuid.uuid4())
" > uuid-wordlist.txt
```

### Phase 7 — Results Analysis and Optimization

Analyze fuzzing results and refine the approach.

```bash
# Analyze ffuf JSON results
cat dir-results.json | jq '.results[] | {url: .url, status: .status, length: .length}' | \
  sort -t: -k3 -n

# Find unique response patterns
cat dir-results.json | jq -r '.results[] | [.status, .length, .words, .lines, .url] | @tsv' | \
  sort -t$'\t' -k1,1 -k2,2n | uniq -f 1 -c | sort -rn

# Group results by status code
cat dir-results.json | jq -r '.results[] | .status' | sort | uniq -c | sort -rn

# Extract interesting findings (non-standard responses)
cat dir-results.json | jq '.results[] | select(.status != 404 and .status != 403)' | \
  jq '{url: .url, status: .status, length: .length}'

# Performance optimization
# Increase threads for faster fuzzing (monitor for rate limiting)
ffuf -u https://target.example/FUZZ -w wordlist.txt -t 100 -mc all -ac

# Add delay to avoid rate limiting
ffuf -u https://target.example/FUZZ -w wordlist.txt -rate 50

# Use match/filter combinations for precision
ffuf -u https://target.example/FUZZ -w wordlist.txt \
  -mc 200,301,302,403 -fc 404 -fs 0 -fw 12 -ac

# Resume interrupted scans (ffuf v2)
ffuf -u https://target.example/FUZZ -w wordlist.txt -resume

# Authenticated fuzzing
ffuf -u https://target.example/FUZZ -w wordlist.txt \
  -H "Cookie: session=abc123" \
  -H "Authorization: Bearer eyJ..." \
  -mc 200,301,302
```

## Quick Reference

| Fuzzing Type     | Tool           | Key Command                                |
|------------------|----------------|--------------------------------------------|
| Directory        | ffuf           | `ffuf -u URL/FUZZ -w wordlist.txt`         |
| File             | ffuf           | `ffuf -u URL/FUZZ -e .php,.bak,.txt`       |
| Parameter Name   | ffuf           | `ffuf -u URL?FUZZ=val -w params.txt`       |
| Parameter Value  | ffuf           | `ffuf -u URL?p=FUZZ -w values.txt`         |
| Header           | ffuf           | `ffuf -u URL -H "FUZZ: val"`              |
| Virtual Host     | ffuf           | `ffuf -H "Host: FUZZ.domain" -u URL`      |
| XSS              | ffuf/wfuzz     | XSS payload list + response body matching  |
| SQLi             | ffuf/wfuzz     | SQLi payload list + error matching         |
| POST Body        | ffuf           | `ffuf -X POST -d "FUZZ=val"`              |
| Multi-position   | ffuf           | `-w list1:W1 -w list2:W2 -mode clusterbomb`|

## Recommended Tools

| Tool | Purpose | Install |
|------|---------|---------|
| **ffuf** | Fast web fuzzer (directories, params, vhosts) | `apt install ffuf` |
| **wfuzz** | Flexible web application fuzzer | `pip3 install wfuzz` |
| **feroxbuster** | Recursive content discovery | `apt install feroxbuster` |
| **gobuster** | Directory/DNS/vhost brute-forcing | `apt install gobuster` |
| **qsreplace** | Replace query string values for injection | `go install github.com/tomnomnom/qsreplace@latest` |
| **gf** | Grep wrapper with pattern collections | `go install github.com/tomnomnom/gf@latest` |
| **anew** | Deduplicate results across fuzzing runs | `go install github.com/tomnomnom/anew@latest` |
| **kiterunner** | API endpoint brute-forcer | `go install github.com/assetnote/kiterunner/cmd/kr@latest` |
| **Turbo Intruder** | Burp extension for high-speed fuzzing | Burp BApp Store |

> See `/skills/00-tools-reference/SKILL.md` for full tool documentation.

## Constraints

- Fuzzing generates high traffic volume — always respect rate limits and scope
- Auto-calibrate (-ac) works well but verify filter accuracy manually
- Large wordlists with multiple extensions multiply request count significantly
- Recursive fuzzing can run indefinitely — set depth limits
- Authenticated fuzzing requires valid sessions; monitor for session expiration
- Some WAFs detect fuzzing patterns — add delays and vary user-agents
- wfuzz encoding chains can produce unexpected payload transformations
- Always verify fuzzing findings manually before reporting
- Content-length and word-count filters must be calibrated per endpoint
- Do not fuzz login endpoints aggressively — risk of account lockout
