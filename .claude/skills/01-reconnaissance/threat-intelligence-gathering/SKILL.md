---
name: threat-intelligence-gathering
description: >
  Dark web monitoring, paste site monitoring (Pastebin, Ghostbin), data breach
  databases (HaveIBeenPwned), credential leak checking, threat feeds, malware
  intelligence, IOC gathering, Dehashed. Use when gathering threat intelligence,
  checking for data breaches, or monitoring dark web exposure.
---

# Threat Intelligence Gathering

## Purpose

Collect and analyze threat intelligence relevant to a target organization including
data breaches, credential leaks, dark web exposure, paste site mentions, malware
indicators, and threat actor activity. This intelligence informs the penetration
test by identifying previously compromised credentials, exposed infrastructure,
and active threats that increase the likelihood of successful exploitation.

## Prerequisites

- **Tools**: curl, jq, python3, tor, torsocks, SpiderFoot, theHarvester,
  h8mail, pwndb-cli
- **API Keys**: Have I Been Pwned (HIBP), Dehashed, IntelX, Shodan,
  VirusTotal, AlienVault OTX, GreyNoise
- **Access**: Tor network (for .onion sites), internet connectivity
- **Scope**: Written authorization covering threat intelligence gathering

## Core Workflow

### Phase 1 - Data Breach and Credential Leak Analysis

Check for compromised credentials associated with the target organization.

```bash
# Have I Been Pwned: check domain breaches
curl -s "https://haveibeenpwned.com/api/v3/breaches" \
  -H "hibp-api-key: ${HIBP_API_KEY}" | \
  jq '.[] | select(.Domain == "'"${TARGET_DOMAIN}"'") | {Name, BreachDate, PwnCount, DataClasses}'

# HIBP: check specific email addresses
curl -s "https://haveibeenpwned.com/api/v3/breachedaccount/${EMAIL}?truncateResponse=false" \
  -H "hibp-api-key: ${HIBP_API_KEY}" | jq '.[].Name'

# HIBP: check for pastes containing an email
curl -s "https://haveibeenpwned.com/api/v3/pasteaccount/${EMAIL}" \
  -H "hibp-api-key: ${HIBP_API_KEY}" | jq '.[].Source'

# HIBP: check domain for breached accounts (enterprise API)
curl -s "https://haveibeenpwned.com/api/v3/breacheddomain/${TARGET_DOMAIN}" \
  -H "hibp-api-key: ${HIBP_API_KEY}" | jq 'keys[]' -r

# Dehashed: search for compromised credentials
curl -s "https://api.dehashed.com/search?query=domain:${TARGET_DOMAIN}&size=100" \
  -H "Accept: application/json" \
  -u "${DEHASHED_EMAIL}:${DEHASHED_API_KEY}" | \
  jq '.entries[] | {email, username, password, hashed_password, database_name}'

# Dehashed: search by specific email
curl -s "https://api.dehashed.com/search?query=email:${EMAIL}&size=50" \
  -H "Accept: application/json" \
  -u "${DEHASHED_EMAIL}:${DEHASHED_API_KEY}" | jq '.entries[]'

# h8mail: automated email breach search
h8mail -t "${EMAIL}" -o h8mail-results.csv

# h8mail: bulk email search from file
h8mail -t emails.txt -o h8mail-bulk-results.csv

# IntelX: search for leaks and pastes
curl -s "https://2.intelx.io/intelligent/search" \
  -H "x-key: ${INTELX_API_KEY}" \
  -H "Content-Type: application/json" \
  -d '{"term":"'"${TARGET_DOMAIN}"'","buckets":[],"lookuplevel":0,"maxresults":100,"timeout":10,"datefrom":"","dateto":"","sort":2,"media":0,"terminate":[]}' | jq .
```

### Phase 2 - Paste Site Monitoring

Search public paste sites for leaked data, credentials, and mentions.

```bash
# Pastebin search (use Google dorking as Pastebin search requires PRO)
# Google: site:pastebin.com "target.com"
# Google: site:pastebin.com "target.com" "password"

# PastebinDumps API (third-party aggregator)
curl -s "https://psbdmp.ws/api/v3/search/${TARGET_DOMAIN}" | jq '.'

# Search multiple paste sites via IntelX
curl -s "https://2.intelx.io/intelligent/search" \
  -H "x-key: ${INTELX_API_KEY}" \
  -H "Content-Type: application/json" \
  -d '{"term":"'"${TARGET_DOMAIN}"'","buckets":["pastes"],"maxresults":50}' | jq '.'

# Retrieve paste content from IntelX results
curl -s "https://2.intelx.io/intelligent/search/result?id=${SEARCH_ID}&limit=10" \
  -H "x-key: ${INTELX_API_KEY}" | jq '.records[] | {name, bucket, date, storageid}'

# Check GitHub for accidentally committed credentials
# Via GitHub search API
curl -sH "Authorization: token ${GITHUB_TOKEN}" \
  "https://api.github.com/search/code?q=${TARGET_DOMAIN}+password&per_page=20" | \
  jq '.items[] | {repository: .repository.full_name, path: .path, url: .html_url}'

# Search Gist for target mentions
curl -sH "Authorization: token ${GITHUB_TOKEN}" \
  "https://api.github.com/search/code?q=${TARGET_DOMAIN}+filename:.env&per_page=10" | \
  jq '.items[] | {path: .path, url: .html_url}'

# GitLeaks: scan for secrets in public repositories
gitleaks detect --source="https://github.com/${ORG}/${REPO}" --report-path=gitleaks-report.json

# TruffleHog: scan for secrets
trufflehog github --org=${TARGET_ORG} --json > trufflehog-results.json
```

### Phase 3 - Dark Web Monitoring

Monitor dark web markets, forums, and services for target-related intelligence.

```bash
# Configure Tor access
# Ensure Tor is running: systemctl start tor
# Verify Tor connectivity:
torsocks curl -s https://check.torproject.org/api/ip | jq .

# OnionSearch: search across multiple .onion search engines
python3 -m onionsearch --query "target.com" --output onionsearch-results.txt

# Ahmia.fi: clearnet search engine for .onion sites
curl -s "https://ahmia.fi/search/?q=${TARGET_DOMAIN}" -o ahmia-results.html

# Tor66 search (via Tor)
torsocks curl -s "http://tor66sewebgixwhcqfnp5inzp5x5uohhdy3kvtnyfxc2e5mxiber72id.onion/search?q=${TARGET_DOMAIN}"

# Check for target mentions on known dark web paste sites (via Tor)
# These URLs change frequently; verify current addresses
# DarkPaste, StrongHold Paste, etc.

# SpiderFoot automated OSINT including dark web
spiderfoot -s ${TARGET_DOMAIN} -m sfp_darksearch,sfp_ahmia,sfp_onion -o spiderfoot-darkweb.csv

# Check for RaaS (Ransomware-as-a-Service) victim postings
# Monitor known ransomware leak sites via Tor
# Use ransomwatch or similar aggregation tools
curl -s "https://raw.githubusercontent.com/joshhighet/ransomwatch/main/posts.json" | \
  jq '.[] | select(.post_title | test("'"${TARGET_ORG}"'"; "i"))'

# Check for target on data leak aggregation sites
curl -s "https://api.ransomwhe.re/breaches" | \
  jq '.result[] | select(.name | test("'"${TARGET_ORG}"'"; "i"))'
```

### Phase 4 - Threat Feed and IOC Collection

Gather indicators of compromise and threat feed data related to the target.

```bash
# AlienVault OTX: get indicators for a domain
curl -s "https://otx.alienvault.com/api/v1/indicators/domain/${TARGET_DOMAIN}/general" \
  -H "X-OTX-API-KEY: ${OTX_API_KEY}" | jq '{pulse_count: .pulse_info.count, pulses: [.pulse_info.pulses[].name]}'

# OTX: get related malware
curl -s "https://otx.alienvault.com/api/v1/indicators/domain/${TARGET_DOMAIN}/malware" \
  -H "X-OTX-API-KEY: ${OTX_API_KEY}" | jq '.data[]'

# OTX: get related URLs
curl -s "https://otx.alienvault.com/api/v1/indicators/domain/${TARGET_DOMAIN}/url_list" \
  -H "X-OTX-API-KEY: ${OTX_API_KEY}" | jq '.url_list[] | {url, date, result}'

# VirusTotal: domain report
curl -s "https://www.virustotal.com/api/v3/domains/${TARGET_DOMAIN}" \
  -H "x-apikey: ${VT_API_KEY}" | jq '.data.attributes.last_analysis_stats'

# GreyNoise: check if target IP has been observed scanning
curl -s "https://api.greynoise.io/v3/community/${TARGET_IP}" \
  -H "key: ${GREYNOISE_API_KEY}" | jq '{ip, noise, riot, classification}'

# AbuseIPDB: check IP reputation
curl -s "https://api.abuseipdb.com/api/v2/check?ipAddress=${TARGET_IP}&maxAgeInDays=90" \
  -H "Key: ${ABUSEIPDB_API_KEY}" -H "Accept: application/json" | \
  jq '.data | {abuseConfidenceScore, totalReports, countryCode}'

# ThreatFox: search IOCs by domain
curl -s -X POST "https://threatfox-api.abuse.ch/api/v1/" \
  -d '{"query":"search_ioc","search_term":"'"${TARGET_DOMAIN}"'"}' | jq '.data[]'

# URLhaus: search for malicious URLs on target domain
curl -s -X POST "https://urlhaus-api.abuse.ch/v1/host/" \
  -d "host=${TARGET_DOMAIN}" | jq '.urls[] | {url, threat, date_added}'

# MalwareBazaar: search for malware samples associated with target
curl -s -X POST "https://mb-api.abuse.ch/api/v1/" \
  -d "query=get_taginfo&tag=${TARGET_ORG}" | jq '.data[]'
```

### Phase 5 - Credential Intelligence

Analyze and validate discovered credentials for use in authorized testing.

```bash
# Parse Dehashed results into usable format
cat dehashed-results.json | jq -r '.entries[] | "\(.email):\(.password // .hashed_password)"' | \
  sort -u > credential-pairs.txt

# Identify hash types for cracked password recovery
cat dehashed-results.json | jq -r '.entries[].hashed_password // empty' | sort -u | while read hash; do
  hashid "$hash" 2>/dev/null | head -3
  echo "---"
done

# Check password patterns across breach data
cat credential-pairs.txt | awk -F: '{print $2}' | sort | uniq -c | sort -rn | head -20

# Generate password spray list from common patterns
python3 << 'PYEOF'
import itertools

org_name = "Target"
current_year = "2026"
seasons = ["Spring", "Summer", "Fall", "Winter"]
months = ["January", "February", "March", "April"]

passwords = set()
for base in [org_name, org_name.lower(), org_name.upper()]:
    for suffix in ["!", "1", "123", "#1", "@1", "1!", current_year, current_year + "!"]:
        passwords.add(f"{base}{suffix}")
for season in seasons:
    passwords.add(f"{season}{current_year}!")
    passwords.add(f"{season}{current_year}")

for p in sorted(passwords):
    print(p)
PYEOF

# Check for credential stuffing opportunities
# Compare breach emails against target's known email format
cat breach-emails.txt | grep -i "@${TARGET_DOMAIN}" | sort -u > target-breach-accounts.txt
wc -l target-breach-accounts.txt
```

### Phase 6 - Social Media and Public Exposure Intelligence

Monitor social media and public platforms for security-relevant intelligence.

```bash
# theHarvester: comprehensive OSINT gathering
theHarvester -d ${TARGET_DOMAIN} -b all -f harvester-results.xml

# Search LinkedIn for employee intelligence (via Google dorking)
# site:linkedin.com/in "target.com" "IT security"
# site:linkedin.com/in "target.com" "system administrator"

# Search for employee social media leaks
# site:twitter.com "target.com" "VPN" | "password" | "network"
# site:reddit.com "target.com" "security" | "infrastructure"

# Check for technology stack discussions
# site:stackoverflow.com "target.com"
# site:serverfault.com "target.com"

# SpiderFoot comprehensive OSINT
spiderfoot -s ${TARGET_DOMAIN} -t EMAILADDR,HUMAN_NAME,SOCIAL_MEDIA,ACCOUNT_EXTERNAL_OWNED \
  -o spiderfoot-social.csv

# Check for exposed Trello boards
curl -s "https://api.trello.com/1/search?query=${TARGET_DOMAIN}&key=${TRELLO_KEY}&token=${TRELLO_TOKEN}" | \
  jq '.boards[].name'

# Search for target in public S3 buckets
# Tools: bucket_finder, cloud_enum
cloud_enum -k "${TARGET_ORG}" -l cloud-enum-results.txt
```

### Phase 7 - Intelligence Consolidation and Analysis

Aggregate, deduplicate, and analyze collected intelligence.

```bash
# Consolidate all discovered email addresses
cat harvester-results.txt h8mail-results.csv dehashed-emails.txt | \
  grep -oP '[a-zA-Z0-9._%+-]+@[a-zA-Z0-9.-]+\.[a-zA-Z]{2,}' | \
  sort -u > consolidated-emails.txt

# Consolidate all discovered credentials
cat credential-pairs.txt breach-creds.txt paste-creds.txt | \
  sort -u > all-credentials.txt

# Summarize breach exposure
echo "=== Breach Exposure Summary ==="
echo "Unique emails compromised: $(wc -l < consolidated-emails.txt)"
echo "Unique credential pairs: $(wc -l < all-credentials.txt)"
echo "Unique passwords: $(awk -F: '{print $2}' all-credentials.txt | sort -u | wc -l)"

# Identify most commonly reused passwords
echo "=== Top Reused Passwords ==="
awk -F: '{print $2}' all-credentials.txt | sort | uniq -c | sort -rn | head -10

# Identify accounts in multiple breaches
echo "=== Multi-Breach Accounts ==="
cat dehashed-results.json | jq -r '.entries[] | "\(.email) \(.database_name)"' | \
  awk '{print $1}' | sort | uniq -c | sort -rn | awk '$1 > 1' | head -20

# Generate executive summary
echo "=== Threat Intelligence Executive Summary ==="
echo "Domain: ${TARGET_DOMAIN}"
echo "Date: $(date +%Y-%m-%d)"
echo "Breached accounts found: $(wc -l < target-breach-accounts.txt)"
echo "Dark web mentions: $(wc -l < onionsearch-results.txt)"
echo "Paste site mentions: $(wc -l < paste-results.txt 2>/dev/null || echo 0)"
echo "Active threat indicators: $(cat otx-results.json | jq '.pulse_info.count')"
```

## Quick Reference

| Intelligence Source   | API Base URL                          | Free Tier        |
|-----------------------|---------------------------------------|------------------|
| Have I Been Pwned     | `haveibeenpwned.com/api/v3`           | Limited free     |
| Dehashed              | `api.dehashed.com`                    | Paid only        |
| IntelX                | `2.intelx.io`                         | Free tier        |
| AlienVault OTX        | `otx.alienvault.com/api/v1`           | Free             |
| VirusTotal            | `virustotal.com/api/v3`               | 4 req/min        |
| GreyNoise             | `api.greynoise.io/v3`                 | Community free   |
| AbuseIPDB             | `api.abuseipdb.com/api/v2`            | 1000 req/day     |
| ThreatFox             | `threatfox-api.abuse.ch`              | Free             |
| URLhaus               | `urlhaus-api.abuse.ch`                | Free             |

| Data Type             | Primary Sources                           |
|-----------------------|-------------------------------------------|
| Breach credentials    | Dehashed, HIBP, IntelX                    |
| Paste site leaks      | IntelX, PastebinDumps, HIBP Pastes        |
| Dark web exposure     | Ahmia, OnionSearch, SpiderFoot            |
| Malware IOCs          | OTX, VirusTotal, ThreatFox, MalwareBazaar|
| IP reputation         | GreyNoise, AbuseIPDB, Shodan             |
| Code leaks            | GitHub, GitLab, Gist, TruffleHog         |

## Constraints

- Handle all breach data and credentials as highly sensitive material
- Store discovered credentials encrypted and limit access to authorized team members
- Never use discovered credentials against systems outside the authorized scope
- Do not access dark web marketplaces for purchasing stolen data or services
- Comply with all applicable data protection regulations (GDPR, CCPA, etc.)
- Report critical findings (active breaches, ransomware exposure) immediately
- Delete all breach data upon completion of the engagement per data handling agreement
- Respect API rate limits and terms of service for all intelligence platforms
- Document all intelligence sources for findings attribution in the report
