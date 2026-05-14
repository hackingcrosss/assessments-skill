---
name: osint-passive-recon
description: Passive reconnaissance and OSINT techniques for gathering intelligence without directly interacting with the target. Use when performing initial reconnaissance, gathering target intelligence, conducting OSINT research, extracting metadata, or discovering exposed credentials and sensitive data in public sources.
---

# Passive Reconnaissance & OSINT

Passive reconnaissance gathers intelligence about a target without sending any traffic to the target's infrastructure. All data comes from public sources, cached content, and third-party services.

## Phase 1: Search Engine Dorking

### Google Dorks

```bash
# Exposed directory listings
site:target.com intitle:"index of" "parent directory"
site:target.com intitle:"index of" ext:sql | ext:db | ext:mdb | ext:sqlite

# Login and admin panels
site:target.com inurl:admin | inurl:login | inurl:wp-admin | inurl:administrator
site:target.com intitle:"admin panel" | intitle:"login" | intitle:"dashboard"

# Exposed configuration and backup files
site:target.com ext:xml | ext:conf | ext:cnf | ext:reg | ext:inf | ext:rdp | ext:cfg
site:target.com ext:env | ext:bak | ext:old | ext:backup | ext:swp | ext:~
site:target.com filetype:sql "INSERT INTO" | "CREATE TABLE"
site:target.com filetype:log username | password | token

# Error messages revealing internal info
site:target.com "Fatal error" | "Warning:" | "mysql_" | "ORA-" | "PostgreSQL"
site:target.com "Stack Trace" | "Traceback" | "at System." | "Exception in"

# Sensitive endpoints
site:target.com inurl:"/api/" | inurl:"/rest/" | inurl:"/v1/" | inurl:"/v2/"
site:target.com inurl:"/graphql" | inurl:"/swagger" | inurl:"/api-docs"
site:target.com inurl:phpinfo | inurl:server-status | inurl:server-info
```

### Bing and DuckDuckGo Dorks

```bash
# Bing-specific operators
site:target.com filetype:pdf
ip:203.0.113.50                    # Find all sites on a given IP
site:target.com instreamset:(url):admin

# DuckDuckGo (fewer operators, avoids tracking)
site:target.com filetype:pdf
site:target.com intitle:admin
```

### Automated Dorking

```bash
python3 pagodo.py -d target.com -g dorks.txt -l 100 -s -e 35.0 -j 1.1
go-dork -q "site:target.com ext:env" -e google
```

## Phase 2: Shodan, Censys & Fofa Queries

### Shodan

```bash
shodan init <API_KEY>
shodan search "hostname:target.com"
shodan host 203.0.113.50

# Exposed services and databases
shodan search "org:\"Target Corp\" port:22,3389,5900"
shodan search "ssl.cert.subject.CN:target.com"
shodan search "org:\"Target Corp\" product:MongoDB"
shodan search "org:\"Target Corp\" port:6379 product:Redis"
shodan search "org:\"Target Corp\" port:9200 product:Elasticsearch"

# Default credentials and open services
shodan search "org:\"Target Corp\" \"Authentication: disabled\""
shodan search "org:\"Target Corp\" \"X-Jenkins\""
shodan search "org:\"Target Corp\" http.title:\"Kibana\""

# IoT and ICS
shodan search "org:\"Target Corp\" port:502"   # Modbus
shodan search "org:\"Target Corp\" port:47808" # BACnet

shodan search --fields ip_str,port,org,hostnames "hostname:target.com" > shodan_results.txt
```

### Censys and Fofa

```bash
# Censys
censys search "services.tls.certificates.leaf.names: target.com"
censys search "services.http.response.html_title: \"Target Corp\""

# Fofa (web interface or API)
domain="target.com"
cert="target.com"
header="X-Powered-By" && domain="target.com"
title="admin" && domain="target.com"
```

## Phase 3: OSINT Frameworks

### theHarvester

```bash
theHarvester -d target.com -b all -l 500 -f theharvester_results.html
theHarvester -d target.com -b google,bing,linkedin,twitter,dnsdumpster,crtsh
theHarvester -d target.com -b hunter  # Requires API key
```

### SpiderFoot

```bash
spiderfoot -l 127.0.0.1:5001      # Web UI
spiderfoot -s target.com -t DOMAIN_NAME -m all -o results.csv
spiderfoot -s target.com -t DOMAIN_NAME \
  -m sfp_dnsresolve,sfp_dnsbrute,sfp_crt,sfp_shodan,sfp_haveibeenpwned
```

### Recon-ng

```bash
recon-ng
workspaces create target_recon
db insert domains target.com

marketplace install all
modules load recon/domains-hosts/hackertarget
run
modules load recon/domains-contacts/whois_pocs
run
modules load recon/domains-hosts/certificate_transparency
run

modules load reporting/html
options set FILENAME /tmp/recon_report.html
run
```

### Maltego

Key transforms: Domain to DNS Name, Domain to MX Record, Email to Person, Person to Social Media, IP to Netblock.

## Phase 4: Metadata Extraction

### ExifTool

```bash
exiftool document.pdf
exiftool -r -csv /tmp/downloaded_docs/ > metadata_report.csv
exiftool -Creator -Author -Producer -ModifyDate -CreateDate document.pdf

# GPS coordinates from images
exiftool -GPSLatitude -GPSLongitude -GPSAltitude photo.jpg

# Bulk download and analyze from target
wget -r -l1 -A "*.pdf,*.doc,*.docx,*.xls,*.xlsx,*.pptx" https://target.com/
find . -type f \( -name "*.pdf" -o -name "*.doc*" -o -name "*.xls*" -o -name "*.ppt*" \) \
  -exec exiftool -csv {} + > all_metadata.csv

# Extract usernames and software
exiftool -Author -Creator -LastModifiedBy -Software -r /tmp/docs/ | \
  grep -iE "(author|creator|lastmodified|software)" | sort -u
```

### Metagoofil

```bash
metagoofil -d target.com -t pdf,doc,xls,ppt -l 100 -n 50 -o /tmp/meta_output/
```

## Phase 5: Code Repository Scanning

### GitHub Dorking

```bash
"target.com" password
"target.com" api_key
"target.com" AWS_ACCESS_KEY_ID
org:targetcorp filename:.env
org:targetcorp filename:wp-config.php
org:targetcorp filename:id_rsa
org:targetcorp extension:pem private
org:targetcorp "jdbc:mysql://"
org:targetcorp "mongodb://"
```

### Secret Scanners

```bash
# TruffleHog
trufflehog git https://github.com/targetcorp/webapp.git --json > trufflehog_results.json
trufflehog github --org=targetcorp --json > org_secrets.json
trufflehog git https://github.com/targetcorp/webapp.git --only-verified

# Gitleaks
gitleaks detect --source=/tmp/cloned_repo -v --report-format=json --report-path=gitleaks_report.json
gitleaks detect --source=/tmp/cloned_repo --branch=develop -v

# git-secrets
git secrets --install
git secrets --register-aws
git secrets --scan -r /tmp/cloned_repo/
```

## Phase 6: Social Media & People OSINT

### LinkedIn Intelligence

- Search: `site:linkedin.com/in "target corp"`
- Identify IT/security staff, developers, sysadmins
- Determine email format (first.last@, flast@, etc.)
- Note technology mentions in job postings
- Map organizational hierarchy for social engineering pretexts

### Sherlock (Username Enumeration)

```bash
sherlock targetuser --output /tmp/sherlock_results.txt
sherlock user1 user2 user3 --output /tmp/sherlock_multi.txt
```

### Email Discovery and Verification

```bash
curl "https://api.hunter.io/v2/domain-search?domain=target.com&api_key=KEY"
curl "https://api.hunter.io/v2/email-verifier?email=admin@target.com&api_key=KEY"
# phonebook.cz - search domain for emails, subdomains, URLs
# haveibeenpwned.com - check for breached credentials
```

## Phase 7: Wayback Machine & Archive Analysis

```bash
# Extract all archived URLs
echo "target.com" | waybackurls > wayback_urls.txt

# Filter for interesting files and endpoints
cat wayback_urls.txt | grep -iE "\.(js|json|xml|csv|env|bak|sql|config|yml|yaml|log|txt)$"
cat wayback_urls.txt | grep -iE "(api|rest|graphql|v[0-9]+|swagger|openapi)"
cat wayback_urls.txt | grep -iE "(admin|login|auth|dashboard|console|manage|config|setup)"

# Multi-source URL retrieval
waymore -i target.com -mode U -oU wayback_all_urls.txt
gau target.com --threads 5 --o gau_urls.txt
gau --subs target.com --o gau_with_subs.txt

# Analyze archived JavaScript for secrets
cat wayback_urls.txt | grep "\.js$" | sort -u > js_files.txt
while read url; do
  filename=$(echo "$url" | md5sum | cut -d' ' -f1).js
  curl -sL "https://web.archive.org/web/2024/$url" -o "/tmp/archived_js/$filename"
done < js_files.txt
grep -rniE "(api[_-]?key|secret|token|password|auth)" /tmp/archived_js/

# Compare current and archived robots.txt for hidden paths
diff <(curl -s "https://web.archive.org/web/2023/https://target.com/robots.txt") \
     <(curl -s "https://target.com/robots.txt")
```

## Phase 8: Certificate Transparency

```bash
# crt.sh - all certificates for domain
curl -s "https://crt.sh/?q=%.target.com&output=json" | jq -r '.[].name_value' | sort -u > ct_subdomains.txt

# Filter unique subdomains (strip wildcards)
curl -s "https://crt.sh/?q=%.target.com&output=json" | \
  jq -r '.[].name_value' | sed 's/\*\.//g' | sort -u

# Recently issued certificates
curl -s "https://crt.sh/?q=%.target.com&output=json" | \
  jq -r '.[] | "\(.not_before) \(.name_value)"' | sort -r | head -50

# Certspotter API
curl -s "https://api.certspotter.com/v1/issuances?domain=target.com&include_subdomains=true&expand=dns_names" | \
  jq -r '.[].dns_names[]' | sort -u

# subfinder with CT sources
subfinder -d target.com -sources crtsh,certspotter -o ct_results.txt
```

## Quick Reference

### Google Dork Operators

| Operator | Usage | Purpose |
|----------|-------|---------|
| `site:` | `site:target.com` | Restrict to domain |
| `intitle:` | `intitle:"index of"` | Search page titles |
| `inurl:` | `inurl:admin` | Search URLs |
| `intext:` | `intext:password` | Search page body |
| `filetype:` / `ext:` | `filetype:pdf` / `ext:env` | Filter by file type |
| `cache:` | `cache:target.com` | View cached version |
| `-` | `-site:www.target.com` | Exclude term |
| `OR` / `\|` | `ext:sql \| ext:db` | Boolean OR |

### Shodan Filters

| Filter | Purpose |
|--------|---------|
| `hostname:target.com` | Filter by hostname |
| `org:"Target Corp"` | Filter by organization |
| `net:203.0.113.0/24` | Filter by CIDR |
| `port:443` | Filter by port |
| `product:Apache` | Filter by product |
| `ssl.cert.subject.CN:target.com` | Filter by cert CN |
| `http.title:"Dashboard"` | Filter by HTTP title |

### Key Tools

| Tool | Purpose | Install |
|------|---------|---------|
| theHarvester | Email/subdomain collection | `pip install theHarvester` |
| SpiderFoot | Automated OSINT framework | `pip install spiderfoot` |
| Recon-ng | Modular recon framework | `pip install recon-ng` |
| Sherlock | Username enumeration | `pip install sherlock-project` |
| waybackurls | Archived URL extraction | `go install github.com/tomnomnom/waybackurls@latest` |
| gau | Multi-source URL extraction | `go install github.com/lc/gau/v2/cmd/gau@latest` |
| trufflehog | Secret scanning in repos | `pip install trufflehog` |
| gitleaks | Git secret scanner | `go install github.com/gitleaks/gitleaks/v8/cmd/gitleaks@latest` |
| exiftool | Metadata extraction | `apt install libimage-exiftool-perl` |
| subfinder | Subdomain discovery | `go install github.com/projectdiscovery/subfinder/v2/cmd/subfinder@latest` |
| anew | Deduplicate lines | `go install github.com/tomnomnom/anew@latest` |
| gf | Grep patterns for pentest | `go install github.com/tomnomnom/gf@latest` |
| unfurl | URL component parsing | `go install github.com/tomnomnom/unfurl@latest` |
