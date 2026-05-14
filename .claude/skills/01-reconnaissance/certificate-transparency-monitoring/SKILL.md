---
name: certificate-transparency-monitoring
description: >
  CT log querying via crt.sh, certspotter, Google CT, Facebook CT, automated subdomain
  discovery from certificates, monitoring new certificate issuance, SAN extraction.
  Use when discovering subdomains via certificate transparency logs or monitoring new
  certificate issuance.
---

# Certificate Transparency Monitoring

## Purpose

Leverage Certificate Transparency (CT) logs to discover subdomains, monitor new certificate
issuance for target domains, and extract Subject Alternative Names (SANs) for attack surface
mapping. CT logs are append-only public ledgers that record every TLS/SSL certificate issued
by participating Certificate Authorities, making them a rich source of subdomain intelligence.

## Prerequisites

- **curl/httpie**: For querying CT log APIs
- **jq**: For parsing JSON responses from CT APIs
- **certspotter** (SSLMate): CT monitoring API
  - API key from https://sslmate.com/certspotter/
- **sublert**: Real-time CT monitoring tool
  - Install: `pip3 install sublert`
- **ctfr**: Certificate transparency subdomain finder
  - Install: `pip3 install ctfr`
- **massdns**: For resolving discovered subdomains
  - Install: `apt install massdns` or build from source
- **subfinder**: Passive subdomain enumeration tool
  - Install: `go install -v github.com/projectdiscovery/subfinder/v2/cmd/subfinder@latest`
- **httpx**: HTTP probing tool for verifying live hosts
  - Install: `go install -v github.com/projectdiscovery/httpx/cmd/httpx@latest`
- Internet access to query CT log endpoints

## Core Workflow

### Phase 1 -- CT Log Querying

Query public CT log aggregators and APIs to collect certificate records for the target domain.

1. Query crt.sh for all certificates (primary source):
   ```bash
   curl -s "https://crt.sh/?q=%25.TARGET.com&output=json" | jq -r '.[].name_value' \
     | sort -u > ct-subdomains-crtsh.txt
   ```

2. Query crt.sh with identity search for exact and wildcard matches:
   ```bash
   curl -s "https://crt.sh/?q=%.TARGET.com&output=json" \
     | jq -r '.[].common_name, .[].name_value' | tr ',' '\n' \
     | sed 's/^\*\.//' | sort -u > ct-names-crtsh.txt
   ```

3. Query crt.sh for Organization-based search:
   ```bash
   curl -s "https://crt.sh/?O=Target+Organization&output=json" \
     | jq -r '.[].common_name, .[].name_value' | tr ',' '\n' \
     | sort -u > ct-org-crtsh.txt
   ```

4. Use Certspotter API for additional coverage:
   ```bash
   curl -s -H "Authorization: Bearer $CERTSPOTTER_API_KEY" \
     "https://api.certspotter.com/v1/issuances?domain=TARGET.com&include_subdomains=true&expand=dns_names" \
     | jq -r '.[].dns_names[]' | sort -u > ct-subdomains-certspotter.txt
   ```

5. Query Google Certificate Transparency search:
   ```bash
   curl -s "https://transparencyreport.google.com/transparencyreport/api/v3/httpsreport/ct/certsearch?include_expired=false&include_subdomains=true&domain=TARGET.com" \
     | tail -n +2 | jq -r '.[][]?[1]' 2>/dev/null | sort -u > ct-google.txt
   ```

6. Use ctfr for quick subdomain extraction:
   ```bash
   ctfr -d TARGET.com -o ct-subdomains-ctfr.txt
   ```

7. Use subfinder with CT sources enabled:
   ```bash
   subfinder -d TARGET.com -sources crtsh,certspotter,facebook \
     -o ct-subdomains-subfinder.txt
   ```

### Phase 2 -- SAN Extraction and Certificate Analysis

Extract and analyze Subject Alternative Names and other certificate metadata.

1. Extract SANs from a specific certificate via crt.sh ID:
   ```bash
   curl -s "https://crt.sh/?id=CERT_ID&opt=json" \
     | jq -r '.name_value' | tr ',' '\n' | sort -u
   ```

2. Fetch and parse certificate details with openssl:
   ```bash
   echo | openssl s_client -connect TARGET.com:443 -servername TARGET.com 2>/dev/null \
     | openssl x509 -noout -text \
     | grep -A1 "Subject Alternative Name" \
     | tr ',' '\n' | sed 's/DNS://g' | awk '{print $1}'
   ```

3. Extract SANs from all certificates in crt.sh results:
   ```bash
   curl -s "https://crt.sh/?q=%25.TARGET.com&output=json" \
     | jq -r '.[].name_value' | tr ',' '\n' | sed 's/^\*\.//' \
     | grep -v "^$" | sort -u > all-sans.txt
   ```

4. Extract certificate issuer and validity information:
   ```bash
   curl -s "https://crt.sh/?q=%25.TARGET.com&output=json" \
     | jq -r '.[] | "\(.id) | \(.issuer_name) | \(.not_before) | \(.not_after) | \(.common_name)"' \
     | head -100
   ```

5. Identify wildcard certificates:
   ```bash
   curl -s "https://crt.sh/?q=%25.TARGET.com&output=json" \
     | jq -r '.[].common_name' | grep '^\*\.' | sort -u
   ```

6. Parse certificate chain for intermediate CA information:
   ```bash
   echo | openssl s_client -showcerts -connect TARGET.com:443 2>/dev/null \
     | awk '/BEGIN CERTIFICATE/,/END CERTIFICATE/' \
     | csplit -z - '/BEGIN CERTIFICATE/' '{*}' --prefix=cert-
   for f in cert-*; do
     openssl x509 -noout -subject -issuer -dates -in "$f"
     echo "---"
   done
   ```

### Phase 3 -- Continuous Monitoring

Set up monitoring for new certificate issuance to detect shadow IT, phishing domains,
and infrastructure changes.

1. Set up Certspotter monitoring webhook:
   ```bash
   curl -X POST -H "Authorization: Bearer $CERTSPOTTER_API_KEY" \
     -H "Content-Type: application/json" \
     -d '{"domain":"TARGET.com","include_subdomains":true,"webhook_url":"https://YOUR_WEBHOOK/ct-alerts"}' \
     "https://api.certspotter.com/v1/watchlists"
   ```

2. Configure sublert for automated monitoring:
   ```bash
   sublert -d TARGET.com --slack-webhook https://hooks.slack.com/YOUR_HOOK
   ```

3. Write a cron-based monitoring script:
   ```bash
   #!/bin/bash
   DOMAIN="TARGET.com"
   PREV="$HOME/.ct-monitor/${DOMAIN}-prev.txt"
   CURR="$HOME/.ct-monitor/${DOMAIN}-curr.txt"
   mkdir -p "$HOME/.ct-monitor"

   curl -s "https://crt.sh/?q=%25.${DOMAIN}&output=json" \
     | jq -r '.[].name_value' | tr ',' '\n' | sed 's/^\*\.//' \
     | sort -u > "$CURR"

   if [ -f "$PREV" ]; then
     NEW=$(comm -23 "$CURR" "$PREV")
     if [ -n "$NEW" ]; then
       echo "New subdomains discovered for ${DOMAIN}:"
       echo "$NEW"
       # Send alert via preferred channel
     fi
   fi
   cp "$CURR" "$PREV"
   ```

4. Monitor for phishing domains using similar names:
   ```bash
   # Search for typosquatting certificates
   curl -s "https://crt.sh/?q=%25target-com%25&output=json" \
     | jq -r '.[].common_name' | sort -u
   curl -s "https://crt.sh/?q=%25targ3t%25&output=json" \
     | jq -r '.[].common_name' | sort -u
   ```

### Phase 4 -- Validation and Integration

Validate discovered subdomains and integrate results into the broader reconnaissance picture.

1. Merge and deduplicate all CT sources:
   ```bash
   cat ct-subdomains-*.txt ct-names-*.txt all-sans.txt \
     | tr '[:upper:]' '[:lower:]' | sed 's/^\*\.//' \
     | grep -E "\.TARGET\.com$" | sort -u > ct-all-merged.txt
   ```

2. Resolve discovered subdomains with massdns:
   ```bash
   massdns -r resolvers.txt -t A -o S -w ct-resolved.txt ct-all-merged.txt
   ```

3. Probe for live HTTP services:
   ```bash
   cat ct-all-merged.txt | httpx -silent -status-code -title \
     -o ct-live-hosts.txt
   ```

4. Identify internal-only subdomains (no public DNS):
   ```bash
   while read sub; do
     if ! host "$sub" > /dev/null 2>&1; then
       echo "$sub"
     fi
   done < ct-all-merged.txt > ct-internal-only.txt
   ```

5. Categorize subdomains by apparent function:
   ```bash
   grep -iE "^(api|dev|staging|test|uat|qa|admin|internal|vpn|mail)" \
     ct-all-merged.txt > ct-interesting.txt
   ```

6. Generate a timeline of certificate issuance:
   ```bash
   curl -s "https://crt.sh/?q=%25.TARGET.com&output=json" \
     | jq -r '.[] | "\(.not_before)\t\(.common_name)"' \
     | sort > ct-timeline.txt
   ```

## Quick Reference

| Task                        | Command / Tool                                          |
|-----------------------------|---------------------------------------------------------|
| Query crt.sh                | `curl -s "https://crt.sh/?q=%25.DOMAIN&output=json"`   |
| Certspotter lookup          | `curl -s -H "Auth..." certspotter.com/v1/issuances`    |
| Quick CT subdomain find     | `ctfr -d DOMAIN -o output.txt`                         |
| Extract SANs (openssl)      | `openssl s_client ... \| openssl x509 -noout -text`    |
| Subfinder with CT sources   | `subfinder -d DOMAIN -sources crtsh,certspotter`       |
| Resolve subdomains          | `massdns -r resolvers.txt -t A ct-all.txt`             |
| Probe live hosts            | `cat subs.txt \| httpx -silent -status-code`           |
| Monitor new certs           | `sublert -d DOMAIN` or cron script                     |
| Wildcard cert search        | `jq '.common_name' \| grep '^\*\.'`                    |
| Typosquat monitoring        | `crt.sh/?q=%25similar-name%25`                         |

## Recommended Tools

| Tool | Purpose | Install |
|------|---------|---------|
| **csprecon** | Discover domains from CSP headers | `go install github.com/edoardottt/csprecon/cmd/csprecon@latest` |

> See `/skills/00-tools-reference/SKILL.md` for full tool documentation.

## Constraints

- crt.sh is rate-limited; implement delays between bulk queries (2-5 seconds).
- CT logs are public and passive; querying them does not touch the target infrastructure.
- Certspotter free tier has limited API calls per hour; check current limits.
- CT logs may contain expired or revoked certificates; validate currency.
- Wildcard entries (*.domain.com) indicate potential subdomains but require further enumeration.
- Some CAs delay CT log submission; recent certificates may not appear immediately.
- Internal-only subdomains found in CT logs reveal naming conventions but may not resolve publicly.
- Google CT API response format may change; validate parsing logic.
- Always correlate CT findings with other reconnaissance sources for completeness.
- Do not confuse CT log monitoring with active scanning; CT queries are entirely passive.
