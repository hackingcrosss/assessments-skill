---
name: passive-dns-analysis
description: >
  PassiveDNS databases (VirusTotal, SecurityTrails, DNSDB, Farsight), historical
  DNS record analysis, tracking infrastructure changes, identifying related
  domains, DNS timeline analysis. Use when analyzing passive DNS data for
  historical infrastructure mapping or related domain discovery.
---

# Passive DNS Analysis

## Purpose

Leverage passive DNS databases to reconstruct the historical DNS footprint of a
target organization. Passive DNS reveals previously used IP addresses, forgotten
subdomains, infrastructure migrations, shared hosting relationships, and related
domains that may not be discoverable through active scanning. This intelligence
is invaluable for identifying shadow IT, abandoned assets, and expanding the
attack surface inventory.

## Prerequisites

- **Tools**: curl, jq, python3, subfinder, amass, dnsrecon, pDNS client tools
- **API Keys**: SecurityTrails, VirusTotal, PassiveTotal (RiskIQ), Farsight
  DNSDB, Circl.lu, Shodan
- **Access**: Internet connectivity, API subscription accounts
- **Scope**: Written authorization covering passive reconnaissance activities

## Core Workflow

### Phase 1 - SecurityTrails Historical DNS

Query SecurityTrails for comprehensive historical DNS records and related domains.

```bash
# Get current DNS records for the domain
curl -s "https://api.securitytrails.com/v1/domain/${TARGET_DOMAIN}" \
  -H "APIKEY: ${SECURITYTRAILS_API_KEY}" | jq .

# Historical DNS A records
curl -s "https://api.securitytrails.com/v1/history/${TARGET_DOMAIN}/dns/a" \
  -H "APIKEY: ${SECURITYTRAILS_API_KEY}" | jq '.records[] | {first_seen, last_seen, values}'

# Historical DNS AAAA records
curl -s "https://api.securitytrails.com/v1/history/${TARGET_DOMAIN}/dns/aaaa" \
  -H "APIKEY: ${SECURITYTRAILS_API_KEY}" | jq '.records[]'

# Historical DNS MX records
curl -s "https://api.securitytrails.com/v1/history/${TARGET_DOMAIN}/dns/mx" \
  -H "APIKEY: ${SECURITYTRAILS_API_KEY}" | jq '.records[]'

# Historical DNS NS records (nameserver changes indicate migrations)
curl -s "https://api.securitytrails.com/v1/history/${TARGET_DOMAIN}/dns/ns" \
  -H "APIKEY: ${SECURITYTRAILS_API_KEY}" | jq '.records[]'

# Historical WHOIS data
curl -s "https://api.securitytrails.com/v1/history/${TARGET_DOMAIN}/whois" \
  -H "APIKEY: ${SECURITYTRAILS_API_KEY}" | jq '.result.items[]'

# List subdomains
curl -s "https://api.securitytrails.com/v1/domain/${TARGET_DOMAIN}/subdomains" \
  -H "APIKEY: ${SECURITYTRAILS_API_KEY}" | jq '.subdomains[]' -r | \
  sed "s/$/.${TARGET_DOMAIN}/"

# Associated domains (same registrant, nameserver, or IP)
curl -s "https://api.securitytrails.com/v1/domain/${TARGET_DOMAIN}/associated" \
  -H "APIKEY: ${SECURITYTRAILS_API_KEY}" | jq '.records[].hostname'

# Reverse DNS by IP (what other domains pointed to this IP)
curl -s "https://api.securitytrails.com/v1/domains/list" \
  -H "APIKEY: ${SECURITYTRAILS_API_KEY}" \
  -H "Content-Type: application/json" \
  -d '{"filter":{"ipv4":"'"${TARGET_IP}"'"}}' | jq '.records[].hostname'
```

### Phase 2 - VirusTotal Passive DNS

Extract passive DNS data and domain relationships from VirusTotal.

```bash
# Domain passive DNS resolutions
curl -s "https://www.virustotal.com/api/v3/domains/${TARGET_DOMAIN}/resolutions?limit=40" \
  -H "x-apikey: ${VT_API_KEY}" | \
  jq '.data[] | {date: .attributes.date, ip: .attributes.ip_address, resolver: .attributes.host_name}'

# Domain subdomains from VirusTotal
curl -s "https://www.virustotal.com/api/v3/domains/${TARGET_DOMAIN}/subdomains?limit=40" \
  -H "x-apikey: ${VT_API_KEY}" | jq '.data[].id'

# Domain WHOIS information
curl -s "https://www.virustotal.com/api/v3/domains/${TARGET_DOMAIN}" \
  -H "x-apikey: ${VT_API_KEY}" | jq '.data.attributes.whois'

# IP address passive DNS (reverse: what domains resolved to this IP)
curl -s "https://www.virustotal.com/api/v3/ip_addresses/${TARGET_IP}/resolutions?limit=40" \
  -H "x-apikey: ${VT_API_KEY}" | \
  jq '.data[] | {date: .attributes.date, hostname: .attributes.host_name}'

# Domain communicating files (malware that contacted this domain)
curl -s "https://www.virustotal.com/api/v3/domains/${TARGET_DOMAIN}/communicating_files?limit=10" \
  -H "x-apikey: ${VT_API_KEY}" | jq '.data[].attributes.meaningful_name'

# Domain referrer files
curl -s "https://www.virustotal.com/api/v3/domains/${TARGET_DOMAIN}/referrer_files?limit=10" \
  -H "x-apikey: ${VT_API_KEY}" | jq '.data[].id'

# Sibling domains (same parent domain)
curl -s "https://www.virustotal.com/api/v3/domains/${TARGET_DOMAIN}/siblings?limit=40" \
  -H "x-apikey: ${VT_API_KEY}" | jq '.data[].id'
```

### Phase 3 - Farsight DNSDB Queries

Query Farsight DNSDB for the most comprehensive passive DNS dataset.

```bash
# DNSDB lookup: all records for a domain (RRset)
curl -s "https://api.dnsdb.info/dnsdb/v2/lookup/rrset/name/*.${TARGET_DOMAIN}" \
  -H "X-API-Key: ${DNSDB_API_KEY}" \
  -H "Accept: application/jsonl" | jq -s '.'

# DNSDB: A records only
curl -s "https://api.dnsdb.info/dnsdb/v2/lookup/rrset/name/*.${TARGET_DOMAIN}/A" \
  -H "X-API-Key: ${DNSDB_API_KEY}" \
  -H "Accept: application/jsonl" | jq '.obj.rrname, .obj.rdata'

# DNSDB: reverse lookup by IP (rdata)
curl -s "https://api.dnsdb.info/dnsdb/v2/lookup/rdata/ip/${TARGET_IP}" \
  -H "X-API-Key: ${DNSDB_API_KEY}" \
  -H "Accept: application/jsonl" | jq '.obj.rrname'

# DNSDB: reverse lookup by nameserver
curl -s "https://api.dnsdb.info/dnsdb/v2/lookup/rdata/name/${NS_SERVER}/NS" \
  -H "X-API-Key: ${DNSDB_API_KEY}" \
  -H "Accept: application/jsonl" | jq '.obj.rrname'

# DNSDB: time-fenced query (specific date range)
curl -s "https://api.dnsdb.info/dnsdb/v2/lookup/rrset/name/*.${TARGET_DOMAIN}/A?time_first_after=$(date -d '2024-01-01' +%s)&time_last_before=$(date -d '2025-01-01' +%s)" \
  -H "X-API-Key: ${DNSDB_API_KEY}" \
  -H "Accept: application/jsonl" | jq '.'

# DNSDB: MX record history
curl -s "https://api.dnsdb.info/dnsdb/v2/lookup/rrset/name/${TARGET_DOMAIN}/MX" \
  -H "X-API-Key: ${DNSDB_API_KEY}" \
  -H "Accept: application/jsonl" | jq '.obj'

# DNSDB: flex search (regex-based matching)
curl -s "https://api.dnsdb.info/dnsdb/v2/lookup/rrset/name/*.${TARGET_DOMAIN}" \
  -H "X-API-Key: ${DNSDB_API_KEY}" \
  -H "Accept: application/jsonl" > dnsdb-full-results.jsonl
```

### Phase 4 - PassiveTotal (RiskIQ) Intelligence

Query RiskIQ PassiveTotal for enriched passive DNS and OSINT data.

```bash
# Passive DNS resolutions
curl -s "https://api.passivetotal.org/v2/dns/passive?query=${TARGET_DOMAIN}" \
  -u "${PT_USER}:${PT_API_KEY}" | \
  jq '.results[] | {firstSeen, lastSeen, resolve, recordType}'

# Unique resolutions summary
curl -s "https://api.passivetotal.org/v2/dns/passive/unique?query=${TARGET_DOMAIN}" \
  -u "${PT_USER}:${PT_API_KEY}" | jq '.results[]'

# WHOIS details
curl -s "https://api.passivetotal.org/v2/whois?query=${TARGET_DOMAIN}" \
  -u "${PT_USER}:${PT_API_KEY}" | jq '.registrant, .admin'

# WHOIS search by registrant email
curl -s "https://api.passivetotal.org/v2/whois/search?query=${REGISTRANT_EMAIL}&field=email" \
  -u "${PT_USER}:${PT_API_KEY}" | jq '.results[].domain'

# Host pairs (parent-child relationships between domains)
curl -s "https://api.passivetotal.org/v2/host-attributes/pairs?query=${TARGET_DOMAIN}&direction=parents" \
  -u "${PT_USER}:${PT_API_KEY}" | jq '.results[] | {parent, child, cause}'

# SSL certificate history
curl -s "https://api.passivetotal.org/v2/ssl-certificate/history?query=${TARGET_IP}" \
  -u "${PT_USER}:${PT_API_KEY}" | jq '.results[] | {sha1, firstSeen, lastSeen}'

# Components and trackers
curl -s "https://api.passivetotal.org/v2/host-attributes/components?query=${TARGET_DOMAIN}" \
  -u "${PT_USER}:${PT_API_KEY}" | jq '.results[] | {category, label, hostname}'
```

### Phase 5 - CIRCL Passive DNS and Open Sources

Query CIRCL.lu and other open passive DNS sources.

```bash
# CIRCL Passive DNS query
curl -s -u "${CIRCL_USER}:${CIRCL_PASS}" \
  "https://www.circl.lu/pdns/query/${TARGET_DOMAIN}" | jq '.'

# CIRCL Passive SSL
curl -s -u "${CIRCL_USER}:${CIRCL_PASS}" \
  "https://www.circl.lu/v2pssl/query/${TARGET_IP}" | jq '.'

# Robtex passive DNS
curl -s "https://freeapi.robtex.com/pdns/forward/${TARGET_DOMAIN}" | jq '.'
curl -s "https://freeapi.robtex.com/pdns/reverse/${TARGET_IP}" | jq '.'

# DNSlytics historical data
curl -s "https://api.dnslytics.net/v1/hostinghistory/d/${TARGET_DOMAIN}?apikey=${DNSLYTICS_KEY}" | jq '.'

# Mnemonic Passive DNS
curl -s "https://api.mnemonic.no/pdns/v3/${TARGET_DOMAIN}" \
  -H "Argus-API-Key: ${MNEMONIC_KEY}" | jq '.data[]'

# HackerTarget online DNS lookup
curl -s "https://api.hackertarget.com/hostsearch/?q=${TARGET_DOMAIN}"

# Use subfinder with passive DNS sources configured
subfinder -d ${TARGET_DOMAIN} -all -o subfinder-results.txt

# Use amass with passive DNS sources
amass enum -passive -d ${TARGET_DOMAIN} -o amass-passive.txt
```

### Phase 6 - Infrastructure Change Tracking

Analyze historical DNS changes to identify migrations, acquisitions, and shadow IT.

```bash
# Build a DNS timeline from collected data
python3 << 'PYEOF'
import json
import sys
from datetime import datetime

# Load DNSDB results
records = []
with open('dnsdb-full-results.jsonl') as f:
    for line in f:
        try:
            data = json.loads(line)
            if 'obj' in data:
                obj = data['obj']
                records.append({
                    'name': obj.get('rrname', ''),
                    'type': obj.get('rrtype', ''),
                    'rdata': obj.get('rdata', []),
                    'first_seen': datetime.fromtimestamp(obj.get('time_first', 0)).isoformat(),
                    'last_seen': datetime.fromtimestamp(obj.get('time_last', 0)).isoformat(),
                    'count': obj.get('count', 0)
                })
        except (json.JSONDecodeError, KeyError):
            continue

# Sort by first_seen
records.sort(key=lambda x: x['first_seen'])

# Print timeline
for r in records:
    print(f"{r['first_seen']} - {r['last_seen']} | {r['name']} {r['type']} -> {r['rdata']}")
PYEOF

# Identify IP address changes (infrastructure migrations)
# Compare historical A records to detect hosting provider changes
cat securitytrails-a-history.json | jq -r '.records[] | "\(.first_seen) \(.last_seen) \(.values[].ip)"' | sort

# Identify nameserver changes (registrar or DNS provider migrations)
cat securitytrails-ns-history.json | jq -r '.records[] | "\(.first_seen) \(.last_seen) \(.values[].nameserver)"' | sort

# Cross-reference IPs across time periods to find related infrastructure
# Same IP hosting multiple target domains = shared infrastructure
comm -12 <(sort domain1-ips.txt) <(sort domain2-ips.txt)
```

### Phase 7 - Related Domain Discovery

Identify domains related to the target through shared infrastructure and registration.

```bash
# Reverse WHOIS: find domains registered by the same entity
curl -s "https://api.securitytrails.com/v1/domain/${TARGET_DOMAIN}/associated" \
  -H "APIKEY: ${SECURITYTRAILS_API_KEY}" | jq '.records[].hostname'

# Reverse IP: find domains hosted on the same server
curl -s "https://api.hackertarget.com/reverseiplookup/?q=${TARGET_IP}"

# Reverse NS: find all domains using the same nameservers
curl -s "https://api.securitytrails.com/v1/domains/list" \
  -H "APIKEY: ${SECURITYTRAILS_API_KEY}" \
  -H "Content-Type: application/json" \
  -d '{"filter":{"ns":"'"${NS_SERVER}"'"}}' | jq '.records[].hostname'

# Certificate transparency: find related domains from shared certs
curl -s "https://crt.sh/?q=%25.${TARGET_DOMAIN}&output=json" | \
  jq -r '.[].name_value' | sort -u

# Google Analytics ID cross-referencing
# If GA ID UA-XXXXX is known, find other domains using it
curl -s "https://api.passivetotal.org/v2/host-attributes/trackers?query=${TARGET_DOMAIN}&type=GoogleAnalyticsAccountNumber" \
  -u "${PT_USER}:${PT_API_KEY}" | jq '.results[].hostname'

# Consolidate all discovered related domains
cat subfinder-results.txt amass-passive.txt securitytrails-subs.txt \
  related-domains.txt | sort -u > all-related-domains.txt

wc -l all-related-domains.txt
```

## Quick Reference

| Data Source       | API Endpoint Base                        | Free Tier     |
|-------------------|------------------------------------------|---------------|
| SecurityTrails    | `api.securitytrails.com/v1`              | 50 req/month  |
| VirusTotal        | `virustotal.com/api/v3`                  | 4 req/min     |
| Farsight DNSDB    | `api.dnsdb.info/dnsdb/v2`               | Trial only    |
| PassiveTotal      | `api.passivetotal.org/v2`               | 15K/month     |
| CIRCL.lu          | `circl.lu/pdns`                          | Free          |
| Robtex            | `freeapi.robtex.com`                     | Free          |
| HackerTarget      | `api.hackertarget.com`                   | 100 req/day   |

| Query Type         | Purpose                                   |
|--------------------|-------------------------------------------|
| Forward pDNS       | Historical IPs for a domain               |
| Reverse pDNS       | Historical domains for an IP              |
| Reverse WHOIS      | Domains by same registrant                |
| Reverse NS         | Domains on same nameservers               |
| Certificate search | Domains on shared TLS certificates        |
| Tracker ID search  | Domains sharing analytics/tracking IDs    |

## Constraints

- Respect API rate limits for all passive DNS providers
- Cache API responses locally to avoid redundant queries
- Do not perform active DNS resolution as part of passive analysis
- Validate findings before including in reports; passive DNS can contain stale data
- Protect API keys; do not embed them in scripts committed to repositories
- Some passive DNS data may include third-party domains; verify scope before testing
- Historical data may show domains no longer controlled by the target; confirm ownership
- Document data sources for all findings to support reproducibility
