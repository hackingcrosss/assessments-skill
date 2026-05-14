---
name: whois-ip-intelligence
description: >
  WHOIS record analysis, IP geolocation, ASN mapping with bgp.he.net, ARIN/RIPE/APNIC
  lookups, reverse WHOIS, IP range identification, netblock discovery, BGP routing analysis.
  Use when gathering IP intelligence, WHOIS records, or mapping network ranges and ASN ownership.
---

# WHOIS and IP Intelligence

## Purpose

Map the network infrastructure of a target organization by analyzing WHOIS records, IP
address assignments, Autonomous System Numbers (ASNs), and BGP routing data. This skill
provides the foundation for understanding the target's Internet presence, identifying all
owned IP ranges, discovering related organizations, and building a complete picture of
network ownership and topology.

## Prerequisites

- **whois**: Standard WHOIS client
  - Install: `apt install whois`
- **amass**: OWASP subdomain enumeration with ASN discovery
  - Install: `go install -v github.com/owasp-amass/amass/v4/...@master`
- **nmap**: For IP range scanning
- **masscan**: Fast port scanner for large IP ranges
  - Install: `apt install masscan`
- **bgpview** / **bgp.he.net**: BGP intelligence web services
- **ipwhois**: Python library for WHOIS lookups
  - Install: `pip3 install ipwhois`
- **curl/jq**: For API queries
- **grepcidr**: Match IPs against CIDR ranges
  - Install: `apt install grepcidr`
- Internet access to query WHOIS servers and BGP APIs

## Core Workflow

### Phase 1 -- WHOIS Record Analysis

Query WHOIS databases to identify domain registration details and organizational information.

1. Perform standard WHOIS lookup on target domain:
   ```bash
   whois TARGET.com
   ```

2. Extract key fields from WHOIS output:
   ```bash
   whois TARGET.com | grep -iE "registrant|admin|tech|name server|creation|expir|org|email|phone"
   ```

3. Query WHOIS for IP address ownership:
   ```bash
   whois 203.0.113.10
   ```

4. Perform WHOIS lookup against specific regional registries:
   ```bash
   # ARIN (North America)
   whois -h whois.arin.net "n 203.0.113.10"

   # RIPE (Europe, Middle East, Central Asia)
   whois -h whois.ripe.net 203.0.113.10

   # APNIC (Asia-Pacific)
   whois -h whois.apnic.net 203.0.113.10

   # LACNIC (Latin America)
   whois -h whois.lacnic.net 203.0.113.10

   # AFRINIC (Africa)
   whois -h whois.afrinic.net 203.0.113.10
   ```

5. Extract netblock (CIDR range) from WHOIS results:
   ```bash
   whois 203.0.113.10 | grep -iE "CIDR|inetnum|NetRange|route"
   ```

6. Perform reverse WHOIS to find all domains by the same registrant:
   ```bash
   # Using DomainTools Reverse WHOIS API
   curl -s "https://reversewhois.domaintools.com/?q=Target+Organization" \
     | grep -oP '[a-zA-Z0-9.-]+\.[a-zA-Z]{2,}' | sort -u

   # Using whoxy.com API
   curl -s "https://api.whoxy.com/?key=$WHOXY_KEY&reverse=whois&name=Target+Organization" \
     | jq -r '.search_result[].domain_name' | sort -u > reverse-whois-results.txt
   ```

7. Check for historical WHOIS changes:
   ```bash
   # Using SecurityTrails API
   curl -s -H "APIKEY: $SECURITYTRAILS_KEY" \
     "https://api.securitytrails.com/v1/history/TARGET.com/whois" \
     | jq '.result.items[] | {date: .created_date, registrant: .registrant_name}'
   ```

### Phase 2 -- ASN Mapping and Netblock Discovery

Identify all Autonomous System Numbers and IP ranges owned or operated by the target.

1. Look up ASN for target organization:
   ```bash
   whois -h whois.radb.net -- "-i origin AS15169"
   # Or search by organization name
   curl -s "https://api.bgpview.io/search?query_term=Target+Organization" \
     | jq '.data.asns[] | "\(.asn) - \(.name) (\(.country_code))"'
   ```

2. Get all prefixes announced by a specific ASN:
   ```bash
   curl -s "https://api.bgpview.io/asn/AS_NUMBER/prefixes" \
     | jq -r '.data.ipv4_prefixes[].prefix' > asn-ipv4-prefixes.txt
   curl -s "https://api.bgpview.io/asn/AS_NUMBER/prefixes" \
     | jq -r '.data.ipv6_prefixes[].prefix' > asn-ipv6-prefixes.txt
   ```

3. Query bgp.he.net for ASN information:
   ```bash
   # bgp.he.net does not have a public API; use web interface or parse HTML
   curl -s "https://bgp.he.net/AS_NUMBER#_prefixes4" \
     | grep -oP '([0-9]{1,3}\.){3}[0-9]{1,3}/[0-9]+' | sort -u
   ```

4. Use RIPE RIS for BGP routing data:
   ```bash
   curl -s "https://stat.ripe.net/data/announced-prefixes/data.json?resource=AS_NUMBER" \
     | jq -r '.data.prefixes[].prefix' | sort -u
   ```

5. Map IP to ASN for discovered addresses:
   ```bash
   # Team Cymru IP-to-ASN mapping
   echo "begin" > cymru-query.txt
   echo "verbose" >> cymru-query.txt
   cat target-ips.txt >> cymru-query.txt
   echo "end" >> cymru-query.txt
   nc whois.cymru.com 43 < cymru-query.txt
   ```

6. Use Amass for ASN enumeration:
   ```bash
   amass intel -org "Target Organization"
   amass intel -asn AS_NUMBER -o amass-asn-results.txt
   ```

7. Discover peer ASNs (connected organizations):
   ```bash
   curl -s "https://api.bgpview.io/asn/AS_NUMBER/peers" \
     | jq -r '.data.ipv4_peers[] | "\(.asn) - \(.name)"' | head -30
   ```

### Phase 3 -- IP Geolocation and Infrastructure Mapping

Determine physical locations and hosting providers for discovered IP addresses.

1. Geolocate IP addresses using free APIs:
   ```bash
   curl -s "https://ipinfo.io/203.0.113.10/json" \
     | jq '{ip, hostname, city, region, country, org, postal}'
   ```

2. Batch geolocate multiple IPs:
   ```bash
   while read ip; do
     result=$(curl -s "https://ipinfo.io/${ip}/json" 2>/dev/null)
     org=$(echo "$result" | jq -r '.org // "unknown"')
     city=$(echo "$result" | jq -r '.city // "unknown"')
     country=$(echo "$result" | jq -r '.country // "unknown"')
     echo "${ip},${org},${city},${country}"
     sleep 1
   done < target-ips.txt > ip-geolocation.csv
   ```

3. Identify hosting provider / cloud provider:
   ```bash
   whois 203.0.113.10 | grep -iE "OrgName|org-name|descr|netname"
   # Common results: Amazon, Google Cloud, Microsoft Azure, DigitalOcean, etc.
   ```

4. Check if IP belongs to known cloud provider ranges:
   ```bash
   # Download cloud provider IP ranges
   curl -s https://ip-ranges.amazonaws.com/ip-ranges.json \
     | jq -r '.prefixes[].ip_prefix' > aws-ranges.txt
   curl -s https://www.gstatic.com/ipranges/cloud.json \
     | jq -r '.prefixes[].ipv4Prefix // empty' > gcp-ranges.txt

   # Check target IP against ranges
   grepcidr -f aws-ranges.txt target-ips.txt > aws-hosted.txt
   grepcidr -f gcp-ranges.txt target-ips.txt > gcp-hosted.txt
   ```

5. Reverse DNS lookup for IP ranges:
   ```bash
   # For a /24 network
   for i in $(seq 1 254); do
     result=$(dig +short -x 203.0.113.$i 2>/dev/null)
     if [ -n "$result" ]; then
       echo "203.0.113.$i -> $result"
     fi
   done > reverse-dns-results.txt
   ```

### Phase 4 -- Network Range Scanning

Scan discovered IP ranges to identify live hosts and services.

1. Ping sweep of discovered netblocks:
   ```bash
   nmap -sn -PE 203.0.113.0/24 -oG ping-sweep.gnmap
   grep "Status: Up" ping-sweep.gnmap | awk '{print $2}' > live-hosts.txt
   ```

2. Fast port scan of large IP ranges with masscan:
   ```bash
   masscan 203.0.113.0/24 -p 80,443,22,21,25,53,8080,8443,3389 \
     --rate 10000 -oG masscan-results.gnmap
   ```

3. Service detection on live hosts:
   ```bash
   nmap -sV -sC -p 80,443,22 -iL live-hosts.txt -oA nmap-services
   ```

4. Map shared hosting / co-located services:
   ```bash
   # Reverse IP lookup to find other domains on same server
   curl -s "https://api.hackertarget.com/reverseiplookup/?q=203.0.113.10" \
     > reverse-ip-results.txt
   ```

5. Identify CDN and WAF presence:
   ```bash
   # Check if IPs resolve to CDN ranges
   whois 203.0.113.10 | grep -iE "cloudflare|akamai|fastly|cloudfront|incapsula"
   ```

### Phase 5 -- Consolidation

Compile all network intelligence into a structured inventory.

1. Create a complete network map:
   ```bash
   echo "=== Network Intelligence Report ===" > network-intel.txt
   echo "Target: TARGET Organization" >> network-intel.txt
   echo "ASNs:" >> network-intel.txt
   cat asn-list.txt >> network-intel.txt
   echo "IPv4 Ranges:" >> network-intel.txt
   cat asn-ipv4-prefixes.txt >> network-intel.txt
   echo "Live Hosts:" >> network-intel.txt
   cat live-hosts.txt >> network-intel.txt
   ```

2. Export IP-to-organization mapping:
   ```bash
   paste -d',' target-ips.txt <(cat ip-geolocation.csv | cut -d',' -f2) \
     > ip-org-mapping.csv
   ```

## Quick Reference

| Task                       | Command / Tool                                       |
|----------------------------|------------------------------------------------------|
| Domain WHOIS               | `whois TARGET.com`                                   |
| IP WHOIS                   | `whois 203.0.113.10`                                 |
| ASN prefix lookup          | `curl api.bgpview.io/asn/ASNUM/prefixes`            |
| Reverse WHOIS              | whoxy.com API or DomainTools                         |
| IP geolocation             | `curl ipinfo.io/IP/json`                             |
| ASN discovery              | `amass intel -org "Organization"`                    |
| Reverse DNS                | `dig +short -x IP`                                   |
| IP-to-ASN mapping          | Team Cymru `nc whois.cymru.com 43`                   |
| BGP peer analysis          | `curl api.bgpview.io/asn/ASNUM/peers`               |
| Cloud IP range check       | `grepcidr -f aws-ranges.txt target-ips.txt`          |

## Constraints

- WHOIS queries are rate-limited by registrars; insert delays between bulk queries.
- Privacy protection services (WhoisGuard, DomainsByProxy) obscure registrant details.
- GDPR has led to redaction of personal data in RIPE and many European WHOIS records.
- BGP data shows announced routes, not necessarily all owned IP space.
- IP geolocation accuracy varies; city-level data may be imprecise.
- Reverse WHOIS services may require paid subscriptions for comprehensive results.
- Scanning discovered IP ranges constitutes active reconnaissance; ensure authorization.
- ASN ownership does not guarantee all prefixes are in active use.
- Cloud-hosted infrastructure may use provider ASNs rather than the target's own.
- Some organizations use IP space allocated to ISPs; check for customer allocations.
- Always cross-reference multiple sources for accuracy.
