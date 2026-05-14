---
name: cdn-origin-discovery
description: >
  CDN identification (Cloudflare, Akamai, Fastly, AWS CloudFront), origin IP discovery techniques
  (DNS history, SecurityTrails, Censys, Shodan, mail headers, direct IP enumeration), bypassing CDN
  to reach origin.
  Use when identifying CDN providers or discovering origin IP addresses behind CDN/WAF.
---

# CDN and Origin Discovery

## Purpose

Content Delivery Networks (CDNs) and Web Application Firewalls (WAFs) mask the origin server's
true IP address, complicating direct attack paths. Discovering the origin IP behind a CDN enables
bypassing WAF protections, direct vulnerability exploitation, and identifying the actual hosting
infrastructure. This skill covers CDN identification, multiple techniques for origin IP discovery
including DNS history analysis, certificate transparency, mail server correlation, and direct
IP enumeration through search engines.

## Prerequisites

- **Shodan CLI**: `pip install shodan` (API key required)
- **Censys CLI**: `pip install censys` (API key required)
- **SecurityTrails account**: For DNS history queries
- **CloudFlair**: `pip install cloudflair`
- **CrimeFlare**: Database of Cloudflare origin IPs
- **curl/dig/nslookup**: Standard networking tools
- **wafw00f**: `pip install wafw00f`
- **subfinder/amass**: For subdomain enumeration
- **Python 3**: For custom scripts
- **API keys**: Shodan, Censys, SecurityTrails, VirusTotal

## Core Workflow

### Phase 1: CDN and WAF Identification

Determine which CDN or WAF protects the target before attempting origin discovery.

```bash
# wafw00f detection
wafw00f "https://<target-domain>/"
wafw00f "https://<target-domain>/" -a  # Try all fingerprints

# DNS CNAME analysis
dig +short <target-domain> CNAME
# Cloudflare: No CNAME, but uses CF nameservers
# CloudFront: *.cloudfront.net
# Akamai: *.akamaiedge.net, *.akamai.net
# Fastly: *.fastly.net
# Incapsula: *.incapdns.net

# Check nameservers for Cloudflare
dig +short <target-domain> NS
# Cloudflare NS: *.ns.cloudflare.com

# HTTP header CDN identification
curl -sI "https://<target-domain>/" | grep -iE "^(server|cf-ray|x-amz-cf|x-cdn|x-cache|x-served-by|x-fastly|via|x-akamai|x-sucuri|x-incap)"

# Cloudflare specific checks
curl -sI "https://<target-domain>/" | grep -i "cf-ray"
curl -sI "https://<target-domain>/" | grep -i "server: cloudflare"

# CloudFront specific checks
curl -sI "https://<target-domain>/" | grep -iE "(x-amz-cf|x-cache.*cloudfront|via.*cloudfront)"

# Akamai specific checks
curl -sI "https://<target-domain>/" | grep -iE "(x-akamai|akamai)"

# Fastly specific checks
curl -sI "https://<target-domain>/" | grep -iE "(x-served-by|x-fastly|fastly)"

# Incapsula/Imperva specific checks
curl -sI "https://<target-domain>/" | grep -iE "(x-cdn|incap|imperva)"

# Sucuri specific checks
curl -sI "https://<target-domain>/" | grep -iE "(x-sucuri|sucuri)"

# IP range identification
ip=$(dig +short <target-domain> | head -1)
echo "Resolved IP: $ip"
whois $ip | grep -iE "(netname|orgname|descr|organization)"

# Multiple resolution comparison
for i in $(seq 1 5); do
  dig +short <target-domain> @8.8.8.8
done | sort -u
```

### Phase 2: DNS History Analysis

Historical DNS records often contain the original IP before CDN deployment.

```bash
# SecurityTrails DNS history (requires API key)
curl -s "https://api.securitytrails.com/v1/history/<target-domain>/dns/a" \
  -H "APIKEY: ${SECURITYTRAILS_API_KEY}" | python3 -m json.tool

# ViewDNS.info historical IPs
curl -s "https://viewdns.info/iphistory/?domain=<target-domain>" | \
  grep -oP '\d+\.\d+\.\d+\.\d+' | sort -u

# DNSdumpster historical data
# Manual: https://dnsdumpster.com/

# Check completedns.com
# Manual: https://completedns.com/dns-history/

# Wayback Machine for IP changes
curl -s "https://web.archive.org/cdx/search/cdx?url=<target-domain>&output=json&fl=timestamp,original" | head -20

# Check DNS records that may not be proxied
dig +short mail.<target-domain>
dig +short ftp.<target-domain>
dig +short direct.<target-domain>
dig +short origin.<target-domain>
dig +short cpanel.<target-domain>
dig +short webmail.<target-domain>
dig +short direct-connect.<target-domain>

# MX record analysis (mail server may reveal origin)
dig +short <target-domain> MX

# SPF record analysis for IP ranges
dig +short <target-domain> TXT | grep "v=spf1"
# Extract IP addresses from SPF record
dig +short <target-domain> TXT | grep -oP '(ip4|ip6):\K[^\s]+'

# Check for unproxied subdomains
subfinder -d <target-domain> -silent | while read sub; do
  ip=$(dig +short "$sub" | head -1)
  if [ -n "$ip" ]; then
    # Check if IP is NOT in CDN range
    cf_check=$(whois "$ip" | grep -ci "cloudflare\|akamai\|fastly\|amazon\|incapsula")
    if [ "$cf_check" = "0" ]; then
      echo "POSSIBLE ORIGIN: $sub -> $ip"
    fi
  fi
done
```

### Phase 3: Certificate Transparency Search

SSL certificates issued to the domain may be tied to the origin IP.

```bash
# Censys certificate search
censys search "parsed.names: <target-domain>" --index-type certificates

# Censys host search with certificate matching
censys search "services.tls.certificates.leaf.names: <target-domain>"

# CloudFlair - automated Censys-based origin finder for Cloudflare
python3 cloudflair.py <target-domain>

# crt.sh certificate transparency
curl -s "https://crt.sh/?q=%25.<target-domain>&output=json" | python3 -c "
import json, sys
certs = json.load(sys.stdin)
for cert in certs:
    print(cert.get('common_name', ''), '-', cert.get('issuer_name', ''))
" | sort -u

# Search Shodan for SSL certificate
shodan search "ssl.cert.subject.cn:<target-domain>"

# Search Shodan for organization SSL certs
shodan search 'ssl:"<target-domain>"'

# Check certificate details on suspected origin IP
echo | openssl s_client -connect <suspected-ip>:443 -servername <target-domain> 2>/dev/null | \
  openssl x509 -noout -subject -issuer

# Verify origin by checking if certificate matches domain
echo | openssl s_client -connect <suspected-ip>:443 -servername <target-domain> 2>/dev/null | \
  openssl x509 -noout -text | grep -i "dns:"
```

### Phase 4: Mail Server Correlation

Outgoing email headers from the target organization often contain origin server IPs.

```bash
# Check MX records
dig +short <target-domain> MX

# Resolve MX servers
dig +short $(dig +short <target-domain> MX | awk '{print $2}')

# If target sends email, check Received headers
# Request password reset or contact form to trigger outbound email
# Examine email headers for:
# - Received: from <hostname> (<origin-ip>)
# - X-Originating-IP: <origin-ip>
# - Return-Path: <email@origin-ip>

# SPF record may contain origin IP
dig +short <target-domain> TXT | grep spf

# DMARC record
dig +short _dmarc.<target-domain> TXT

# DKIM selector discovery
dig +short selector1._domainkey.<target-domain> TXT
dig +short default._domainkey.<target-domain> TXT
dig +short google._domainkey.<target-domain> TXT
dig +short k1._domainkey.<target-domain> TXT

# If mail server is on same IP as web server
mail_ip=$(dig +short $(dig +short <target-domain> MX | sort -n | head -1 | awk '{print $2}'))
echo "Mail server IP: $mail_ip"
curl -sI -H "Host: <target-domain>" "http://$mail_ip/" | head -20
```

### Phase 5: Direct IP Enumeration with Search Engines

Use Shodan, Censys, and other engines to find servers responding to the target's hostname.

```bash
# Shodan search for domain in HTTP responses
shodan search "hostname:<target-domain>"
shodan search "http.html:<target-domain>"
shodan search "http.title:<unique-title-string>"

# Shodan search by organization
shodan search "org:<target-organization>"

# Censys search for hosts serving the domain
censys search "services.http.response.html_title: '<unique-page-title>'"

# Censys by HTTP response body hash
# First get hash of known page content
curl -s "https://<target-domain>/" | sha256sum

# FOFA search
# body="<unique-string>" && host!="<target-domain>"

# ZoomEye search
# site:<target-domain> +title:"<unique-title>"

# Search for specific page content
shodan search 'http.html:"<unique-string-from-target>"'

# Search for favicon hash (see favicon-hash-recon skill)
shodan search "http.favicon.hash:<hash>"

# Brute force common hosting ranges
# If you know the hosting provider, scan their IP ranges
sudo masscan -p80,443 <hosting-provider-range> --rate 1000 -oG origin-scan.gnmap
# Then check responses for target hostname
while read line; do
  ip=$(echo "$line" | awk '{print $2}')
  title=$(curl -sk -m 3 -H "Host: <target-domain>" "https://$ip/" | grep -oP '<title>\K[^<]+' 2>/dev/null)
  if [ -n "$title" ]; then
    echo "$ip: $title"
  fi
done < <(grep "open" origin-scan.gnmap)
```

### Phase 6: Origin Verification

Confirm that a suspected IP is the actual origin server.

```bash
# Direct request with Host header
curl -sk -H "Host: <target-domain>" "https://<suspected-origin-ip>/" | head -50

# Compare response to CDN-served response
curl -sk "https://<target-domain>/" | md5sum
curl -sk -H "Host: <target-domain>" "https://<suspected-origin-ip>/" | md5sum

# Check if origin accepts direct connections
curl -sk -o /dev/null -w "%{http_code}" -H "Host: <target-domain>" "https://<suspected-origin-ip>/"

# Verify SSL certificate on origin
echo | openssl s_client -connect <suspected-origin-ip>:443 -servername <target-domain> 2>/dev/null | \
  openssl x509 -noout -subject

# Compare specific page content
curl -sk "https://<target-domain>/specific-page" | sha256sum
curl -sk -H "Host: <target-domain>" "https://<suspected-origin-ip>/specific-page" | sha256sum

# Check server headers on origin vs CDN
curl -skI "https://<target-domain>/" | grep -i "server:"
curl -skI -H "Host: <target-domain>" "https://<suspected-origin-ip>/" | grep -i "server:"

# Test if WAF rules are bypassed on origin
# Send a known-blocked payload through CDN
curl -sk "https://<target-domain>/?test=<script>alert(1)</script>"
# Send same payload directly to origin
curl -sk -H "Host: <target-domain>" "https://<suspected-origin-ip>/?test=<script>alert(1)</script>"

# Verify with multiple HTTP methods
for method in GET HEAD OPTIONS POST; do
  echo "--- $method ---"
  curl -sk -X $method -H "Host: <target-domain>" "https://<suspected-origin-ip>/" -o /dev/null -w "%{http_code}\n"
done
```

### Phase 7: Documentation and Reporting

```bash
# Create origin discovery report
echo "=== CDN Origin Discovery Report ===" > origin-report.txt
echo "Target: <target-domain>" >> origin-report.txt
echo "Date: $(date)" >> origin-report.txt
echo "" >> origin-report.txt
echo "CDN Provider: $(wafw00f https://<target-domain>/ 2>/dev/null | grep 'behind' | head -1)" >> origin-report.txt
echo "CDN IPs: $(dig +short <target-domain>)" >> origin-report.txt
echo "" >> origin-report.txt
echo "--- Discovery Methods ---" >> origin-report.txt
echo "DNS History: [results]" >> origin-report.txt
echo "Mail Server Correlation: [results]" >> origin-report.txt
echo "Certificate Transparency: [results]" >> origin-report.txt
echo "Shodan/Censys Search: [results]" >> origin-report.txt
echo "" >> origin-report.txt
echo "--- Suspected Origin IPs ---" >> origin-report.txt
echo "IP: <suspected-ip>" >> origin-report.txt
echo "Verification: [method and result]" >> origin-report.txt
echo "WAF Bypass Confirmed: [yes/no]" >> origin-report.txt
```

## Quick Reference

| Task | Command |
|------|---------|
| WAF/CDN detection | `wafw00f "https://<target>/"` |
| Cloudflare check | `curl -sI <url> \| grep "cf-ray"` |
| DNS history | SecurityTrails API or ViewDNS.info |
| MX record check | `dig +short <domain> MX` |
| SPF IP extraction | `dig +short <domain> TXT \| grep spf` |
| Cert transparency | `censys search "services.tls.certificates.leaf.names: <domain>"` |
| Shodan host search | `shodan search "hostname:<domain>"` |
| CloudFlair origin | `python3 cloudflair.py <domain>` |
| Verify origin | `curl -sk -H "Host: <domain>" "https://<ip>/"` |
| Unproxied subdomain | Check `mail.`, `ftp.`, `direct.`, `cpanel.` subdomains |

## Constraints

- **Legal scope**: Discovering origin IPs is reconnaissance; attacking origin servers may be out of scope
- **CDN-aware targets**: Security-mature organizations restrict origin access to CDN IP ranges only
- **IP rotation**: Cloud-hosted origins may change IP addresses frequently
- **Shared hosting**: Suspected origin IPs may host many sites; verify hostname matching
- **Certificate matching**: Self-signed or different certificates on origin do not disprove it is the origin
- **Mail relay services**: Organizations using third-party mail services may not expose origin via MX records
- **DNS history accuracy**: Historical records may be outdated or inaccurate
- **Search engine lag**: Shodan and Censys indices can be weeks or months behind current state
- **Rate limiting**: API-based searches have rate limits; plan queries efficiently
- **False positives**: Multiple techniques may point to different IPs; cross-validate all findings
- **Responsible disclosure**: If WAF bypass is confirmed, report it as a finding without exploiting it
