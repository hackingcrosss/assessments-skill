---
name: dns-record-enumeration
description: >
  Perform comprehensive DNS record type enumeration including A, AAAA, CNAME, MX, NS, TXT,
  SRV, SOA, PTR, NAPTR, and CAA records, SPF/DKIM/DMARC record analysis, DNS wildcard
  detection, and DNSSEC status checking. Use when performing comprehensive DNS record
  enumeration.
---

# DNS Record Enumeration

## Purpose

Systematically enumerate all DNS record types for a target domain to map infrastructure,
discover services, identify misconfigurations, and gather intelligence. DNS records reveal
mail servers, nameservers, service locations, verification tokens, security policies, and
often expose internal hostnames and IP addresses not intended to be public.

## Prerequisites

- **Tools**: dig, nslookup, host, dnsrecon, dnsenum, fierce, whois, dnsutils
- **Access**: Network connectivity to DNS resolvers and target authoritative nameservers
- **Scope**: Written authorization to enumerate DNS records for target domains
- **Configuration**: Multiple DNS resolvers configured for cross-validation

## Core Workflow

### Phase 1 - Nameserver and SOA Discovery

1. Identify authoritative nameservers:
   ```bash
   dig NS TARGET_DOMAIN +short
   dig NS TARGET_DOMAIN @8.8.8.8 +short
   ```

2. Retrieve SOA (Start of Authority) record:
   ```bash
   dig SOA TARGET_DOMAIN +short
   dig SOA TARGET_DOMAIN +noall +answer
   ```

3. Analyze SOA fields:
   ```bash
   dig SOA TARGET_DOMAIN +short | awk '{print "Primary NS: "$1"\nAdmin: "$2"\nSerial: "$3"\nRefresh: "$4"\nRetry: "$5"\nExpire: "$6"\nMin TTL: "$7}'
   ```

4. Check for NS delegation issues:
   ```bash
   # Query each NS to verify consistent responses
   for ns in $(dig NS TARGET_DOMAIN +short); do
     echo "=== $ns ==="
     dig A TARGET_DOMAIN @"$ns" +short
   done
   ```

5. Check for lame delegation:
   ```bash
   for ns in $(dig NS TARGET_DOMAIN +short); do
     echo "=== Testing $ns ==="
     dig SOA TARGET_DOMAIN @"$ns" +short 2>&1
   done
   ```

6. Identify DNS hosting provider:
   ```bash
   dig NS TARGET_DOMAIN +short | grep -iE "awsdns|cloudflare|azure-dns|google|route53|dnsmadeeasy|dnsimple|ns1\.|ultradns|godaddy"
   ```

### Phase 2 - Standard Record Enumeration

1. A records (IPv4):
   ```bash
   dig A TARGET_DOMAIN +short
   dig A www.TARGET_DOMAIN +short
   ```

2. AAAA records (IPv6):
   ```bash
   dig AAAA TARGET_DOMAIN +short
   dig AAAA www.TARGET_DOMAIN +short
   ```

3. CNAME records:
   ```bash
   dig CNAME www.TARGET_DOMAIN +short
   dig CNAME TARGET_DOMAIN +short
   # Check for dangling CNAMEs
   for sub in www mail ftp vpn dev staging test api; do
     cname=$(dig CNAME "$sub.TARGET_DOMAIN" +short)
     [ -n "$cname" ] && echo "$sub.TARGET_DOMAIN -> $cname"
   done
   ```

4. MX records:
   ```bash
   dig MX TARGET_DOMAIN +short
   ```

5. TXT records:
   ```bash
   dig TXT TARGET_DOMAIN +short
   dig TXT TARGET_DOMAIN @8.8.8.8 +short
   ```

6. SRV records for common services:
   ```bash
   for srv in _sip._tcp _sip._udp _sips._tcp _xmpp-server._tcp _xmpp-client._tcp \
     _ldap._tcp _kerberos._tcp _kpasswd._tcp _gc._tcp _autodiscover._tcp \
     _h323cs._tcp _h323ls._udp _imap._tcp _imaps._tcp _submission._tcp \
     _caldav._tcp _carddav._tcp; do
     result=$(dig SRV "$srv.TARGET_DOMAIN" +short)
     [ -n "$result" ] && echo "$srv.TARGET_DOMAIN: $result"
   done
   ```

7. Microsoft-specific SRV records:
   ```bash
   for srv in _sipfederationtls._tcp _sip._tls _sipinternaltls._tcp \
     _msradc._tcp _vlmcs._tcp; do
     result=$(dig SRV "$srv.TARGET_DOMAIN" +short)
     [ -n "$result" ] && echo "$srv.TARGET_DOMAIN: $result"
   done
   ```

### Phase 3 - PTR and Reverse DNS Enumeration

1. PTR lookup for known IPs:
   ```bash
   dig -x TARGET_IP +short
   ```

2. Reverse DNS sweep of a subnet:
   ```bash
   for i in $(seq 1 254); do
     ptr=$(dig -x "TARGET_SUBNET.$i" +short 2>/dev/null)
     [ -n "$ptr" ] && echo "TARGET_SUBNET.$i -> $ptr"
   done
   ```

3. Nmap reverse DNS scan:
   ```bash
   nmap -sL TARGET_SUBNET/24 | grep "(" | awk '{print $5" "$6}'
   ```

4. NAPTR records (used for SIP, ENUM):
   ```bash
   dig NAPTR TARGET_DOMAIN +short
   ```

### Phase 4 - CAA Record Analysis

1. Retrieve CAA records:
   ```bash
   dig CAA TARGET_DOMAIN +short
   dig CAA TARGET_DOMAIN @8.8.8.8 +short
   ```

2. Analyze CAA policy:
   ```bash
   dig CAA TARGET_DOMAIN +short | while read flags tag value; do
     echo "Flags: $flags | Tag: $tag | Value: $value"
   done
   ```

3. Check for missing CAA records:
   ```bash
   result=$(dig CAA TARGET_DOMAIN +short)
   [ -z "$result" ] && echo "WARNING: No CAA records - any CA can issue certificates"
   ```

4. Check CAA on parent domain:
   ```bash
   # CAA records are inherited from parent if not set
   parent=$(echo TARGET_DOMAIN | awk -F. '{for(i=2;i<=NF;i++) printf "%s%s",$i,(i<NF?".":""); print ""}')
   dig CAA "$parent" +short
   ```

### Phase 5 - SPF/DKIM/DMARC Analysis

1. Comprehensive SPF analysis:
   ```bash
   dig TXT TARGET_DOMAIN +short | grep "v=spf1"
   # Recursive include resolution
   spf_resolve() {
     local domain=$1
     echo "=== SPF for $domain ==="
     dig TXT "$domain" +short | grep "v=spf1"
     for inc in $(dig TXT "$domain" +short | grep "v=spf1" | grep -oP 'include:\K[^\s"]+'); do
       spf_resolve "$inc"
     done
   }
   spf_resolve TARGET_DOMAIN
   ```

2. DKIM selector discovery:
   ```bash
   for sel in default google selector1 selector2 k1 k2 s1 s2 dkim mail smtp; do
     result=$(dig TXT "${sel}._domainkey.TARGET_DOMAIN" +short 2>/dev/null)
     [ -n "$result" ] && echo "Selector '$sel': $result"
   done
   ```

3. DMARC record analysis:
   ```bash
   dig TXT _dmarc.TARGET_DOMAIN +short
   ```

4. Check for BIMI record:
   ```bash
   dig TXT default._bimi.TARGET_DOMAIN +short
   ```

5. Check for MTA-STS:
   ```bash
   dig TXT _mta-sts.TARGET_DOMAIN +short
   curl -s "https://mta-sts.TARGET_DOMAIN/.well-known/mta-sts.txt"
   ```

6. Check for SMTP TLS reporting:
   ```bash
   dig TXT _smtp._tls.TARGET_DOMAIN +short
   ```

### Phase 6 - Wildcard Detection and DNSSEC Checking

1. Detect DNS wildcards:
   ```bash
   random_sub="xyzrandomtest$(date +%s)"
   wild_result=$(dig A "$random_sub.TARGET_DOMAIN" +short)
   if [ -n "$wild_result" ]; then
     echo "WILDCARD DETECTED: $random_sub.TARGET_DOMAIN -> $wild_result"
   else
     echo "No wildcard DNS configured"
   fi
   ```

2. Test wildcard across record types:
   ```bash
   random_sub="testnonexist$(date +%s)"
   for rtype in A AAAA CNAME MX; do
     result=$(dig "$rtype" "$random_sub.TARGET_DOMAIN" +short)
     [ -n "$result" ] && echo "Wildcard $rtype: $result"
   done
   ```

3. Check DNSSEC status:
   ```bash
   dig DNSKEY TARGET_DOMAIN +short
   dig DS TARGET_DOMAIN +short
   dig TARGET_DOMAIN +dnssec +short
   ```

4. Validate DNSSEC chain:
   ```bash
   dig TARGET_DOMAIN +dnssec +multi
   # Check AD flag (Authenticated Data)
   dig TARGET_DOMAIN +dnssec | grep "flags:" | grep -q "ad" && echo "DNSSEC validated" || echo "DNSSEC not validated"
   ```

5. Check NSEC/NSEC3 records (zone walking potential):
   ```bash
   dig NSEC TARGET_DOMAIN +short
   dig NSEC3PARAM TARGET_DOMAIN +short
   ```

6. NSEC zone walking (if NSEC used instead of NSEC3):
   ```bash
   ldns-walk TARGET_DOMAIN 2>/dev/null
   # Or with dnsrecon
   dnsrecon -d TARGET_DOMAIN -t zonewalk
   ```

### Phase 7 - Automated Comprehensive Enumeration

1. DNSRecon full enumeration:
   ```bash
   dnsrecon -d TARGET_DOMAIN -t std
   dnsrecon -d TARGET_DOMAIN -t brt -D /usr/share/wordlists/dnsrecon/subdomains-top1million-5000.txt
   dnsrecon -d TARGET_DOMAIN -t axfr
   dnsrecon -d TARGET_DOMAIN -t rvl -r TARGET_SUBNET/24
   ```

2. DNSEnum enumeration:
   ```bash
   dnsenum TARGET_DOMAIN --noreverse
   dnsenum TARGET_DOMAIN --enum
   ```

3. Fierce domain scan:
   ```bash
   fierce --domain TARGET_DOMAIN
   fierce --domain TARGET_DOMAIN --subdomains /path/to/wordlist.txt
   ```

4. Attempt zone transfer:
   ```bash
   for ns in $(dig NS TARGET_DOMAIN +short); do
     echo "=== Zone transfer attempt: $ns ==="
     dig AXFR TARGET_DOMAIN @"$ns" 2>&1 | head -50
   done
   ```

5. Check for zone transfer on specific NS:
   ```bash
   dig AXFR TARGET_DOMAIN @NS_SERVER
   host -l TARGET_DOMAIN NS_SERVER
   ```

6. Consolidated record dump:
   ```bash
   echo "=== Full DNS Record Enumeration for TARGET_DOMAIN ==="
   for rtype in A AAAA CNAME MX NS TXT SRV SOA PTR CAA NAPTR HINFO LOC; do
     result=$(dig "$rtype" TARGET_DOMAIN +short 2>/dev/null)
     [ -n "$result" ] && echo -e "\n[$rtype]\n$result"
   done
   ```

## Quick Reference

| Test                        | Command                                                     |
|-----------------------------|-------------------------------------------------------------|
| All record types            | `dig ANY TARGET_DOMAIN` (often restricted)                   |
| A record                    | `dig A TARGET_DOMAIN +short`                                 |
| MX records                  | `dig MX TARGET_DOMAIN +short`                                |
| NS records                  | `dig NS TARGET_DOMAIN +short`                                |
| TXT records                 | `dig TXT TARGET_DOMAIN +short`                               |
| SRV records                 | `dig SRV _sip._tcp.TARGET_DOMAIN +short`                     |
| SOA record                  | `dig SOA TARGET_DOMAIN +short`                               |
| CAA records                 | `dig CAA TARGET_DOMAIN +short`                               |
| Reverse DNS                 | `dig -x IP_ADDRESS +short`                                   |
| Zone transfer               | `dig AXFR TARGET_DOMAIN @NS_SERVER`                          |
| Wildcard check              | `dig A randomstring.TARGET_DOMAIN +short`                    |
| DNSSEC check                | `dig TARGET_DOMAIN +dnssec`                                  |

## Constraints

- Only enumerate DNS records for domains within the engagement scope
- Zone transfer attempts may trigger alerts; coordinate with the client
- Do not modify DNS records or configurations
- Rate-limit DNS queries to avoid being blocked by resolvers or triggering DDoS protections
- Treat discovered internal hostnames and IP addresses as sensitive information
- Do not use discovered infrastructure for testing unless it is explicitly in scope
- Document all DNS enumeration queries with timestamps
- Cross-validate findings using multiple DNS resolvers to avoid poisoned cache results
- NSEC zone walking may enumerate the entire zone; confirm this is authorized
- Handle verification tokens found in TXT records (Google, Microsoft, etc.) as sensitive data
