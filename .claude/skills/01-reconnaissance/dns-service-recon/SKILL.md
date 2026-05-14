---
name: dns-service-recon
description: >
  DNS server version detection (version.bind), recursion testing, DNSSEC
  validation status, DNS amplification potential, DNS rebinding susceptibility,
  identifying authoritative vs recursive resolvers. Use when testing DNS server
  configurations or assessing DNS security posture.
---

# DNS Service Reconnaissance

## Purpose

Assess the security configuration and posture of DNS servers operated by or
serving the target organization. DNS is a foundational service whose
misconfiguration can enable cache poisoning, amplification attacks, zone
transfers, information disclosure, and DNS rebinding. Thorough DNS service
reconnaissance identifies these risks and informs both defensive recommendations
and potential attack vectors for the engagement.

## Prerequisites

- **Tools**: dig, nslookup, nmap, dnsrecon, fierce, dnsenum, dnsmap, massdns,
  ldns-utils, unbound-host, drill
- **Environment**: Linux with DNS utilities installed, Python 3.8+
- **Access**: Network connectivity to target DNS servers
- **Scope**: Written authorization covering DNS infrastructure testing

## Core Workflow

### Phase 1 - DNS Server Discovery and Identification

Identify all DNS servers serving the target domain and their roles.

```bash
# Enumerate authoritative nameservers
dig NS ${TARGET_DOMAIN} +short

# Get full NS delegation chain
dig NS ${TARGET_DOMAIN} +trace +nodnssec

# Identify SOA record (primary nameserver and admin contact)
dig SOA ${TARGET_DOMAIN} +short

# Resolve nameserver IP addresses
for ns in $(dig NS ${TARGET_DOMAIN} +short); do
  echo "${ns} -> $(dig A ${ns} +short)"
done

# Check for glue records
dig NS ${TARGET_DOMAIN} +additional +noall +answer +additional

# Identify DNS hosting provider from nameserver names
dig NS ${TARGET_DOMAIN} +short | while read ns; do
  echo "${ns}" | grep -oiE "(cloudflare|aws|azure|google|godaddy|route53|dnsimple|nsone|ultradns|akamai)"
done

# Discover additional DNS servers via port scanning
nmap -sU -sV -p 53 ${TARGET_NETWORK}/24 -oN dns-servers-scan.txt

# Check for DNS over HTTPS (DoH) endpoints
curl -s "https://dns.${TARGET_DOMAIN}/dns-query?name=${TARGET_DOMAIN}&type=A" \
  -H "Accept: application/dns-json" 2>/dev/null | jq .

# Check for DNS over TLS (DoT) support
echo | openssl s_client -connect ${DNS_SERVER}:853 2>/dev/null | head -10
```

### Phase 2 - DNS Server Version Detection

Fingerprint DNS server software and version for vulnerability mapping.

```bash
# BIND version detection via version.bind
dig @${DNS_SERVER} version.bind chaos txt +short

# Alternative version queries
dig @${DNS_SERVER} version.server chaos txt +short
dig @${DNS_SERVER} hostname.bind chaos txt +short
dig @${DNS_SERVER} id.server chaos txt +short

# Authors.bind query (sometimes reveals software)
dig @${DNS_SERVER} authors.bind chaos txt +short

# Nmap DNS version detection
nmap -sV -p 53 ${DNS_SERVER} -oN dns-version.txt

# Nmap DNS-specific scripts
nmap -sU -p 53 --script dns-nsid ${DNS_SERVER}
nmap -sU -p 53 --script dns-recursion ${DNS_SERVER}

# FPDNS: DNS server fingerprinting tool
fpdns -D ${DNS_SERVER} 2>/dev/null

# Fingerprint by response characteristics
# Different DNS servers have distinct response patterns
dig @${DNS_SERVER} . NS +norecurse +norec +noall +answer +comments 2>&1 | head -20

# Check for software-specific response headers
dig @${DNS_SERVER} ${TARGET_DOMAIN} A +nsid +subnet=0.0.0.0/0 2>&1 | grep -i "nsid\|subnet\|cookie"

# Test EDNS0 support and options
dig @${DNS_SERVER} ${TARGET_DOMAIN} A +edns=0 +noall +comments

# Test DNS cookie support (RFC 7873)
dig @${DNS_SERVER} ${TARGET_DOMAIN} A +cookie +noall +comments
```

### Phase 3 - Recursion and Open Resolver Testing

Determine if DNS servers allow recursive queries from unauthorized sources.

```bash
# Test for open recursion
dig @${DNS_SERVER} www.google.com A +recurse +short
# If it resolves external domains, recursion is open

# Test recursion available flag
dig @${DNS_SERVER} ${TARGET_DOMAIN} A +noall +comments | grep -i "recursion"

# Nmap recursion test
nmap -sU -p 53 --script dns-recursion ${DNS_SERVER}

# Test recursion from multiple source perspectives
# (From external network vs internal network)
dig @${DNS_SERVER} www.example.com A +recurse +time=3 +tries=1

# Check for rate limiting on recursive queries
for i in $(seq 1 100); do
  dig @${DNS_SERVER} test${i}.example.com A +recurse +short +time=1 +tries=1 2>/dev/null &
done
wait
echo "Rate limit test complete - check for REFUSED or SERVFAIL responses"

# Test for response rate limiting (RRL)
# Rapid identical queries should trigger RRL
for i in $(seq 1 50); do
  dig @${DNS_SERVER} ${TARGET_DOMAIN} A +short +time=1 +tries=1
done | sort | uniq -c

# Check if recursion is limited to specific source IPs
# From external: should be REFUSED
# From internal: should resolve
dig @${DNS_SERVER} www.google.com A +recurse +noall +comments 2>&1 | grep "REFUSED\|NOERROR"
```

### Phase 4 - DNS Amplification Assessment

Evaluate the potential for DNS amplification attacks using the target's servers.

```bash
# Test amplification factor with ANY query
dig @${DNS_SERVER} ${TARGET_DOMAIN} ANY +bufsize=4096 2>&1 | tail -5
# Compare response size to query size for amplification factor

# Test with DNSSEC-signed responses (larger amplification)
dig @${DNS_SERVER} dnssec-failed.org DNSKEY +bufsize=4096 +dnssec 2>&1 | tail -5

# Measure response sizes for different query types
for qtype in A AAAA MX NS TXT SOA ANY DNSKEY; do
  size=$(dig @${DNS_SERVER} ${TARGET_DOMAIN} ${qtype} +bufsize=4096 2>&1 | grep "MSG SIZE" | awk '{print $NF}')
  echo "${qtype}: ${size:-N/A} bytes"
done

# Check EDNS0 buffer size acceptance
dig @${DNS_SERVER} ${TARGET_DOMAIN} ANY +bufsize=4096 +noall +comments | grep "udp:"

# Test if server truncates large responses (good practice)
dig @${DNS_SERVER} ${TARGET_DOMAIN} ANY +bufsize=512 +noall +comments | grep "tc"

# Check for response rate limiting (send 20 rapid identical ANY queries)
# If fewer than 15 responses received, rate limiting is likely in effect
# Use a UDP socket to send raw DNS queries and count responses
for i in $(seq 1 20); do
  dig @${DNS_SERVER} ${TARGET_DOMAIN} ANY +short +time=1 +tries=1 2>/dev/null
done | wc -l
```

### Phase 5 - DNSSEC Validation Assessment

Evaluate DNSSEC implementation and configuration.

```bash
# Check if domain has DNSSEC records
dig @${DNS_SERVER} ${TARGET_DOMAIN} DNSKEY +short
dig @${DNS_SERVER} ${TARGET_DOMAIN} DS +short
dig @${DNS_SERVER} ${TARGET_DOMAIN} RRSIG +short

# Check DNSSEC chain of trust
dig @${DNS_SERVER} ${TARGET_DOMAIN} A +dnssec +multiline

# Validate DNSSEC with trace
dig @${DNS_SERVER} ${TARGET_DOMAIN} A +trace +dnssec +noadditional

# Test DNSSEC validation on the resolver
# If the server validates DNSSEC, known-bad domains should fail:
dig @${DNS_SERVER} dnssec-failed.org A +dnssec +short
# SERVFAIL = validation is enforced
# Answer returned = validation not enforced

# Check for NSEC vs NSEC3 (zone walking protection)
dig @${DNS_SERVER} nonexistent.${TARGET_DOMAIN} A +dnssec 2>&1 | grep -i "NSEC\|NSEC3"

# Attempt NSEC zone walking
ldns-walk @${DNS_SERVER} ${TARGET_DOMAIN} 2>/dev/null | head -50

# NSEC3 hash cracking (if NSEC3 is used)
# Extract NSEC3 parameters
dig @${DNS_SERVER} ${TARGET_DOMAIN} NSEC3PARAM +short

# Use nsec3walker or nsec3map for NSEC3 enumeration
# nsec3walker --zone ${TARGET_DOMAIN} --nameserver ${DNS_SERVER}

# Check DNSSEC algorithm strength
dig @${DNS_SERVER} ${TARGET_DOMAIN} DNSKEY +multiline | grep -i "algorithm"
# Algorithm 8 (RSA/SHA-256) or 13 (ECDSA P-256) are recommended
# Algorithm 5 (RSA/SHA-1) is deprecated
```

### Phase 6 - Zone Transfer and Information Disclosure

Test for unauthorized zone transfers and other DNS information leakage.

```bash
# Attempt zone transfer (AXFR)
dig @${DNS_SERVER} ${TARGET_DOMAIN} AXFR

# Attempt zone transfer via nslookup
nslookup -type=AXFR ${TARGET_DOMAIN} ${DNS_SERVER}

# Attempt incremental zone transfer (IXFR)
dig @${DNS_SERVER} ${TARGET_DOMAIN} IXFR=0

# dnsrecon zone transfer attempt
dnsrecon -d ${TARGET_DOMAIN} -a -n ${DNS_SERVER}

# fierce: DNS enumeration with zone transfer attempt
fierce --domain ${TARGET_DOMAIN} --dns-servers ${DNS_SERVER}

# dnsenum: comprehensive DNS enumeration
dnsenum --dnsserver ${DNS_SERVER} --enum ${TARGET_DOMAIN}

# Check for DNS information disclosure via TXT records
dig @${DNS_SERVER} ${TARGET_DOMAIN} TXT +short

# Enumerate common TXT records
for prefix in _dmarc _domainkey _spf _acme-challenge _amazonses _google; do
  result=$(dig @${DNS_SERVER} ${prefix}.${TARGET_DOMAIN} TXT +short 2>/dev/null)
  if [ -n "$result" ]; then
    echo "${prefix}.${TARGET_DOMAIN}: $result"
  fi
done

# Check for SRV records that reveal internal services
for srv in _sip._tcp _sips._tcp _xmpp-server._tcp _xmpp-client._tcp \
  _ldap._tcp _kerberos._tcp _kpasswd._tcp _gc._tcp _autodiscover._tcp; do
  result=$(dig @${DNS_SERVER} ${srv}.${TARGET_DOMAIN} SRV +short 2>/dev/null)
  if [ -n "$result" ]; then
    echo "${srv}.${TARGET_DOMAIN}: $result"
  fi
done

# Check for wildcard DNS records
dig @${DNS_SERVER} randomnonexistent12345.${TARGET_DOMAIN} A +short
```

### Phase 7 - DNS Rebinding and Cache Poisoning Assessment

Test for DNS rebinding susceptibility and cache poisoning resistance.

```bash
# Test DNS rebinding susceptibility
# Check if resolver enforces TTL minimums
dig @${DNS_SERVER} ${TARGET_DOMAIN} A +noall +answer | awk '{print "TTL:", $2}'

# Check if resolver accepts very low TTLs
# Set up a test domain with TTL=0 or TTL=1 and query through target resolver
dig @${DNS_SERVER} rebinding-test.example.com A +noall +answer

# Test cache poisoning resistance: source port randomization
# Multiple queries should use different source ports
tcpdump -i eth0 -nn "host ${DNS_SERVER} and port 53" -c 20 2>/dev/null | \
  awk '{print $3}' | grep -oP '\.\K[0-9]+$' | sort -u | wc -l
# More unique ports = better randomization

# Check for 0x20 encoding (mixed-case query name randomization)
# Send query and check if response preserves case
dig @${DNS_SERVER} WwW.${TARGET_DOMAIN} A +noall +answer

# Test TXID randomization: send queries with sequential TXIDs
# Check if responses echo the TXID or use server-generated random values
# Sequential/predictable TXIDs indicate cache poisoning vulnerability

# Test for cache snooping (non-recursive query to check cache)
dig @${DNS_SERVER} www.google.com A +norecurse +short
# If it returns a result, the record was in cache (cache snooping possible)

# Cache snooping for specific domains of interest
for domain in webmail.${TARGET_DOMAIN} vpn.${TARGET_DOMAIN} intranet.${TARGET_DOMAIN}; do
  result=$(dig @${DNS_SERVER} ${domain} A +norecurse +short 2>/dev/null)
  if [ -n "$result" ]; then
    echo "[+] Cached: ${domain} -> ${result}"
  fi
done
```

## Quick Reference

| Test Category         | Command                                        | Risk Indicator          |
|-----------------------|------------------------------------------------|-------------------------|
| Version disclosure    | `dig @ns version.bind chaos txt`               | Version string returned |
| Open recursion        | `dig @ns www.google.com A +recurse`            | External domain resolves|
| Zone transfer         | `dig @ns domain.com AXFR`                      | Full zone data returned |
| Amplification         | `dig @ns domain.com ANY +bufsize=4096`         | Large response ratio    |
| DNSSEC validation     | `dig @ns dnssec-failed.org A +dnssec`          | Non-SERVFAIL response   |
| Cache snooping        | `dig @ns target.com A +norecurse`              | Cached result returned  |
| NSEC zone walking     | `ldns-walk @ns domain.com`                     | Subdomains enumerated   |

| DNS Software    | Version Query Response        | Default Port |
|-----------------|-------------------------------|-------------|
| BIND (ISC)      | `"9.x.x"` via version.bind   | 53          |
| PowerDNS        | `"PowerDNS x.x.x"`           | 53          |
| Unbound         | Often suppressed              | 53          |
| Microsoft DNS   | Does not respond to CH TXT    | 53          |
| Knot DNS        | `"Knot DNS x.x.x"`           | 53          |
| dnsmasq         | `"dnsmasq-x.x"`              | 53          |

## Constraints

- Do not perform denial-of-service testing against production DNS servers
- Rate-limit all DNS queries to avoid degrading service for legitimate users
- Zone transfer attempts are noisy and will likely be logged; confirm authorization
- Do not use discovered DNS amplification vectors for actual amplification attacks
- NSEC zone walking may enumerate internal hostnames; handle data sensitively
- Cache poisoning testing must only target controlled domains, never production
- DNS rebinding tests require a controlled domain; do not test against third parties
- Report open resolvers and zone transfer vulnerabilities as high-priority findings
- Document all DNS servers tested and their roles for the client's asset inventory
