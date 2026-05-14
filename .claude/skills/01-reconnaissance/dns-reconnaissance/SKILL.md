---
name: dns-reconnaissance
description: DNS enumeration and reconnaissance techniques for mapping target infrastructure through DNS records, zone transfers, and name resolution. Use when performing DNS enumeration, attempting zone transfers, mapping target DNS infrastructure, or discovering hidden hosts through DNS records.
---

# DNS Reconnaissance

DNS enumeration reveals subdomains, mail servers, name servers, service records, and internal hostnames that expand the attack surface. This skill covers every major DNS reconnaissance technique from basic record lookups through advanced DNSSEC zone walking.

## Phase 1: DNS Record Enumeration

### Basic Record Queries with dig

```bash
# Core records
dig A target.com +short
dig AAAA target.com +short
dig MX target.com +short
dig NS target.com +short
dig TXT target.com +short
dig SOA target.com +short
dig CAA target.com +short
dig ANY target.com +noall +answer

# SPF (reveals authorized mail senders and IP ranges)
dig TXT target.com +short | grep "v=spf1"

# DMARC and DKIM
dig TXT _dmarc.target.com +short
dig TXT default._domainkey.target.com +short
dig TXT google._domainkey.target.com +short
dig TXT selector1._domainkey.target.com +short
dig TXT selector2._domainkey.target.com +short

# SRV records for service discovery
dig SRV _sip._tcp.target.com +short
dig SRV _xmpp-server._tcp.target.com +short
dig SRV _ldap._tcp.target.com +short
dig SRV _kerberos._tcp.target.com +short
dig SRV _autodiscover._tcp.target.com +short

# CNAME records (may reveal third-party services)
dig CNAME www.target.com +short
dig CNAME mail.target.com +short
dig CNAME autodiscover.target.com +short
```

### nslookup and host

```bash
# nslookup
nslookup -type=MX target.com
nslookup -type=NS target.com
nslookup target.com 8.8.8.8         # Query specific server

# host command
host -a target.com                    # All records
host -t MX target.com
host target.com 8.8.8.8             # Specific DNS server
```

### SPF Intelligence Extraction

SPF records list all IP ranges and third-party services authorized to send email.

```bash
dig TXT target.com +short | grep "v=spf1" | tr ' ' '\n'
# ip4:203.0.113.0/24      -> Company IP ranges
# include:_spf.google.com -> Google Workspace
# include:spf.protection.outlook.com -> Office 365
# include:sendgrid.net    -> SendGrid
# include:amazonses.com   -> AWS SES

# Recursively resolve includes
dig TXT _spf.google.com +short
dig TXT spf.protection.outlook.com +short
```

## Phase 2: Zone Transfer Attempts

A successful AXFR returns the entire DNS zone file. Most servers block this, but misconfigurations exist.

```bash
# Get all NS servers then attempt AXFR against each
dig NS target.com +short

dig AXFR target.com @ns1.target.com
dig AXFR target.com @ns2.target.com

# Using host command
host -l target.com ns1.target.com

# Script to test all NS servers
for ns in $(dig NS target.com +short); do
  echo "=== Testing zone transfer from $ns ==="
  dig AXFR target.com @"$ns" +noall +answer
done

# Incremental zone transfer
dig IXFR=0 target.com @ns1.target.com

# Automated tools
dnsrecon -d target.com -t axfr
dnsenum target.com
fierce --domain target.com
```

## Phase 3: DNS Brute-Forcing

### dnsenum and dnsrecon

```bash
# dnsenum with custom wordlist
dnsenum --dnsserver 8.8.8.8 -f /usr/share/wordlists/seclists/Discovery/DNS/subdomains-top1million-5000.txt \
  --threads 10 -o dnsenum_results.xml target.com

# dnsrecon standard + brute-force
dnsrecon -d target.com -t std
dnsrecon -d target.com -t brt \
  -D /usr/share/wordlists/seclists/Discovery/DNS/subdomains-top1million-20000.txt \
  --threads 20 --xml dnsrecon_brute.xml

# SRV record brute-force
dnsrecon -d target.com -t srv
```

### fierce and dnsmap

```bash
fierce --domain target.com \
  --subdomain-file /usr/share/wordlists/seclists/Discovery/DNS/subdomains-top1million-5000.txt
fierce --domain target.com --traverse 10

dnsmap target.com -w /usr/share/wordlists/seclists/Discovery/DNS/subdomains-top1million-5000.txt
dnsmap target.com -d 300    # Delay between requests (stealth)
```

### Gobuster DNS Mode

```bash
gobuster dns -d target.com -w /usr/share/wordlists/seclists/Discovery/DNS/subdomains-top1million-5000.txt -t 50
gobuster dns -d target.com -w /usr/share/wordlists/seclists/Discovery/DNS/subdomains-top1million-20000.txt \
  -t 50 --wildcard -i
```

### High-Speed Resolution (massdns / shuffledns)

```bash
massdns -r resolvers.txt -t A -o S -w massdns_results.txt subdomains_wordlist.txt
shuffledns -d target.com -w /usr/share/wordlists/seclists/Discovery/DNS/subdomains-top1million-5000.txt \
  -r resolvers.txt -o shuffledns_results.txt
```

## Phase 4: Reverse DNS Sweeping

Sweeping IP ranges reveals internal naming conventions and additional hosts.

```bash
# Single reverse lookup
dig -x 203.0.113.50 +short

# Sweep a /24 subnet
for ip in $(seq 1 254); do
  result=$(dig -x "203.0.113.$ip" +short 2>/dev/null)
  if [ -n "$result" ]; then
    echo "203.0.113.$ip -> $result"
  fi
done

# dnsrecon reverse sweep
dnsrecon -r 203.0.113.0/24 -n 8.8.8.8
dnsrecon -r 203.0.113.0/24 --xml reverse_dns.xml

# Nmap reverse DNS
nmap -sL 203.0.113.0/24 | grep "report for" | grep -v "not"
nmap -sL --dns-servers ns1.target.com 203.0.113.0/24
```

## Phase 5: DNS Cache Snooping

Non-recursive queries reveal which domains the target's resolver has cached, indicating which services the organization uses.

```bash
# Non-recursive query (RD flag unset) - cached = previously queried
dig @ns1.target.com www.competitor.com A +norecurse

# Check for specific services being used
for domain in "slack.com" "teams.microsoft.com" "zoom.us" "aws.amazon.com" \
  "console.cloud.google.com" "portal.azure.com" "github.com" "gitlab.com" \
  "jira.atlassian.com" "salesforce.com"; do
  result=$(dig @ns1.target.com "$domain" A +norecurse +short 2>/dev/null)
  if [ -n "$result" ]; then
    echo "[CACHED] $domain -> $result"
  else
    echo "[NOT CACHED] $domain"
  fi
done

# Automated cache snooping
dnsrecon -t snoop -n ns1.target.com \
  -D /usr/share/wordlists/seclists/Discovery/DNS/subdomains-top1million-5000.txt

nmap -sU -p 53 --script dns-cache-snoop.nse --script-args \
  'dns-cache-snoop.domains={www.google.com,slack.com,github.com}' ns1.target.com
```

## Phase 6: DNS over HTTPS/TLS Enumeration

Encrypted DNS endpoints can bypass traditional monitoring.

```bash
# Check for DoH endpoints on target infrastructure
curl -s "https://dns.target.com/dns-query?name=target.com&type=A" \
  -H "Accept: application/dns-json"

for path in "/dns-query" "/resolve" "/dns" "/query"; do
  response=$(curl -s -o /dev/null -w "%{http_code}" \
    "https://target.com${path}?name=example.com&type=A" \
    -H "Accept: application/dns-json" 2>/dev/null)
  echo "https://target.com${path} -> HTTP $response"
done

# Public DoH resolvers for enumeration
curl -s "https://dns.google/resolve?name=target.com&type=A"
curl -s "https://cloudflare-dns.com/dns-query?name=target.com&type=A" \
  -H "Accept: application/dns-json"

# DNS over TLS (port 853)
kdig -d @1.1.1.1 +tls-ca target.com A
nmap -sT -p 853 ns1.target.com

# Subdomain brute-force via DoH (bypasses DNS monitoring)
while read subdomain; do
  result=$(curl -s "https://dns.google/resolve?name=${subdomain}.target.com&type=A" | \
    jq -r '.Answer[]?.data // empty' 2>/dev/null)
  if [ -n "$result" ]; then
    echo "${subdomain}.target.com -> $result"
  fi
done < /usr/share/wordlists/seclists/Discovery/DNS/subdomains-top1million-5000.txt
```

## Phase 7: DNSSEC Analysis

NSEC/NSEC3 records used for authenticated denial of existence can be exploited to enumerate zone contents.

```bash
# Check if DNSSEC is enabled
dig DNSKEY target.com +short
dig target.com +dnssec +short

# NSEC zone walking
ldns-walk @ns1.target.com target.com
dnsrecon -d target.com -t zonewalk

# Nmap DNSSEC enumeration
nmap -sU -p 53 --script dns-nsec-enum --script-args dns-nsec-enum.domains=target.com ns1.target.com
nmap -sU -p 53 --script dns-nsec3-enum --script-args dns-nsec3-enum.domains=target.com ns1.target.com

# NSEC3 hash cracking
dig NSEC3PARAM target.com +short
# Output: 1 0 10 AABBCCDD (algorithm, flags, iterations, salt)
# Collect NSEC3 hashes from AUTHORITY section of failed lookups
dig nonexistent.target.com @ns1.target.com +dnssec

# Crack with hashcat (mode 8300)
hashcat -m 8300 nsec3_hashes.txt wordlist.txt
```

## Quick Reference

### Common dig Commands

| Command | Purpose |
|---------|---------|
| `dig A target.com +short` | Get IPv4 address |
| `dig AAAA target.com +short` | Get IPv6 address |
| `dig MX target.com +short` | Get mail servers |
| `dig NS target.com +short` | Get name servers |
| `dig TXT target.com +short` | Get TXT records |
| `dig SOA target.com +short` | Get SOA record |
| `dig AXFR target.com @ns1.target.com` | Attempt zone transfer |
| `dig -x 203.0.113.50 +short` | Reverse DNS lookup |
| `dig @ns1.target.com target.com +norecurse` | Cache snooping |
| `dig DNSKEY target.com +short` | Check DNSSEC |

### dnsrecon Modes

| Flag | Mode | Purpose |
|------|------|---------|
| `-t std` | Standard | SOA, NS, A, AAAA, MX, TXT records |
| `-t axfr` | Zone Transfer | Attempt AXFR on all NS servers |
| `-t brt` | Brute-Force | Subdomain brute-force with wordlist |
| `-t srv` | SRV Records | Enumerate SRV records |
| `-t rvl` | Reverse Lookup | Reverse DNS on IP range |
| `-t snoop` | Cache Snooping | Check resolver cache |
| `-t zonewalk` | Zone Walk | DNSSEC NSEC/NSEC3 walking |

### DNS Record Types

| Type | Purpose | Pentest Value |
|------|---------|---------------|
| A / AAAA | IPv4/IPv6 address | Target IP identification |
| MX | Mail servers | Email infrastructure mapping |
| NS | Name servers | Zone transfer targets |
| TXT | Arbitrary text | SPF ranges, verification tokens |
| SOA | Zone authority | Admin email, serial numbers |
| SRV | Service location | Internal service discovery |
| CNAME | Alias | Third-party services, subdomain takeover |
| CAA | CA Authorization | Allowed certificate authorities |
| PTR | Reverse DNS | Hostname discovery from IPs |
| NSEC/NSEC3 | DNSSEC denial | Zone enumeration via walking |

## Recommended Tools

| Tool | Purpose | Install |
|------|---------|---------|
| **dnsx** | Multi-purpose DNS toolkit | `go install github.com/projectdiscovery/dnsx/cmd/dnsx@latest` |
| **massdns** | Bulk DNS resolver | `apt install massdns` |
| **hakrevdns** | Reverse DNS lookups | `go install github.com/hakluke/hakrevdns@latest` |
| **shuffledns** | massdns wrapper with wildcard filtering | `go install github.com/projectdiscovery/shuffledns/cmd/shuffledns@latest` |

> See `/skills/00-tools-reference/SKILL.md` for full tool documentation.

### Recommended Wordlists

| Wordlist | Size | Path |
|----------|------|------|
| subdomains-top1million-5000.txt | Quick scan | SecLists/Discovery/DNS/ |
| subdomains-top1million-20000.txt | Standard | SecLists/Discovery/DNS/ |
| subdomains-top1million-110000.txt | Thorough | SecLists/Discovery/DNS/ |
| dns-Jhaddix.txt | Comprehensive | SecLists/Discovery/DNS/ |
| fierce-hostlist.txt | Lightweight | SecLists/Discovery/DNS/ |
