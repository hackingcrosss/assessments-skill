---
name: mail-gateway-recon
description: >
  Email gateway fingerprinting, SPF record analysis, DKIM key discovery, DMARC
  policy checking, MX record analysis, email security posture assessment,
  Proofpoint/Mimecast/Barracuda detection. Use when assessing email security
  infrastructure or analyzing mail gateway configuration.
---

# Mail Gateway Reconnaissance

## Purpose

Enumerate and fingerprint email security infrastructure for a target organization.
Email gateways, SPF/DKIM/DMARC configurations, and mail routing reveal organizational
structure, third-party vendor relationships, and potential attack vectors for phishing,
spoofing, and business email compromise (BEC) campaigns.

## Prerequisites

- **Tools**: dig, nslookup, nmap, swaks, smtp-user-enum, curl, openssl, python3
- **Wordlists**: Common username lists for SMTP enumeration
- **Access**: Network connectivity, DNS resolution capability
- **Scope**: Written authorization covering email infrastructure assessment

## Core Workflow

### Phase 1 - MX Record Enumeration and Analysis

Discover and analyze mail exchange records to map email routing infrastructure.

```bash
# Query MX records
dig MX ${TARGET_DOMAIN} +short | sort -n

# Detailed MX lookup with TTL and authority
dig MX ${TARGET_DOMAIN} +noall +answer +authority

# Reverse DNS on MX server IPs
for mx in $(dig MX ${TARGET_DOMAIN} +short | awk '{print $2}'); do
  ip=$(dig A "$mx" +short)
  echo "$mx -> $ip -> $(dig -x $ip +short)"
done

# Check for backup/secondary MX servers
dig MX ${TARGET_DOMAIN} +short | awk '{print $1, $2}' | sort -n

# ASN lookup for MX server IPs to identify hosting providers
for mx in $(dig MX ${TARGET_DOMAIN} +short | awk '{print $2}'); do
  ip=$(dig A "$mx" +short | head -1)
  whois -h whois.cymru.com " -v $ip" 2>/dev/null
done

# Check for wildcard MX records
dig MX "nonexistent-subdomain.${TARGET_DOMAIN}" +short
```

### Phase 2 - SPF Record Analysis

Analyze Sender Policy Framework records to identify authorized sending infrastructure.

```bash
# Retrieve SPF record
dig TXT ${TARGET_DOMAIN} +short | grep -i "v=spf1"

# Parse SPF mechanisms and identify all authorized senders
dig TXT ${TARGET_DOMAIN} +short | grep "v=spf1" | tr ' ' '\n'

# Recursively resolve SPF includes
resolve_spf() {
  local domain=$1
  echo "=== SPF for $domain ==="
  spf=$(dig TXT "$domain" +short | grep "v=spf1" | tr -d '"')
  echo "$spf"
  for inc in $(echo "$spf" | grep -oP 'include:\K[^ ]+'); do
    resolve_spf "$inc"
  done
}
resolve_spf "${TARGET_DOMAIN}"

# Count total IP addresses authorized by SPF (check for exceeding 10 DNS lookup limit)
# Each include, a, mx, exists, redirect counts as a lookup
echo "$spf" | grep -oP '(include|a|mx|exists|redirect)' | wc -l

# Check for overly permissive SPF (~all vs -all vs ?all)
dig TXT ${TARGET_DOMAIN} +short | grep "v=spf1" | grep -oP '[~?+-]all'

# Identify third-party email services from SPF includes
dig TXT ${TARGET_DOMAIN} +short | grep "v=spf1" | \
  grep -oE 'include:[^ "]+' | sed 's/include://'
```

### Phase 3 - DKIM Key Discovery

Discover and analyze DomainKeys Identified Mail selectors and public keys.

```bash
# Common DKIM selector names to check
SELECTORS="default selector1 selector2 google dkim s1 s2 k1 k2 k3 mail \
  email smtp proofpoint pp mimecast everlytickey1 mandrill ses-smtp-prod"

# Enumerate DKIM selectors
for sel in $SELECTORS; do
  result=$(dig TXT "${sel}._domainkey.${TARGET_DOMAIN}" +short 2>/dev/null)
  if [ -n "$result" ]; then
    echo "[+] Selector found: ${sel}"
    echo "    $result"
  fi
done

# Check for DKIM key strength (RSA key length)
dig TXT "selector1._domainkey.${TARGET_DOMAIN}" +short | \
  grep -oP 'p=\K[^"]+' | base64 -d 2>/dev/null | openssl rsa -pubin -inform DER -text -noout 2>/dev/null

# Google Workspace DKIM selector check
dig TXT "google._domainkey.${TARGET_DOMAIN}" +short

# Microsoft 365 DKIM selector check
dig TXT "selector1._domainkey.${TARGET_DOMAIN}" +short
dig TXT "selector2._domainkey.${TARGET_DOMAIN}" +short

# Proofpoint DKIM selector check
dig TXT "proofpoint._domainkey.${TARGET_DOMAIN}" +short
dig TXT "pp._domainkey.${TARGET_DOMAIN}" +short

# Check for DKIM key rotation (multiple active selectors)
for i in $(seq 1 5); do
  dig TXT "s${i}._domainkey.${TARGET_DOMAIN}" +short 2>/dev/null | grep -q "v=DKIM1" && \
    echo "[+] Active selector: s${i}"
done
```

### Phase 4 - DMARC Policy Analysis

Evaluate Domain-based Message Authentication, Reporting and Conformance policies.

```bash
# Retrieve DMARC record
dig TXT "_dmarc.${TARGET_DOMAIN}" +short

# Parse DMARC policy components
dig TXT "_dmarc.${TARGET_DOMAIN}" +short | tr ';' '\n' | sed 's/^ //'

# Check DMARC policy strictness
dig TXT "_dmarc.${TARGET_DOMAIN}" +short | grep -oP 'p=\K[^;]+'

# Check subdomain policy
dig TXT "_dmarc.${TARGET_DOMAIN}" +short | grep -oP 'sp=\K[^;]+'

# Identify DMARC report recipients (reveals security vendors)
dig TXT "_dmarc.${TARGET_DOMAIN}" +short | grep -oP 'rua=\K[^;]+'
dig TXT "_dmarc.${TARGET_DOMAIN}" +short | grep -oP 'ruf=\K[^;]+'

# Check DMARC percentage enforcement
dig TXT "_dmarc.${TARGET_DOMAIN}" +short | grep -oP 'pct=\K[^;]+'

# Verify DMARC alignment mode
dig TXT "_dmarc.${TARGET_DOMAIN}" +short | grep -oP 'adkim=\K[^;]+'
dig TXT "_dmarc.${TARGET_DOMAIN}" +short | grep -oP 'aspf=\K[^;]+'

# Check for DMARC on subdomains
for sub in mail smtp webmail autodiscover; do
  dig TXT "_dmarc.${sub}.${TARGET_DOMAIN}" +short 2>/dev/null | grep -q "v=DMARC1" && \
    echo "[+] Subdomain DMARC: ${sub}.${TARGET_DOMAIN}"
done
```

### Phase 5 - Email Gateway Fingerprinting

Identify specific email security products and vendors protecting the target.

```bash
# SMTP banner grabbing
echo "QUIT" | nmap -sV -p 25,465,587 --script smtp-commands ${MX_SERVER}

# Detailed SMTP banner grab with openssl for TLS
openssl s_client -connect ${MX_SERVER}:465 -quiet 2>/dev/null </dev/null | head -5
openssl s_client -starttls smtp -connect ${MX_SERVER}:587 -quiet 2>/dev/null </dev/null | head -5

# Fingerprint via SMTP EHLO response
swaks --to test@${TARGET_DOMAIN} --from test@test.com --server ${MX_SERVER} \
  --ehlo test.com --quit-after EHLO 2>&1

# Identify Proofpoint from MX records and headers
dig MX ${TARGET_DOMAIN} +short | grep -i "pphosted\|proofpoint"
dig TXT ${TARGET_DOMAIN} +short | grep -i "proofpoint\|pphosted"

# Identify Mimecast
dig MX ${TARGET_DOMAIN} +short | grep -i "mimecast"
dig TXT ${TARGET_DOMAIN} +short | grep -i "mimecast"

# Identify Barracuda
dig MX ${TARGET_DOMAIN} +short | grep -i "barracuda\|ess\.barracuda"

# Identify Microsoft Defender / Exchange Online Protection
dig MX ${TARGET_DOMAIN} +short | grep -i "mail\.protection\.outlook"

# Identify Google Workspace
dig MX ${TARGET_DOMAIN} +short | grep -i "google\|googlemail"

# Check for Cisco Email Security (IronPort)
dig MX ${TARGET_DOMAIN} +short | grep -i "iphmx\|ironport"

# TLS certificate analysis for gateway identification
echo | openssl s_client -connect ${MX_SERVER}:25 -starttls smtp 2>/dev/null | \
  openssl x509 -noout -subject -issuer 2>/dev/null
```

### Phase 6 - SMTP Service Enumeration

Enumerate SMTP services for misconfigurations and information disclosure.

```bash
# SMTP user enumeration via VRFY
smtp-user-enum -M VRFY -U /usr/share/seclists/Usernames/Names/names.txt \
  -t ${MX_SERVER} -p 25

# SMTP user enumeration via RCPT TO
smtp-user-enum -M RCPT -U usernames.txt -D ${TARGET_DOMAIN} \
  -t ${MX_SERVER} -p 25

# SMTP user enumeration via EXPN
smtp-user-enum -M EXPN -U usernames.txt -t ${MX_SERVER} -p 25

# Check for open relay
swaks --to user@example.com --from attacker@evil.com --server ${MX_SERVER} \
  --ehlo evil.com --body "Open relay test" --quit-after DATA

# Test STARTTLS support
openssl s_client -starttls smtp -connect ${MX_SERVER}:25 2>&1 | \
  grep -E "Protocol|Cipher|Server certificate"

# Nmap SMTP scripts
nmap -p 25,465,587 --script smtp-commands,smtp-enum-users,smtp-open-relay,smtp-ntlm-info \
  ${MX_SERVER} -oN smtp-scan.txt

# Check for SMTP NTLM authentication (reveals internal domain name)
nmap -p 587 --script smtp-ntlm-info ${MX_SERVER}
```

### Phase 7 - Autodiscover and Email Configuration Endpoints

Discover email configuration endpoints that reveal infrastructure details.

```bash
# Microsoft Autodiscover endpoints
curl -sk "https://autodiscover.${TARGET_DOMAIN}/autodiscover/autodiscover.xml" \
  -H "Content-Type: text/xml" -o autodiscover-response.xml

# Check for Autodiscover redirect
curl -skI "https://autodiscover.${TARGET_DOMAIN}/autodiscover/autodiscover.xml"

# Exchange ActiveSync detection
curl -sk -o /dev/null -w "%{http_code}" "https://mail.${TARGET_DOMAIN}/Microsoft-Server-ActiveSync"

# Outlook Web Access / OWA detection
curl -sk -o /dev/null -w "%{http_code}" "https://mail.${TARGET_DOMAIN}/owa/"
curl -sk -o /dev/null -w "%{http_code}" "https://webmail.${TARGET_DOMAIN}/owa/"

# Exchange Web Services
curl -sk -o /dev/null -w "%{http_code}" "https://mail.${TARGET_DOMAIN}/EWS/Exchange.asmx"

# Mozilla autoconfig
curl -sk "https://autoconfig.${TARGET_DOMAIN}/mail/config-v1.1.xml"

# DNS SRV records for email services
dig SRV _autodiscover._tcp.${TARGET_DOMAIN} +short
dig SRV _submission._tcp.${TARGET_DOMAIN} +short
dig SRV _imap._tcp.${TARGET_DOMAIN} +short
dig SRV _imaps._tcp.${TARGET_DOMAIN} +short
```

## Quick Reference

| Record Type     | DNS Query                              | Purpose                    |
|-----------------|----------------------------------------|----------------------------|
| MX              | `dig MX domain.com`                    | Mail server routing        |
| SPF             | `dig TXT domain.com`                   | Authorized sender IPs      |
| DKIM            | `dig TXT sel._domainkey.domain.com`    | Email signing keys         |
| DMARC           | `dig TXT _dmarc.domain.com`            | Authentication policy      |
| Autodiscover    | `dig SRV _autodiscover._tcp.domain.com`| Email client config        |

| Gateway Vendor     | MX Pattern                        | SPF Include Pattern         |
|--------------------|-----------------------------------|-----------------------------|
| Proofpoint         | `*.pphosted.com`                  | `spf.protection.outlook.com`|
| Mimecast           | `*.mimecast.com`                  | `_netblocks.mimecast.com`   |
| Barracuda          | `*.ess.barracudanetworks.com`     | `spf.barracudanetworks.com` |
| Microsoft 365      | `*.mail.protection.outlook.com`   | `spf.protection.outlook.com`|
| Google Workspace   | `*.google.com`, `*.googlemail.com`| `_spf.google.com`           |
| Cisco IronPort     | `*.iphmx.com`                     | N/A                         |

## Constraints

- Never send actual phishing or spoofed emails without explicit authorization
- Limit SMTP enumeration rate to avoid triggering blocks or alerting SOC teams
- Do not exploit open relays for unauthorized email delivery
- SMTP VRFY/EXPN enumeration may be logged; confirm scope includes this activity
- Respect email infrastructure availability; avoid load-generating tests on production MX
- Report SPF/DKIM/DMARC weaknesses as informational findings with remediation guidance
- Document all email gateway vendors discovered for the client's asset inventory
