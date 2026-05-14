---
name: tls-ssl-testing
description: Comprehensive TLS/SSL configuration assessment covering protocol versions, cipher suites, certificate validation, known vulnerabilities, and transport security headers. Aligned with OWASP WSTG-CRYP-01. Use when assessing TLS/SSL configurations, cipher suites, certificate validation, or transport security headers.
---

# TLS/SSL Configuration Testing

## Purpose

Identify weaknesses in a target's TLS/SSL implementation that could allow
eavesdropping, man-in-the-middle attacks, or protocol downgrade attacks.
This skill covers every layer of transport security: protocol negotiation,
cipher selection, certificate trust chain, known cryptographic
vulnerabilities, and HTTP-level security headers such as HSTS.

All commands are intended for use during **authorized** penetration tests
only. Obtain written permission before scanning any target.

## Prerequisites

| Requirement | Notes |
|---|---|
| **testssl.sh** >= 3.2 | `git clone --depth 1 https://github.com/drwetter/testssl.sh.git` |
| **sslyze** >= 6.0 | `pip install sslyze` |
| **sslscan** >= 2.1 | `apt install sslscan` or build from source |
| **nmap** >= 7.90 | `apt install nmap` |
| **openssl** >= 3.0 | System package; needed for manual probes |
| **curl** >= 7.80 | For header and HSTS checks |
| **crt.sh access** | Certificate Transparency log queries (HTTPS) |
| Network access | Direct TCP to target ports 443, 8443, etc. |

## Core Workflow

### Phase 1 -- Comprehensive Scan with testssl.sh

testssl.sh is the single most thorough CLI tool for TLS assessment.

```bash
# Full scan -- protocols, ciphers, vulns, headers, server defaults
testssl.sh --protocols --ciphers --vulnerabilities --headers \
  --server-defaults --sneaky --ip one \
  --logfile testssl_output.log \
  --jsonfile testssl_output.json \
  https://TARGET:443

# Scan a non-standard port
testssl.sh --full https://TARGET:8443

# Scan with certificate chain output
testssl.sh --server-defaults --certtext https://TARGET:443

# Check only for specific vulnerabilities
testssl.sh --heartbleed --ccs-injection --ticketbleed --robot \
  --crime --breach --poodle --sweet32 --freak --drown --logjam \
  https://TARGET:443

# Parallel scan of multiple hosts (file: one host:port per line)
testssl.sh --parallel --file targets.txt --jsonfile bulk_results.json

# Mass scan with severity filtering
testssl.sh --severity HIGH --severity CRITICAL --jsonfile high_findings.json \
  https://TARGET:443

# Check cipher order (server vs client preference)
testssl.sh --server-preference https://TARGET:443

# Show only deprecated protocols
testssl.sh --protocols https://TARGET:443 | grep -iE "SSLv|TLS 1\.0|TLS 1\.1"
```

### Phase 2 -- sslyze Scanning

sslyze provides Python-scriptable output and is strong on certificate analysis.

```bash
# Full scan with all plugins
sslyze --regular TARGET:443

# JSON output for automation
sslyze --json_out sslyze_results.json TARGET:443

# Certificate info only
sslyze --certinfo TARGET:443

# Check for deprecated TLS (1.0, 1.1) and SSL (2.0, 3.0)
sslyze --sslv2 --sslv3 --tlsv1 --tlsv1_1 TARGET:443

# Enumerate accepted cipher suites for TLS 1.2
sslyze --tlsv1_2 TARGET:443

# Enumerate TLS 1.3 cipher suites
sslyze --tlsv1_3 TARGET:443

# Check for TLS compression (CRIME)
sslyze --compression TARGET:443

# Check TLS fallback SCSV support
sslyze --fallback TARGET:443

# Check session renegotiation
sslyze --reneg TARGET:443

# Heartbleed check
sslyze --heartbleed TARGET:443

# Check OCSP stapling
sslyze --certinfo TARGET:443 | grep -A5 "OCSP"

# Batch scan from file
sslyze --targets_in targets.txt --json_out batch.json
```

### Phase 3 -- sslscan Quick Assessment

sslscan is fast for a first-pass view of supported protocols and ciphers.

```bash
# Default scan
sslscan TARGET:443

# Show only accepted ciphers (skip rejected)
sslscan --show-ciphers TARGET:443

# Check for specific protocol support
sslscan --ssl2 TARGET:443
sslscan --ssl3 TARGET:443
sslscan --tls10 TARGET:443
sslscan --tls11 TARGET:443
sslscan --tls12 TARGET:443
sslscan --tls13 TARGET:443

# Show certificate details
sslscan --show-certificate TARGET:443

# XML output
sslscan --xml=sslscan_output.xml TARGET:443

# No colour for piping
sslscan --no-colour TARGET:443 | tee sslscan.txt

# STARTTLS variants
sslscan --starttls-smtp mail.TARGET:25
sslscan --starttls-ftp ftp.TARGET:21
sslscan --starttls-imap mail.TARGET:143
sslscan --starttls-pop3 mail.TARGET:110
```

### Phase 4 -- Nmap ssl-enum-ciphers

nmap's NSE script provides per-cipher grading.

```bash
# Enumerate ciphers and grade them
nmap -sV --script ssl-enum-ciphers -p 443 TARGET

# Multiple ports
nmap -sV --script ssl-enum-ciphers -p 443,8443,9443 TARGET

# Check certificate details
nmap --script ssl-cert -p 443 TARGET

# Check for Heartbleed
nmap --script ssl-heartbleed -p 443 TARGET

# Check for POODLE
nmap --script ssl-poodle -p 443 TARGET

# Check for CCS injection
nmap --script ssl-ccs-injection -p 443 TARGET

# Check for DROWN
nmap --script ssl-drown -p 443 TARGET

# All SSL scripts at once
nmap --script "ssl-*" -p 443 TARGET

# Detect SSLv2 specifically
nmap --script sslv2 -p 443 TARGET

# Output to XML for parsing
nmap -sV --script ssl-enum-ciphers -p 443 -oX nmap_ssl.xml TARGET
```

### Phase 5 -- Manual OpenSSL Probes

OpenSSL allows precise, manual verification of specific conditions.

```bash
# Test SSLv2 support (should fail on modern servers)
openssl s_client -ssl2 -connect TARGET:443 2>&1

# Test SSLv3 support
openssl s_client -ssl3 -connect TARGET:443 2>&1

# Test TLS 1.0
openssl s_client -tls1 -connect TARGET:443 2>&1

# Test TLS 1.1
openssl s_client -tls1_1 -connect TARGET:443 2>&1

# Test TLS 1.2
openssl s_client -tls1_2 -connect TARGET:443 2>&1

# Test TLS 1.3
openssl s_client -tls1_3 -connect TARGET:443 2>&1

# Test a specific cipher
openssl s_client -cipher 'RC4-SHA' -connect TARGET:443 2>&1
openssl s_client -cipher 'DES-CBC3-SHA' -connect TARGET:443 2>&1
openssl s_client -cipher 'NULL-SHA' -connect TARGET:443 2>&1
openssl s_client -cipher 'EXPORT' -connect TARGET:443 2>&1
openssl s_client -cipher 'aNULL' -connect TARGET:443 2>&1

# View full certificate chain
openssl s_client -showcerts -connect TARGET:443 </dev/null 2>/dev/null \
  | openssl x509 -noout -text

# Check certificate expiration
openssl s_client -connect TARGET:443 </dev/null 2>/dev/null \
  | openssl x509 -noout -dates

# Check certificate subject and SANs
openssl s_client -connect TARGET:443 </dev/null 2>/dev/null \
  | openssl x509 -noout -subject -ext subjectAltName

# Check signature algorithm (look for SHA-1)
openssl s_client -connect TARGET:443 </dev/null 2>/dev/null \
  | openssl x509 -noout -text | grep "Signature Algorithm"

# Test TLS renegotiation (type R after connection)
openssl s_client -connect TARGET:443
# Then type: R<Enter> -- if renegotiation succeeds the server allows it

# Test session resumption with tickets
openssl s_client -connect TARGET:443 -reconnect 2>&1 | grep -i "reuse"

# Check OCSP stapling
openssl s_client -status -connect TARGET:443 </dev/null 2>&1 \
  | grep -A20 "OCSP Response"

# Verify certificate chain
openssl s_client -verify 5 -connect TARGET:443 </dev/null 2>&1 \
  | grep -E "Verify|depth"

# Check for TLS compression (CRIME)
openssl s_client -connect TARGET:443 </dev/null 2>&1 | grep "Compression"
```

### Phase 6 -- HSTS and Security Header Analysis

```bash
# Check HSTS header
curl -sI https://TARGET/ | grep -i "strict-transport-security"
# Expected: Strict-Transport-Security: max-age=31536000; includeSubDomains; preload

# Verify HSTS preload eligibility
# Must have: max-age >= 31536000, includeSubDomains, preload directives
curl -sI https://TARGET/ | grep -i strict-transport-security \
  | grep -oP 'max-age=\K[0-9]+'

# Check HTTP -> HTTPS redirect (should be 301)
curl -sI http://TARGET/ | head -5

# Detect mixed content (HTTP resources on HTTPS page)
curl -s https://TARGET/ | grep -iE 'src=.http://' | head -20
curl -s https://TARGET/ | grep -iE 'href=.http://' | head -20

# Check additional security headers
curl -sI https://TARGET/ | grep -iE \
  "x-content-type|x-frame-options|content-security-policy|x-xss-protection|referrer-policy"

# Check Expect-CT header (certificate transparency enforcement)
curl -sI https://TARGET/ | grep -i "expect-ct"

# Verify HSTS preload status
# Visit: https://hstspreload.org/?domain=TARGET
# Or use the API:
curl -s "https://hstspreload.org/api/v2/status?domain=TARGET"
```

### Phase 7 -- Certificate Transparency Log Checking

```bash
# Query crt.sh for all certificates issued to domain
curl -s "https://crt.sh/?q=%25.TARGET&output=json" | \
  python3 -m json.tool | head -100

# Extract unique subdomains from CT logs
curl -s "https://crt.sh/?q=%25.TARGET&output=json" | \
  python3 -c "
import json, sys
data = json.load(sys.stdin)
names = set()
for entry in data:
    for name in entry.get('name_value','').split('\n'):
        names.add(name.strip())
for n in sorted(names):
    print(n)
"

# Check if certificate is in CT logs (SCT check)
openssl s_client -connect TARGET:443 </dev/null 2>/dev/null \
  | openssl x509 -noout -text | grep -A5 "CT Precertificate"

# Verify SCT timestamps with testssl.sh
testssl.sh --server-defaults https://TARGET:443 | grep -i "certificate transparency"
```

### Phase 8 -- Vulnerability-Specific Deep Dives

```bash
# BEAST (CVE-2011-3389) -- CBC ciphers on TLS 1.0
testssl.sh --beast https://TARGET:443
openssl s_client -tls1 -cipher 'AES128-SHA' -connect TARGET:443 2>&1

# POODLE (CVE-2014-3566) -- SSLv3 CBC padding oracle
testssl.sh --poodle https://TARGET:443
openssl s_client -ssl3 -connect TARGET:443 2>&1

# DROWN (CVE-2016-0800) -- SSLv2 cross-protocol attack
testssl.sh --drown https://TARGET:443
nmap --script ssl-drown -p 443 TARGET

# ROBOT (Return Of Bleichenbacher's Oracle Threat)
testssl.sh --robot https://TARGET:443

# Heartbleed (CVE-2014-0160)
testssl.sh --heartbleed https://TARGET:443
nmap --script ssl-heartbleed -p 443 TARGET
sslyze --heartbleed TARGET:443

# CRIME (CVE-2012-4929) -- TLS compression
testssl.sh --crime https://TARGET:443
openssl s_client -connect TARGET:443 </dev/null 2>&1 | grep "Compression"

# BREACH (CVE-2013-3587) -- HTTP compression on sensitive responses
curl -sI -H "Accept-Encoding: gzip, deflate" https://TARGET/ \
  | grep -i "content-encoding"

# Sweet32 (CVE-2016-2183) -- 64-bit block ciphers
testssl.sh --sweet32 https://TARGET:443
openssl s_client -cipher '3DES' -connect TARGET:443 2>&1

# FREAK (CVE-2015-0204) -- export RSA ciphers
testssl.sh --freak https://TARGET:443
openssl s_client -cipher 'EXPORT' -connect TARGET:443 2>&1

# Logjam (CVE-2015-4000) -- weak DH parameters
testssl.sh --logjam https://TARGET:443

# Lucky13 (CVE-2013-0169) -- CBC timing attack
testssl.sh --lucky13 https://TARGET:443

# Ticketbleed (CVE-2016-9244)
testssl.sh --ticketbleed https://TARGET:443

# CCS Injection (CVE-2014-0224)
testssl.sh --ccs-injection https://TARGET:443
nmap --script ssl-ccs-injection -p 443 TARGET
```

## Recommended Tools

| Tool | Purpose | Install |
|---|---|---|
| testssl.sh | Most comprehensive CLI TLS scanner | `git clone https://github.com/drwetter/testssl.sh.git` |
| sslyze | Python-scriptable TLS analysis | `pip install sslyze` |
| sslscan | Fast first-pass cipher/protocol view | `apt install sslscan` |
| nmap ssl-enum-ciphers | Per-cipher grading via NSE | `apt install nmap` |
| openssl | Manual probe verification | System package |

See `/skills/00-tools-reference/SKILL.md` for the full tool index.

## Quick Reference

| Check | Primary Tool | Command |
|---|---|---|
| Full TLS audit | testssl.sh | `testssl.sh --full https://T:443` |
| Deprecated protocols | openssl | `openssl s_client -ssl3 -connect T:443` |
| Weak ciphers (RC4) | openssl | `openssl s_client -cipher RC4 -connect T:443` |
| NULL ciphers | openssl | `openssl s_client -cipher NULL -connect T:443` |
| Cert expiry | openssl | `openssl s_client -connect T:443 \| openssl x509 -noout -dates` |
| Signature algo | openssl | `... \| openssl x509 -noout -text \| grep Signature` |
| HSTS header | curl | `curl -sI https://T/ \| grep strict-transport` |
| Heartbleed | nmap | `nmap --script ssl-heartbleed -p 443 T` |
| CT log lookup | curl/crt.sh | `curl -s "https://crt.sh/?q=%25.T&output=json"` |
| OCSP stapling | openssl | `openssl s_client -status -connect T:443` |
| Cipher grading | nmap | `nmap --script ssl-enum-ciphers -p 443 T` |
| Mixed content | curl | `curl -s https://T/ \| grep 'src=.http://'` |

## Constraints and Limitations

1. **SSLv2 testing** -- Modern OpenSSL builds (3.x) remove SSLv2 support entirely. Use testssl.sh bundled OpenSSL or compile a legacy build for accurate SSLv2 checks.
2. **Rate limiting** -- Heavy cipher enumeration can trigger WAF or IDS alerts. Use `--sneaky` flag in testssl.sh to slow scan pace.
3. **SNI dependency** -- Virtual-hosted targets require SNI. All modern tools send SNI by default, but verify with `openssl s_client -servername TARGET -connect IP:443`.
4. **CDN/WAF fronting** -- If the target sits behind Cloudflare, Akamai, or similar, you are testing the CDN's TLS configuration, not the origin. Obtain origin IP separately.
5. **STARTTLS services** -- SMTP, FTP, IMAP, POP3 require STARTTLS negotiation; use appropriate flags (`--starttls smtp` in testssl.sh, `--starttls-smtp` in sslscan).
6. **crt.sh availability** -- The CT log database can be slow or rate-limited. Cache results locally.
7. **False positives** -- BREACH detection is heuristic (checks HTTP compression exists); it does not confirm exploitability on sensitive endpoints.

## Examples

### Example 1 -- Full Audit of an E-Commerce Site

```bash
# Step 1: Broad scan
testssl.sh --full --sneaky --jsonfile ecommerce_tls.json https://shop.example.com:443

# Step 2: Confirm any SSLv3 or TLS 1.0 findings
openssl s_client -ssl3 -connect shop.example.com:443 2>&1 | head -5
openssl s_client -tls1 -connect shop.example.com:443 2>&1 | head -5

# Step 3: Check certificate for PCI DSS compliance
openssl s_client -connect shop.example.com:443 </dev/null 2>/dev/null \
  | openssl x509 -noout -text | grep -E "Signature Algorithm|Not After|Subject:"

# Step 4: Verify HSTS for PCI requirement
curl -sI https://shop.example.com/ | grep -i strict-transport-security

# Step 5: Check for weak DH parameters (Logjam)
testssl.sh --logjam https://shop.example.com:443
```

### Example 2 -- CI/CD Pipeline Regression Check

```bash
#!/bin/bash
# Fail the build if any HIGH or CRITICAL TLS issues exist
testssl.sh --severity HIGH --severity CRITICAL \
  --jsonfile /tmp/tls_check.json https://staging.example.com:443

CRITICAL=$(python3 -c "
import json
with open('/tmp/tls_check.json') as f:
    data = json.load(f)
issues = [e for e in data if e.get('severity') in ('HIGH','CRITICAL')]
print(len(issues))
")

if [ "$CRITICAL" -gt 0 ]; then
  echo "FAIL: $CRITICAL high/critical TLS issues found"
  exit 1
fi
echo "PASS: No high/critical TLS issues"
```

### Example 3 -- Certificate Chain Validation Issue

```bash
# Identify missing intermediate certificate
openssl s_client -showcerts -connect TARGET:443 </dev/null 2>/dev/null \
  | awk '/BEGIN CERT/,/END CERT/{print}' > /tmp/chain.pem

# Count certificates in chain (should be >= 2 for proper chain)
grep -c "BEGIN CERTIFICATE" /tmp/chain.pem

# Verify chain against system trust store
openssl verify -untrusted /tmp/chain.pem /tmp/chain.pem

# Check if leaf cert hostname matches
openssl s_client -connect TARGET:443 </dev/null 2>/dev/null \
  | openssl x509 -noout -subject -ext subjectAltName \
  | grep -i "TARGET"
```

## Troubleshooting

| Symptom | Cause | Fix |
|---|---|---|
| `openssl s_client` hangs | No TLS service on port | Verify port with `nmap -sV -p PORT TARGET` |
| testssl.sh "No engine or GOST support" | Missing OpenSSL engine | Use `--openssl /path/to/testssl-bundled-openssl` |
| sslyze connection timeout | Firewall or WAF blocking | Try from a different source IP; check egress rules |
| sslscan shows no SSLv2 ciphers | Compiled without SSLv2 | Use testssl.sh or a legacy OpenSSL build |
| Certificate appears valid but browser warns | Missing intermediate CA cert | Check chain with `openssl s_client -showcerts` |
| HSTS header missing on HTTP | Only served over HTTPS | Ensure you query `https://` not `http://` |
| CT log query returns empty | Wildcard cert or new domain | Try `%.target.com` or check different log (Google Argon, Cloudflare Nimbus) |
| OCSP stapling "no response" | Server not configured for stapling | Confirm with `openssl s_client -status`; report as finding |
| testssl.sh cipher scan slow | Large cipher list being tested | Use `--fast` flag to reduce enumeration time |
| nmap ssl-enum-ciphers incomplete | Script timeout | Increase timeout: `--script-timeout 60s` |
