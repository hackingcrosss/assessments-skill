---
name: ssl-certificate-enumeration
description: >
  Analyze SSL/TLS certificates including certificate chain validation, SAN extraction,
  expiry checking, self-signed detection, wildcard certificate analysis, certificate
  transparency log correlation, and weak key detection. Use when analyzing SSL/TLS
  certificates or extracting domain information from certificates.
---

# SSL Certificate Enumeration

## Purpose

Extract and analyze SSL/TLS certificate data from target hosts to discover additional
domains and subdomains through Subject Alternative Names, identify security weaknesses
such as expired certificates, weak keys, self-signed certs, and misconfigured chains,
and correlate findings with Certificate Transparency logs for comprehensive asset discovery.

## Prerequisites

- **Tools**: openssl, nmap, sslyze, sslscan, testssl.sh, crt.sh (web), curl, jq
- **Access**: Network connectivity to target HTTPS services (port 443 and other TLS ports)
- **Scope**: Written authorization to analyze certificates on target hosts
- **Configuration**: OpenSSL installed with current CA bundle; testssl.sh downloaded

## Core Workflow

### Phase 1 - Certificate Retrieval and Basic Analysis

1. Retrieve certificate from target:
   ```bash
   echo | openssl s_client -connect TARGET:443 -servername TARGET 2>/dev/null | \
     openssl x509 -noout -text
   ```

2. Extract key certificate fields:
   ```bash
   echo | openssl s_client -connect TARGET:443 -servername TARGET 2>/dev/null | \
     openssl x509 -noout -subject -issuer -dates -serial -fingerprint
   ```

3. Check certificate validity dates:
   ```bash
   echo | openssl s_client -connect TARGET:443 -servername TARGET 2>/dev/null | \
     openssl x509 -noout -dates
   # Check days until expiry
   echo | openssl s_client -connect TARGET:443 -servername TARGET 2>/dev/null | \
     openssl x509 -noout -checkend 2592000 && echo "Valid >30 days" || echo "EXPIRES within 30 days"
   ```

4. Retrieve certificate on non-standard ports:
   ```bash
   for port in 443 8443 993 995 465 636 5061; do
     echo "=== Port $port ==="
     echo | timeout 5 openssl s_client -connect TARGET:$port -servername TARGET 2>/dev/null | \
       openssl x509 -noout -subject -dates 2>/dev/null
   done
   ```

5. Retrieve certificate with STARTTLS:
   ```bash
   echo | openssl s_client -connect TARGET:25 -starttls smtp 2>/dev/null | \
     openssl x509 -noout -subject -issuer -dates
   echo | openssl s_client -connect TARGET:143 -starttls imap 2>/dev/null | \
     openssl x509 -noout -subject -issuer -dates
   echo | openssl s_client -connect TARGET:110 -starttls pop3 2>/dev/null | \
     openssl x509 -noout -subject -issuer -dates
   echo | openssl s_client -connect TARGET:21 -starttls ftp 2>/dev/null | \
     openssl x509 -noout -subject -issuer -dates
   ```

### Phase 2 - Subject Alternative Name (SAN) Extraction

1. Extract all SANs from certificate:
   ```bash
   echo | openssl s_client -connect TARGET:443 -servername TARGET 2>/dev/null | \
     openssl x509 -noout -ext subjectAltName
   ```

2. Parse SANs into clean domain list:
   ```bash
   echo | openssl s_client -connect TARGET:443 -servername TARGET 2>/dev/null | \
     openssl x509 -noout -ext subjectAltName 2>/dev/null | \
     sed 's/,/\n/g' | grep -oP 'DNS:\K[^\s]+' | sort -u
   ```

3. Bulk SAN extraction across multiple hosts:
   ```bash
   while read host; do
     echo "=== $host ==="
     echo | timeout 5 openssl s_client -connect "$host:443" -servername "$host" 2>/dev/null | \
       openssl x509 -noout -ext subjectAltName 2>/dev/null | \
       sed 's/,/\n/g' | grep -oP 'DNS:\K[^\s]+'
   done < hosts.txt | sort -u > all_sans.txt
   ```

4. Extract SANs including IP addresses:
   ```bash
   echo | openssl s_client -connect TARGET:443 -servername TARGET 2>/dev/null | \
     openssl x509 -noout -ext subjectAltName 2>/dev/null | \
     sed 's/,/\n/g' | grep -oP '(DNS|IP Address):\K[^\s]+'
   ```

5. Use Nmap for SAN extraction:
   ```bash
   nmap -p 443 --script=ssl-cert TARGET -oN ssl-cert-scan.txt
   nmap -p 443 --script=ssl-cert TARGET | grep -oP 'DNS:[^\s,]+' | sort -u
   ```

### Phase 3 - Certificate Chain Analysis

1. Display full certificate chain:
   ```bash
   echo | openssl s_client -connect TARGET:443 -servername TARGET -showcerts 2>/dev/null
   ```

2. Verify certificate chain:
   ```bash
   echo | openssl s_client -connect TARGET:443 -servername TARGET 2>&1 | \
     grep -E "Verify return code|depth="
   ```

3. Extract each certificate in the chain:
   ```bash
   echo | openssl s_client -connect TARGET:443 -servername TARGET -showcerts 2>/dev/null | \
     awk '/BEGIN CERTIFICATE/,/END CERTIFICATE/{print; if(/END CERTIFICATE/) print "---"}'
   ```

4. Analyze intermediate certificates:
   ```bash
   echo | openssl s_client -connect TARGET:443 -servername TARGET -showcerts 2>/dev/null | \
     awk '/BEGIN CERTIFICATE/,/END CERTIFICATE/' | \
     csplit -f cert_ -b '%02d.pem' - '/END CERTIFICATE/+1' '{*}' 2>/dev/null
   for cert in cert_*.pem; do
     [ -s "$cert" ] && echo "=== $cert ===" && openssl x509 -in "$cert" -noout -subject -issuer
   done
   ```

5. Check for missing intermediate certificates:
   ```bash
   echo | openssl s_client -connect TARGET:443 -servername TARGET 2>&1 | \
     grep -c "BEGIN CERTIFICATE"
   # Only 1 cert returned may indicate missing intermediate
   ```

6. Verify chain against system CA store:
   ```bash
   echo | openssl s_client -connect TARGET:443 -servername TARGET -CAfile /etc/ssl/certs/ca-certificates.crt 2>&1 | \
     grep "Verify return code"
   ```

### Phase 4 - Self-Signed and Trust Analysis

1. Detect self-signed certificates:
   ```bash
   echo | openssl s_client -connect TARGET:443 -servername TARGET 2>/dev/null | \
     openssl x509 -noout -subject -issuer | \
     awk -F= '/subject/{s=$NF}/issuer/{i=$NF}END{if(s==i) print "SELF-SIGNED"; else print "CA-signed"}'
   ```

2. Batch self-signed detection:
   ```bash
   while read host; do
     result=$(echo | timeout 5 openssl s_client -connect "$host:443" -servername "$host" 2>&1)
     code=$(echo "$result" | grep "Verify return code" | grep -oP '\d+')
     case "$code" in
       18|19) echo "SELF-SIGNED: $host" ;;
       21) echo "VERIFICATION FAILED: $host" ;;
       0) echo "VALID: $host" ;;
       *) echo "ERROR ($code): $host" ;;
     esac
   done < hosts.txt
   ```

3. Check certificate trust with specific CA:
   ```bash
   echo | openssl s_client -connect TARGET:443 -servername TARGET \
     -CAfile /path/to/internal-ca.pem 2>&1 | grep "Verify return code"
   ```

4. Identify internally-issued certificates:
   ```bash
   echo | openssl s_client -connect TARGET:443 -servername TARGET 2>/dev/null | \
     openssl x509 -noout -issuer | grep -ivE "digicert|comodo|letsencrypt|globalsign|entrust|geotrust|godaddy|amazon|sectigo"
   ```

### Phase 5 - Wildcard Certificate and Key Analysis

1. Detect wildcard certificates:
   ```bash
   echo | openssl s_client -connect TARGET:443 -servername TARGET 2>/dev/null | \
     openssl x509 -noout -subject -ext subjectAltName | grep '\*\.'
   ```

2. Analyze key type and strength:
   ```bash
   echo | openssl s_client -connect TARGET:443 -servername TARGET 2>/dev/null | \
     openssl x509 -noout -text | grep -A2 "Public Key"
   ```

3. Detect weak key sizes:
   ```bash
   echo | openssl s_client -connect TARGET:443 -servername TARGET 2>/dev/null | \
     openssl x509 -noout -text | grep "Public-Key:" | grep -oP '\d+' | \
     awk '{if($1 < 2048) print "WEAK KEY: "$1" bits"; else print "OK: "$1" bits"}'
   ```

4. Check signature algorithm:
   ```bash
   echo | openssl s_client -connect TARGET:443 -servername TARGET 2>/dev/null | \
     openssl x509 -noout -text | grep "Signature Algorithm" | head -1
   # Flag SHA-1 signatures as weak
   ```

5. Bulk weak key and algorithm check:
   ```bash
   while read host; do
     cert=$(echo | timeout 5 openssl s_client -connect "$host:443" -servername "$host" 2>/dev/null)
     keysize=$(echo "$cert" | openssl x509 -noout -text 2>/dev/null | grep "Public-Key:" | grep -oP '\d+')
     sigalg=$(echo "$cert" | openssl x509 -noout -text 2>/dev/null | grep "Signature Algorithm" | head -1)
     echo "$host | Key: ${keysize:-N/A} bits | $sigalg"
   done < hosts.txt
   ```

### Phase 6 - Certificate Transparency Log Correlation

1. Query crt.sh for certificate history:
   ```bash
   curl -s "https://crt.sh/?q=%25.TARGET_DOMAIN&output=json" | \
     jq -r '.[].name_value' | sort -u
   ```

2. Search for specific organization:
   ```bash
   curl -s "https://crt.sh/?q=TARGET_DOMAIN&output=json" | \
     jq -r '.[] | "\(.id) | \(.name_value) | \(.not_before) | \(.issuer_name)"' | head -50
   ```

3. Find expired and revoked certificates:
   ```bash
   curl -s "https://crt.sh/?q=%25.TARGET_DOMAIN&output=json" | \
     jq -r '.[] | select(.not_after < now | todate) | "\(.name_value) expired: \(.not_after)"' 2>/dev/null | \
     sort -u | head -20
   ```

4. Discover subdomains via CT logs:
   ```bash
   curl -s "https://crt.sh/?q=%25.TARGET_DOMAIN&output=json" | \
     jq -r '.[].name_value' | sed 's/\*\.//g' | sort -u > ct_subdomains.txt
   wc -l ct_subdomains.txt
   ```

5. Check multiple CT log sources:
   ```bash
   # Google CT
   curl -s "https://transparencyreport.google.com/transparencyreport/api/v3/httpsreport/ct/certsearch?include_expired=false&include_subdomains=true&domain=TARGET_DOMAIN" 2>/dev/null | head -50
   ```

### Phase 7 - Comprehensive Certificate Assessment

1. Run testssl.sh for full analysis:
   ```bash
   testssl.sh --cert --certtext TARGET:443
   testssl.sh --cert-chain TARGET:443
   ```

2. Run sslyze certificate checks:
   ```bash
   sslyze --certinfo TARGET:443
   ```

3. Run sslscan for certificate details:
   ```bash
   sslscan TARGET:443 | grep -A20 "SSL Certificate"
   ```

4. Nmap SSL certificate scripts:
   ```bash
   nmap -p 443 --script=ssl-cert,ssl-date TARGET
   ```

5. Check certificate revocation status:
   ```bash
   # Extract OCSP responder URL
   echo | openssl s_client -connect TARGET:443 -servername TARGET 2>/dev/null | \
     openssl x509 -noout -ocsp_uri

   # Check OCSP status
   OCSP_URI=$(echo | openssl s_client -connect TARGET:443 -servername TARGET 2>/dev/null | \
     openssl x509 -noout -ocsp_uri)
   echo | openssl s_client -connect TARGET:443 -servername TARGET 2>/dev/null > /tmp/server.pem
   openssl ocsp -issuer /tmp/chain.pem -cert /tmp/server.pem -url "$OCSP_URI" -resp_text
   ```

6. Check CRL distribution points:
   ```bash
   echo | openssl s_client -connect TARGET:443 -servername TARGET 2>/dev/null | \
     openssl x509 -noout -text | grep -A2 "CRL Distribution"
   ```

## Quick Reference

| Test                        | Command                                                          |
|-----------------------------|------------------------------------------------------------------|
| Get certificate             | `openssl s_client -connect TARGET:443`                           |
| Extract SANs                | `openssl x509 -noout -ext subjectAltName`                        |
| Check expiry                | `openssl x509 -noout -dates`                                     |
| Chain verification          | `openssl s_client -connect TARGET:443 -showcerts`                |
| Self-signed check           | Compare subject and issuer fields                                |
| Key strength                | `openssl x509 -noout -text \| grep "Public-Key"`                 |
| CT log search               | `curl -s "https://crt.sh/?q=%25.DOMAIN&output=json"`            |
| OCSP check                  | `openssl ocsp -issuer chain.pem -cert server.pem -url OCSP_URL` |
| Full assessment             | `testssl.sh --cert TARGET:443`                                   |
| Nmap cert scan              | `nmap -p 443 --script=ssl-cert TARGET`                           |

## Constraints

- Only analyze certificates on hosts within the engagement scope
- CT log queries are passive and generally acceptable but document all queries
- Do not attempt to forge or modify certificates
- Treat discovered internal domain names from SANs as sensitive scope information
- Do not exploit certificate weaknesses without explicit authorization for that phase
- Handle private key material if discovered as a critical finding -- do not copy or store it
- Report expired certificates and self-signed certificates in production as findings
- Rate-limit CT log API queries to avoid being blocked
- Certificate data may reveal internal infrastructure naming -- handle with appropriate confidentiality
- Do not use discovered SANs to expand testing scope without authorization
