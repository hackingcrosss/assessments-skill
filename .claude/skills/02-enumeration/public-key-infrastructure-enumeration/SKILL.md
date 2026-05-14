---
name: public-key-infrastructure-enumeration
description: >
  Map PKI infrastructure including CA identification, certificate revocation checking via
  CRL and OCSP, intermediate CA discovery, client certificate requirements detection,
  and PKCS#12 file discovery. Use when mapping PKI infrastructure or analyzing certificate
  authority configurations.
---

# Public Key Infrastructure Enumeration

## Purpose

Map and analyze the Public Key Infrastructure (PKI) supporting the target environment,
including certificate authorities, trust chains, revocation infrastructure, and client
certificate authentication. Understanding PKI reveals trust relationships, identifies
weak or misconfigured certificate management, and can expose opportunities for certificate
forgery, MITM attacks, or authentication bypass.

## Prerequisites

- **Tools**: openssl, certtool (GnuTLS), certutil (NSS), curl, nmap, ldapsearch, crt.sh
- **Access**: Network connectivity to target TLS services, OCSP responders, CRL distribution points, and LDAP
- **Scope**: Written authorization to enumerate PKI infrastructure
- **Configuration**: OpenSSL installed with access to system CA store

## Core Workflow

### Phase 1 - Certificate Authority Identification

1. Extract issuer information from server certificates:
   ```bash
   echo | openssl s_client -connect TARGET:443 -servername TARGET 2>/dev/null | \
     openssl x509 -noout -issuer -nameopt multiline
   ```

2. Map CA hierarchy from certificate chain:
   ```bash
   echo | openssl s_client -connect TARGET:443 -servername TARGET -showcerts 2>/dev/null | \
     awk '/BEGIN CERTIFICATE/,/END CERTIFICATE/{print}' | \
     csplit -f /tmp/chain_cert_ -b '%02d.pem' - '/END CERTIFICATE/+1' '{*}' 2>/dev/null
   for cert in /tmp/chain_cert_*.pem; do
     [ -s "$cert" ] || continue
     echo "=== $(basename $cert) ==="
     openssl x509 -in "$cert" -noout -subject -issuer 2>/dev/null
   done
   ```

3. Identify CA type (public vs internal/private):
   ```bash
   issuer=$(echo | openssl s_client -connect TARGET:443 -servername TARGET 2>/dev/null | \
     openssl x509 -noout -issuer 2>/dev/null)
   echo "$issuer" | grep -qiE "digicert|comodo|sectigo|letsencrypt|globalsign|entrust|geotrust|godaddy|amazon|buypass|certum" && \
     echo "PUBLIC CA" || echo "PRIVATE/INTERNAL CA"
   ```

4. Extract CA details from intermediate certificates:
   ```bash
   for cert in /tmp/chain_cert_*.pem; do
     [ -s "$cert" ] || continue
     echo "=== $(basename $cert) ==="
     openssl x509 -in "$cert" -noout -text 2>/dev/null | \
       grep -A2 "Issuer:\|Subject:\|X509v3 Basic Constraints\|Authority Information Access"
   done
   ```

5. Identify multiple CAs across different services:
   ```bash
   for port in 443 8443 993 995 465 636 389; do
     result=$(echo | timeout 5 openssl s_client -connect TARGET:$port -servername TARGET 2>/dev/null | \
       openssl x509 -noout -issuer 2>/dev/null)
     [ -n "$result" ] && echo "Port $port: $result"
   done
   ```

6. Search for internal CA certificates via LDAP:
   ```bash
   ldapsearch -x -H ldap://TARGET -b "CN=Configuration,DC=domain,DC=local" \
     "(objectClass=certificationAuthority)" cACertificate 2>/dev/null
   ```

### Phase 2 - Certificate Revocation Checking (CRL)
1. Extract CRL Distribution Points from certificate:
   ```bash
   echo | openssl s_client -connect TARGET:443 -servername TARGET 2>/dev/null | \
     openssl x509 -noout -text | grep -A3 "CRL Distribution Points"
   ```

2. Download and inspect CRL:
   ```bash
   CRL_URL=$(echo | openssl s_client -connect TARGET:443 -servername TARGET 2>/dev/null | \
     openssl x509 -noout -text | grep -A1 "CRL Distribution" | grep "URI:" | awk -F'URI:' '{print $2}')
   curl -s "$CRL_URL" -o /tmp/target.crl
   openssl crl -in /tmp/target.crl -inform DER -noout -text 2>/dev/null || \
     openssl crl -in /tmp/target.crl -inform PEM -noout -text 2>/dev/null
   ```

3. Check CRL validity dates:
   ```bash
   openssl crl -in /tmp/target.crl -inform DER -noout -lastupdate -nextupdate 2>/dev/null || \
     openssl crl -in /tmp/target.crl -inform PEM -noout -lastupdate -nextupdate 2>/dev/null
   ```

4. Count revoked certificates in CRL:
   ```bash
   openssl crl -in /tmp/target.crl -inform DER -noout -text 2>/dev/null | \
     grep "Serial Number:" | wc -l
   ```

5. Check if target certificate serial is revoked:
   ```bash
   serial=$(echo | openssl s_client -connect TARGET:443 -servername TARGET 2>/dev/null | \
     openssl x509 -noout -serial | awk -F= '{print $2}')
   echo "Target serial: $serial"
   openssl crl -in /tmp/target.crl -inform DER -noout -text 2>/dev/null | grep -i "$serial" && \
     echo "CERTIFICATE IS REVOKED" || echo "Certificate not in CRL"
   ```

6. Test CRL endpoint availability and response time:
   ```bash
   curl -sI "$CRL_URL" -o /dev/null -w "HTTP %{http_code} | Time: %{time_total}s | Size: %{size_download} bytes\n"
   ```

### Phase 3 - OCSP Responder Enumeration

1. Extract OCSP responder URL:
   ```bash
   echo | openssl s_client -connect TARGET:443 -servername TARGET 2>/dev/null | \
     openssl x509 -noout -ocsp_uri
   ```

2. Extract Authority Information Access:
   ```bash
   echo | openssl s_client -connect TARGET:443 -servername TARGET 2>/dev/null | \
     openssl x509 -noout -text | grep -A5 "Authority Information Access"
   ```

3. Perform OCSP check:
   ```bash
   # Save server cert and issuer cert
   echo | openssl s_client -connect TARGET:443 -servername TARGET -showcerts 2>/dev/null | \
     awk '/BEGIN CERT/{n++} n==1' > /tmp/server.pem
   echo | openssl s_client -connect TARGET:443 -servername TARGET -showcerts 2>/dev/null | \
     awk '/BEGIN CERT/{n++} n==2' > /tmp/issuer.pem

   OCSP_URL=$(openssl x509 -in /tmp/server.pem -noout -ocsp_uri)
   openssl ocsp -issuer /tmp/issuer.pem -cert /tmp/server.pem -url "$OCSP_URL" -resp_text
   ```

4. Test OCSP responder availability:
   ```bash
   OCSP_HOST=$(echo "$OCSP_URL" | awk -F/ '{print $3}')
   curl -sv "$OCSP_URL" 2>&1 | head -20
   dig A "$OCSP_HOST" +short
   ```

5. Check OCSP stapling support:
   ```bash
   echo | openssl s_client -connect TARGET:443 -servername TARGET -status 2>/dev/null | \
     grep -A10 "OCSP Response"
   ```

6. Test for OCSP Must-Staple extension:
   ```bash
   echo | openssl s_client -connect TARGET:443 -servername TARGET 2>/dev/null | \
     openssl x509 -noout -text | grep -i "OCSP Must-Staple\|1.3.6.1.5.5.7.1.24"
   ```

### Phase 4 - Intermediate CA Discovery

1. Enumerate intermediate CAs from certificate chains:
   ```bash
   echo | openssl s_client -connect TARGET:443 -servername TARGET -showcerts 2>/dev/null | \
     awk '/BEGIN CERTIFICATE/,/END CERTIFICATE/' | \
     csplit -f /tmp/int_cert_ -b '%02d.pem' - '/END CERTIFICATE/+1' '{*}' 2>/dev/null
   for cert in /tmp/int_cert_*.pem; do
     [ -s "$cert" ] || continue
     constraints=$(openssl x509 -in "$cert" -noout -text 2>/dev/null | grep "CA:TRUE")
     [ -n "$constraints" ] && echo "Intermediate CA: $(openssl x509 -in "$cert" -noout -subject 2>/dev/null)"
   done
   ```

2. Download intermediate CA from AIA (Authority Information Access):
   ```bash
   ca_issuer_url=$(echo | openssl s_client -connect TARGET:443 -servername TARGET 2>/dev/null | \
     openssl x509 -noout -text | grep "CA Issuers" | grep -oP 'URI:\K.*')
   [ -n "$ca_issuer_url" ] && curl -s "$ca_issuer_url" -o /tmp/intermediate_ca.der
   openssl x509 -in /tmp/intermediate_ca.der -inform DER -noout -subject -issuer 2>/dev/null
   ```

3. Check intermediate CA constraints:
   ```bash
   for cert in /tmp/int_cert_*.pem; do
     [ -s "$cert" ] || continue
     echo "=== $(openssl x509 -in "$cert" -noout -subject 2>/dev/null) ==="
     openssl x509 -in "$cert" -noout -text 2>/dev/null | \
       grep -A3 "Basic Constraints\|Name Constraints\|Key Usage\|Extended Key Usage"
   done
   ```

4. Check for unconstrained intermediate CAs:
   ```bash
   for cert in /tmp/int_cert_*.pem; do
     [ -s "$cert" ] || continue
     is_ca=$(openssl x509 -in "$cert" -noout -text 2>/dev/null | grep "CA:TRUE")
     path_len=$(openssl x509 -in "$cert" -noout -text 2>/dev/null | grep -oP 'pathlen:\K\d+')
     name_const=$(openssl x509 -in "$cert" -noout -text 2>/dev/null | grep "Name Constraints")
     if [ -n "$is_ca" ] && [ -z "$name_const" ]; then
       echo "UNCONSTRAINED CA: $(openssl x509 -in "$cert" -noout -subject 2>/dev/null)"
     fi
   done
   ```

5. Search CT logs for certificates issued by the same CA:
   ```bash
   issuer_org=$(echo | openssl s_client -connect TARGET:443 -servername TARGET 2>/dev/null | \
     openssl x509 -noout -issuer -nameopt multiline 2>/dev/null | grep "organizationName" | awk -F= '{print $2}' | xargs)
   curl -s "https://crt.sh/?q=$issuer_org&output=json" | jq -r '.[].name_value' | sort -u | head -30
   ```

### Phase 5 - Client Certificate Requirements Detection

1. Test if server requests client certificate:
   ```bash
   echo | openssl s_client -connect TARGET:443 -servername TARGET 2>&1 | \
     grep -iE "Acceptable client certificate|CertificateRequest|No client certificate"
   ```

2. Check for client certificate requirement on specific paths:
   ```bash
   for path in / /admin /api /internal /secure /management; do
     echo "=== $path ==="
     curl -svk "https://TARGET$path" 2>&1 | grep -iE "SSL_CLIENT|client.cert|certificate required|403\|401"
   done
   ```

3. Identify accepted CA names for client certs:
   ```bash
   echo | openssl s_client -connect TARGET:443 -servername TARGET 2>/dev/null | \
     grep -A50 "Acceptable client certificate CA names"
   ```

4. Test with a self-signed client certificate:
   ```bash
   # Generate test client cert
   openssl req -x509 -newkey rsa:2048 -keyout /tmp/client_key.pem -out /tmp/client_cert.pem \
     -days 1 -nodes -subj "/CN=PentestClient"
   # Test with client cert
   curl -svk --cert /tmp/client_cert.pem --key /tmp/client_key.pem "https://TARGET/" 2>&1 | head -30
   ```

5. Check mutual TLS (mTLS) configuration:
   ```bash
   echo | openssl s_client -connect TARGET:443 -servername TARGET \
     -cert /tmp/client_cert.pem -key /tmp/client_key.pem 2>&1 | \
     grep -iE "Verify return code|SSL handshake|alert"
   ```

### Phase 6 - PKCS#12 and Key Material Discovery

1. Search for exposed PKCS#12 and certificate files:
   ```bash
   for ext in pfx p12 pem key crt cer; do
     for path in / /certs/ /ssl/ /keys/ /certificates/ /backup/; do
       code=$(curl -sko /dev/null -w "%{http_code}" "https://TARGET${path}server.$ext")
       [ "$code" = "200" ] && echo "FOUND: ${path}server.$ext"
     done
   done
   ```

2. Check for exposed private keys:
   ```bash
   for keypath in /server.key /.ssl/private.key /private.pem /ssl/private.key; do
     curl -sk "https://TARGET$keypath" 2>/dev/null | head -3 | grep -q "PRIVATE KEY" && \
       echo "CRITICAL: Private key exposed at $keypath"
   done
   ```

4. Test PKCS#12 with common passwords (if file discovered):
   ```bash
   # Only if PKCS#12 file is in scope
   for pass in "" "password" "changeit" "changeme" "123456"; do
     openssl pkcs12 -in /tmp/found.p12 -nokeys -passin "pass:$pass" 2>/dev/null && \
       echo "PKCS12 password: '$pass'" && break
   done
   ```

5. Check for Java KeyStore files:
   ```bash
   for path in / /certs/ /ssl/ /keystore/; do
     for name in keystore.jks cacerts truststore.jks server.jks; do
       code=$(curl -sko /dev/null -w "%{http_code}" "https://TARGET${path}$name")
       [ "$code" = "200" ] && echo "FOUND: ${path}$name"
     done
   done
   ```

### Phase 7 - PKI Security Assessment

1. Check certificate pinning and CT headers:
   ```bash
   curl -sI "https://TARGET/" | grep -iE "public-key-pins|expect-ct"
   echo | openssl s_client -connect TARGET:443 -servername TARGET 2>/dev/null | \
     openssl x509 -noout -text | grep -i "CT Precertificate SCTs\|Signed Certificate Timestamp"
   ```

2. Verify key usage and check for deprecated algorithms:
   ```bash
   echo | openssl s_client -connect TARGET:443 -servername TARGET 2>/dev/null | \
     openssl x509 -noout -text | grep -A3 "Key Usage\|Extended Key Usage"
   echo | openssl s_client -connect TARGET:443 -servername TARGET 2>/dev/null | \
     openssl x509 -noout -text | grep "Signature Algorithm" | head -1 | \
     grep -iE "sha1|md5" && echo "WEAK SIGNATURE ALGORITHM" || echo "Signature algorithm OK"
   ```

3. Enumerate certificates for the organization via CT logs:
   ```bash
   org_name=$(echo | openssl s_client -connect TARGET:443 -servername TARGET 2>/dev/null | \
     openssl x509 -noout -subject -nameopt multiline | grep "organizationName" | awk -F= '{print $2}' | xargs)
   curl -s "https://crt.sh/?O=${org_name// /+}&output=json" | jq -r '.[].common_name' | sort -u | head -50
   ```

## Quick Reference

| Test                        | Command                                                          |
|-----------------------------|------------------------------------------------------------------|
| CA identification           | `openssl x509 -noout -issuer`                                    |
| Certificate chain           | `openssl s_client -connect TARGET:443 -showcerts`                |
| CRL download                | `curl -s CRL_URL -o crl.der`                                     |
| CRL inspect                 | `openssl crl -in crl.der -inform DER -text`                      |
| OCSP check                  | `openssl ocsp -issuer issuer.pem -cert server.pem -url URL`     |
| OCSP stapling               | `openssl s_client -connect TARGET:443 -status`                   |
| Client cert required        | Check for CertificateRequest in s_client output                 |
| PKCS#12 test                | `openssl pkcs12 -in file.p12 -nokeys`                            |
| CT log search               | `curl -s "https://crt.sh/?O=ORG&output=json"`                   |
| Key usage check             | `openssl x509 -noout -text \| grep "Key Usage"`                  |

## Constraints

- Only enumerate PKI infrastructure within the engagement scope
- Do not download or store private keys beyond confirming the finding exists
- Report exposed private keys or PKCS#12 files immediately as critical findings
- Do not attempt to forge or create fraudulent certificates
- Do not submit certificates to revocation unless authorized
- Treat discovered CA infrastructure details as sensitive information
- Do not overload OCSP responders or CRL distribution points with excessive requests
- Client certificate testing should use only self-signed test certificates
- PKCS#12 password testing should be limited to common defaults only
- Do not import discovered CA certificates into production trust stores
- Handle CT log data carefully as it may reveal infrastructure across multiple environments
