---
name: email-infrastructure-enumeration
description: >
  Enumerate email infrastructure including MX record analysis, mail server fingerprinting,
  email authentication record analysis (SPF, DKIM, DMARC), webmail interface discovery
  (OWA, Roundcube, Zimbra), and SMTP/IMAP/POP3 service enumeration. Use when enumerating
  email infrastructure or assessing email security configuration.
---

# Email Infrastructure Enumeration

## Purpose

Systematically discover and enumerate email infrastructure components including mail servers,
authentication mechanisms, webmail interfaces, and email security configurations. Identify
weaknesses in SPF/DKIM/DMARC policies, open relays, user enumeration vectors, and exposed
management interfaces that could enable phishing, spoofing, or unauthorized mailbox access.

## Prerequisites

- **Tools**: dig/nslookup, nmap, openssl, swaks, smtp-user-enum, curl, dkimpy, testssl.sh
- **Access**: Network connectivity to target mail servers and DNS resolvers
- **Scope**: Written authorization to enumerate the target email infrastructure
- **Configuration**: Local DNS resolver or access to authoritative nameservers

## Core Workflow

### Phase 1 - MX Record Discovery and Analysis

1. Retrieve MX records:
   ```bash
   dig MX TARGET_DOMAIN +short
   dig MX TARGET_DOMAIN @8.8.8.8 +short
   nslookup -type=MX TARGET_DOMAIN
   ```

2. Resolve MX hostnames to IP addresses:
   ```bash
   for mx in $(dig MX TARGET_DOMAIN +short | awk '{print $2}' | sed 's/\.$//' ); do
     ip=$(dig A "$mx" +short)
     echo "$mx -> $ip"
   done
   ```

3. Check MX priority and failover configuration:
   ```bash
   dig MX TARGET_DOMAIN +noall +answer
   ```

4. Identify mail provider from MX records:
   ```bash
   dig MX TARGET_DOMAIN +short | grep -iE "google|outlook|proofpoint|mimecast|barracuda|messagelabs|pphosted|protection.outlook"
   ```

5. Check for null MX (RFC 7505 -- domain does not accept mail):
   ```bash
   dig MX TARGET_DOMAIN +short | grep "^0 \.$"
   ```

6. Reverse DNS on mail server IPs:
   ```bash
   for mx_ip in $(dig MX TARGET_DOMAIN +short | awk '{print $2}' | sed 's/\.$//' | xargs -I{} dig A {} +short); do
     echo "$mx_ip -> $(dig -x $mx_ip +short)"
   done
   ```

### Phase 2 - SPF Record Analysis

1. Retrieve SPF record:
   ```bash
   dig TXT TARGET_DOMAIN +short | grep "v=spf1"
   ```

2. Analyze SPF mechanisms and qualifiers:
   ```bash
   dig TXT TARGET_DOMAIN +short | grep "v=spf1" | tr ' ' '\n'
   ```

3. Check for overly permissive SPF:
   ```bash
   spf=$(dig TXT TARGET_DOMAIN +short | grep "v=spf1")
   echo "$spf" | grep -q "+all" && echo "CRITICAL: SPF allows all senders (+all)"
   echo "$spf" | grep -q "~all" && echo "WARNING: SPF soft-fail (~all) - spoofing may succeed"
   echo "$spf" | grep -q "\-all" && echo "OK: SPF hard-fail (-all)"
   echo "$spf" | grep -q "?all" && echo "WARNING: SPF neutral (?all) - no enforcement"
   ```

4. Resolve SPF includes recursively:
   ```bash
   dig TXT TARGET_DOMAIN +short | grep "v=spf1" | \
     grep -oP 'include:\K[^\s]+' | while read inc; do
       echo "=== Include: $inc ==="
       dig TXT "$inc" +short
     done
   ```

5. Count SPF DNS lookups (max 10 allowed):
   ```bash
   # Count include, a, mx, ptr, exists, redirect mechanisms
   spf=$(dig TXT TARGET_DOMAIN +short | grep "v=spf1")
   lookups=$(echo "$spf" | grep -oP '(include|a:|mx:|ptr|exists|redirect)' | wc -l)
   echo "SPF DNS lookups: $lookups (max 10)"
   ```

### Phase 3 - DKIM Record Discovery

1. Check for common DKIM selectors:
   ```bash
   for selector in default google selector1 selector2 dkim s1 s2 k1 k2 mail \
     smtp email protonmail mandrill ses amazonses; do
     result=$(dig TXT "${selector}._domainkey.TARGET_DOMAIN" +short 2>/dev/null)
     [ -n "$result" ] && echo "DKIM selector '$selector': $result"
   done
   ```

2. Check DKIM key size:
   ```bash
   dig TXT "SELECTOR._domainkey.TARGET_DOMAIN" +short | \
     grep -oP 'p=\K[^;]+' | \
     openssl rsa -pubin -inform PEM -text -noout 2>/dev/null <<< "$(echo '-----BEGIN PUBLIC KEY-----'; dig TXT 'SELECTOR._domainkey.TARGET_DOMAIN' +short | grep -oP 'p=\K[^";]+'; echo '-----END PUBLIC KEY-----')" | grep "Key"
   ```

3. Check for DKIM testing mode:
   ```bash
   dig TXT "SELECTOR._domainkey.TARGET_DOMAIN" +short | grep "t=y" && echo "DKIM in testing mode"
   ```

4. Enumerate additional DKIM selectors from email headers:
   ```bash
   # If you have sample email headers
   grep -oP 's=\K[^;]+' email_headers.txt | sort -u
   ```

### Phase 4 - DMARC Record Analysis

1. Retrieve DMARC record:
   ```bash
   dig TXT _dmarc.TARGET_DOMAIN +short
   ```

2. Parse DMARC policy:
   ```bash
   dmarc=$(dig TXT _dmarc.TARGET_DOMAIN +short)
   echo "$dmarc" | tr ';' '\n' | sed 's/^ //'
   ```

3. Analyze DMARC enforcement level:
   ```bash
   dmarc=$(dig TXT _dmarc.TARGET_DOMAIN +short)
   echo "$dmarc" | grep -q "p=none" && echo "WARNING: DMARC policy is none (monitoring only)"
   echo "$dmarc" | grep -q "p=quarantine" && echo "INFO: DMARC quarantine policy"
   echo "$dmarc" | grep -q "p=reject" && echo "OK: DMARC reject policy"
   # Check subdomain policy
   echo "$dmarc" | grep -oP 'sp=\K[^;]+' || echo "No subdomain policy (inherits p= value)"
   # Check percentage
   echo "$dmarc" | grep -oP 'pct=\K[^;]+' || echo "No pct set (defaults to 100%)"
   ```

4. Check DMARC reporting addresses:
   ```bash
   dmarc=$(dig TXT _dmarc.TARGET_DOMAIN +short)
   echo "$dmarc" | grep -oP 'rua=\K[^;]+'
   echo "$dmarc" | grep -oP 'ruf=\K[^;]+'
   ```

5. Verify DMARC external reporting authorization:
   ```bash
   # If DMARC reports go to external domain, check authorization
   rua_domain=$(dig TXT _dmarc.TARGET_DOMAIN +short | grep -oP 'rua=mailto:[^@]+@\K[^;,]+')
   dig TXT "TARGET_DOMAIN._report._dmarc.$rua_domain" +short
   ```

### Phase 5 - Mail Server Fingerprinting

1. SMTP banner grabbing:
   ```bash
   for mx in $(dig MX TARGET_DOMAIN +short | awk '{print $2}' | sed 's/\.$//'); do
     echo "=== $mx ==="
     echo "QUIT" | nc -v -w 5 "$mx" 25 2>&1 | head -5
   done
   ```

2. Extended SMTP (ESMTP) capabilities:
   ```bash
   echo -e "EHLO test.com\r\nQUIT\r\n" | nc -v -w 5 MX_HOST 25 2>&1
   ```

3. SMTP service enumeration with Nmap:
   ```bash
   nmap -p 25,465,587 --script=smtp-commands,smtp-ntlm-info,smtp-open-relay MX_HOST -oA smtp-enum
   ```

4. Test for open relay:
   ```bash
   swaks --to test@example.com --from test@TARGET_DOMAIN --server MX_HOST --port 25 2>&1
   nmap -p 25 --script=smtp-open-relay MX_HOST
   ```

5. IMAP service enumeration:
   ```bash
   nmap -p 143,993 --script=imap-capabilities,imap-ntlm-info MX_HOST -oA imap-enum
   echo "a1 CAPABILITY" | openssl s_client -connect MX_HOST:993 -quiet 2>/dev/null
   ```

6. POP3 service enumeration:
   ```bash
   nmap -p 110,995 --script=pop3-capabilities,pop3-ntlm-info MX_HOST -oA pop3-enum
   echo "CAPA" | openssl s_client -connect MX_HOST:995 -quiet 2>/dev/null
   ```

7. TLS configuration on mail ports:
   ```bash
   testssl.sh --starttls smtp MX_HOST:25
   testssl.sh MX_HOST:465
   testssl.sh --starttls imap MX_HOST:143
   ```

### Phase 6 - SMTP User Enumeration

1. VRFY-based user enumeration:
   ```bash
   smtp-user-enum -M VRFY -U users.txt -t MX_HOST
   ```

2. RCPT TO-based user enumeration:
   ```bash
   smtp-user-enum -M RCPT -U users.txt -t MX_HOST -D TARGET_DOMAIN
   ```

3. EXPN-based user enumeration:
   ```bash
   smtp-user-enum -M EXPN -U users.txt -t MX_HOST
   ```

4. Manual VRFY testing:
   ```bash
   for user in admin administrator postmaster info support webmaster root; do
     echo -e "EHLO test.com\r\nVRFY $user\r\nQUIT\r\n" | nc -w 5 MX_HOST 25 2>&1 | grep "252\|250"
   done
   ```

5. Manual RCPT TO testing:
   ```bash
   for user in admin info support contact hr sales; do
     result=$(echo -e "EHLO test.com\r\nMAIL FROM:<test@test.com>\r\nRCPT TO:<$user@TARGET_DOMAIN>\r\nQUIT\r\n" | \
       nc -w 5 MX_HOST 25 2>&1)
     echo "$result" | grep -q "250" && echo "VALID: $user@TARGET_DOMAIN"
     echo "$result" | grep -q "550" && echo "INVALID: $user@TARGET_DOMAIN"
   done
   ```

### Phase 7 - Webmail Interface Discovery

1. Check for Outlook Web Access (OWA):
   ```bash
   curl -skI "https://mail.TARGET_DOMAIN/owa/" | head -10
   curl -skI "https://mail.TARGET_DOMAIN/EWS/Exchange.asmx" | head -10
   curl -skI "https://autodiscover.TARGET_DOMAIN/autodiscover/autodiscover.xml" | head -10
   curl -skI "https://TARGET_DOMAIN/owa/" | head -10
   ```

2. Check for Microsoft 365:
   ```bash
   curl -skI "https://outlook.office365.com/autodiscover/autodiscover.json?Email=user@TARGET_DOMAIN&Protocol=Autodiscoverv1" | head -10
   dig TXT TARGET_DOMAIN +short | grep "MS="
   ```

3. Check for Roundcube:
   ```bash
   curl -sk "https://mail.TARGET_DOMAIN/roundcube/" -o /dev/null -w "%{http_code}"
   curl -sk "https://webmail.TARGET_DOMAIN/" -o /dev/null -w "%{http_code}"
   curl -sk "https://TARGET_DOMAIN/roundcube/" -o /dev/null -w "%{http_code}"
   ```

4. Check for Zimbra:
   ```bash
   curl -skI "https://mail.TARGET_DOMAIN:7071/zimbraAdmin/" | head -10
   curl -sk "https://mail.TARGET_DOMAIN/zimbra/" -o /dev/null -w "%{http_code}"
   curl -sk "https://mail.TARGET_DOMAIN/" | grep -i zimbra
   ```

5. Check for Horde:
   ```bash
   curl -sk "https://mail.TARGET_DOMAIN/horde/" -o /dev/null -w "%{http_code}"
   curl -sk "https://webmail.TARGET_DOMAIN/horde/login.php" -o /dev/null -w "%{http_code}"
   ```

6. Enumerate webmail subdomains:
   ```bash
   for sub in mail webmail email owa autodiscover smtp imap pop3 mx; do
     ip=$(dig A "$sub.TARGET_DOMAIN" +short)
     [ -n "$ip" ] && echo "$sub.TARGET_DOMAIN -> $ip"
   done
   ```

7. Check webmail TLS certificates for additional info:
   ```bash
   echo | openssl s_client -connect mail.TARGET_DOMAIN:443 -servername mail.TARGET_DOMAIN 2>/dev/null | \
     openssl x509 -noout -subject -issuer -ext subjectAltName
   ```

## Quick Reference

| Test                        | Command                                                          |
|-----------------------------|------------------------------------------------------------------|
| MX records                  | `dig MX TARGET_DOMAIN +short`                                    |
| SPF record                  | `dig TXT TARGET_DOMAIN +short \| grep spf`                      |
| DKIM check                  | `dig TXT selector._domainkey.DOMAIN +short`                     |
| DMARC record                | `dig TXT _dmarc.TARGET_DOMAIN +short`                            |
| SMTP banner                 | `echo "QUIT" \| nc -v MX_HOST 25`                               |
| ESMTP capabilities          | `echo "EHLO test" \| nc MX_HOST 25`                             |
| Open relay test             | `nmap -p 25 --script=smtp-open-relay MX_HOST`                   |
| User enumeration            | `smtp-user-enum -M RCPT -U users.txt -t MX_HOST`                |
| OWA check                   | `curl -skI https://mail.DOMAIN/owa/`                             |
| Autodiscover                | `curl -skI https://autodiscover.DOMAIN/autodiscover/`            |

## Constraints

- Only enumerate email infrastructure for domains within the engagement scope
- Do not send actual phishing or spoofed emails without explicit authorization
- SMTP user enumeration may trigger security alerts; coordinate timing with the client
- Do not brute-force webmail login interfaces without authorization
- Report open relays immediately as critical findings
- Do not access or download mailbox contents
- Treat enumerated email addresses as sensitive PII data
- Rate-limit SMTP enumeration to avoid being blacklisted
- Do not modify DNS records, mail server configurations, or authentication policies
- Handle DMARC/SPF weakness findings carefully as they enable spoofing attacks
