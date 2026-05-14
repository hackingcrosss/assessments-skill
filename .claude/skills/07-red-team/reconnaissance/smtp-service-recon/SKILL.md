---
name: smtp-service-recon
description: >
  SMTP banner grabbing, VRFY/EXPN user enumeration, smtp-user-enum tool, RCPT TO verification,
  open relay testing, STARTTLS testing, SMTP server configuration analysis.
  Use when enumerating SMTP servers or discovering email users.
---

# SMTP Service Reconnaissance

## Purpose

Discover and enumerate Simple Mail Transfer Protocol (SMTP) services to identify mail server
software, enumerate valid users, test for misconfigurations such as open relays, and assess
transport security. SMTP enumeration reveals valid email addresses for phishing campaigns,
identifies mail infrastructure for lateral movement, and exposes configuration weaknesses
that can be leveraged during penetration tests.

## Prerequisites

- **Nmap**: With SMTP NSE scripts
  - Install: `apt install nmap`
- **smtp-user-enum**: SMTP user enumeration tool
  - Install: `apt install smtp-user-enum` or from pentestmonkey
- **swaks**: Swiss Army Knife for SMTP
  - Install: `apt install swaks`
- **telnet/netcat**: For manual SMTP interaction
  - Install: `apt install telnet netcat-openbsd`
- **Hydra**: For SMTP authentication brute-forcing
  - Install: `apt install hydra`
- **openssl**: For STARTTLS testing
  - Install: `apt install openssl`
- **Metasploit Framework**: For SMTP auxiliary modules
- Authorization to test target mail servers

## Core Workflow

### Phase 1 -- SMTP Service Discovery

Locate SMTP servers in the target environment through DNS and port scanning.

1. Find mail servers via MX record lookup:
   ```bash
   dig +short MX TARGET.com | sort -n
   host -t MX TARGET.com
   ```

2. Look up SPF records for additional mail servers:
   ```bash
   dig +short TXT TARGET.com | grep "v=spf1"
   ```
   SPF records may contain: `ip4:`, `ip6:`, `include:`, `a:`, `mx:` directives
   pointing to authorized mail infrastructure.

3. Check DMARC record:
   ```bash
   dig +short TXT _dmarc.TARGET.com
   ```

4. Check DKIM record (requires selector, often "default" or "google"):
   ```bash
   dig +short TXT default._domainkey.TARGET.com
   dig +short TXT google._domainkey.TARGET.com
   dig +short TXT selector1._domainkey.TARGET.com
   ```

5. Scan for SMTP services on standard and alternate ports:
   ```bash
   nmap -sV -p 25,465,587,2525 -oA smtp-discovery TARGET_RANGE
   ```

6. Discover SMTP services across the entire port range:
   ```bash
   nmap -sV -p- --open -oA smtp-allports TARGET_HOST
   ```

7. Extract SMTP hosts from scan results:
   ```bash
   grep -E "25/open|465/open|587/open" smtp-discovery.gnmap \
     | awk '{print $2}' | sort -u > smtp-hosts.txt
   ```

### Phase 2 -- Banner Grabbing and Version Detection

Identify SMTP server software, version, and capabilities.

1. Banner grab with netcat:
   ```bash
   nc -vn -w 5 TARGET 25
   ```

2. Banner grab multiple hosts:
   ```bash
   while read host; do
     echo -n "$host: "
     echo "QUIT" | nc -vn -w 5 "$host" 25 2>/dev/null | head -1
   done < smtp-hosts.txt > smtp-banners.txt
   ```

3. Detailed SMTP enumeration with Nmap:
   ```bash
   nmap -sV -sC -p 25,465,587 --script "smtp-*" -oA smtp-enum TARGET
   ```

4. Enumerate SMTP commands with EHLO/HELO:
   ```bash
   echo -e "EHLO test.com\r\nQUIT\r" | nc -w 5 TARGET 25
   ```

5. Nmap SMTP commands enumeration:
   ```bash
   nmap -p 25 --script smtp-commands TARGET
   ```

6. Check for NTLM authentication information leak:
   ```bash
   nmap -p 25,587 --script smtp-ntlm-info TARGET
   ```
   This may reveal internal hostname, domain name, and server OS version.

7. Use swaks for detailed EHLO response:
   ```bash
   swaks --to test@TARGET.com --server TARGET --quit-after EHLO
   ```

### Phase 3 -- User Enumeration

Enumerate valid email addresses using SMTP commands.

1. VRFY-based user enumeration:
   ```bash
   smtp-user-enum -M VRFY -U usernames.txt -t TARGET
   ```

2. RCPT TO-based user enumeration:
   ```bash
   smtp-user-enum -M RCPT -U usernames.txt -t TARGET -D TARGET.com
   ```

3. EXPN-based user enumeration (mailing list expansion):
   ```bash
   smtp-user-enum -M EXPN -U usernames.txt -t TARGET
   ```

4. Manual VRFY enumeration:
   ```bash
   telnet TARGET 25
   HELO test.com
   VRFY admin
   VRFY root
   VRFY postmaster
   VRFY john.smith
   QUIT
   ```

5. Manual RCPT TO enumeration:
   ```bash
   telnet TARGET 25
   HELO test.com
   MAIL FROM:<test@test.com>
   RCPT TO:<admin@TARGET.com>
   RCPT TO:<root@TARGET.com>
   RCPT TO:<info@TARGET.com>
   RCPT TO:<john.smith@TARGET.com>
   QUIT
   ```
   Responses: 250 = valid, 550 = invalid, 452 = too many recipients.

6. Nmap SMTP user enumeration:
   ```bash
   nmap -p 25 --script smtp-enum-users \
     --script-args smtp-enum-users.methods="{VRFY,EXPN,RCPT}" TARGET
   ```

7. Metasploit SMTP enumeration:
   ```bash
   msfconsole -q -x "
   use auxiliary/scanner/smtp/smtp_enum
   set RHOSTS TARGET
   set USER_FILE /usr/share/wordlists/metasploit/unix_users.txt
   run
   exit
   "
   ```

8. Large-scale RCPT TO enumeration with timing control:
   ```bash
   smtp-user-enum -M RCPT -U large-userlist.txt -t TARGET -D TARGET.com \
     -f sender@test.com -w 2
   ```

### Phase 4 -- Open Relay and Configuration Testing

Test for mail relay misconfigurations and transport security issues.

1. Test for open relay with Nmap:
   ```bash
   nmap -p 25 --script smtp-open-relay TARGET
   ```

2. Test for open relay with swaks:
   ```bash
   swaks --to external@example.com --from test@TARGET.com \
     --server TARGET --header "Subject: Open Relay Test"
   ```

3. Manual open relay test:
   ```bash
   telnet TARGET 25
   HELO test.com
   MAIL FROM:<external@attacker.com>
   RCPT TO:<external@external.com>
   DATA
   Subject: Relay Test
   This is a relay test.
   .
   QUIT
   ```
   If the server accepts the message for delivery between two external addresses,
   it is an open relay.

4. Test STARTTLS support:
   ```bash
   openssl s_client -starttls smtp -connect TARGET:25
   openssl s_client -starttls smtp -connect TARGET:587
   ```

5. Test implicit TLS (SMTPS) on port 465:
   ```bash
   openssl s_client -connect TARGET:465
   ```

6. Enumerate TLS cipher suites:
   ```bash
   nmap -p 25,465,587 --script ssl-enum-ciphers TARGET
   ```

7. Check for SMTP authentication methods:
   ```bash
   echo -e "EHLO test.com\r\nQUIT\r" | nc -w 5 TARGET 587 \
     | grep -i "AUTH"
   ```
   Common methods: PLAIN, LOGIN, CRAM-MD5, NTLM, GSSAPI.

8. Test SMTP authentication brute-force (with authorization):
   ```bash
   hydra -L users.txt -P passwords.txt smtp://TARGET -s 587 -V
   ```

### Phase 5 -- Advanced SMTP Intelligence

Extract additional information from SMTP server interactions.

1. Check for email address catch-all configuration:
   ```bash
   # Send to a random, unlikely address
   swaks --to randomnonexistent123456@TARGET.com --from test@test.com \
     --server TARGET --quit-after RCPT
   ```
   If accepted, the server has a catch-all; user enumeration via RCPT TO will not work.

2. Analyze email headers from test messages:
   ```bash
   swaks --to valid@TARGET.com --from test@test.com --server TARGET \
     --header "Subject: Header Test" --body "Test"
   # Examine received headers for internal routing information
   ```

3. Check for mail server software via HELP command:
   ```bash
   echo -e "EHLO test.com\r\nHELP\r\nQUIT\r" | nc -w 5 TARGET 25
   ```

4. Test for SMTP command pipelining:
   ```bash
   echo -e "EHLO test.com\r" | nc -w 5 TARGET 25 | grep -i "PIPELINING"
   ```

5. Identify greylisting or tarpitting:
   ```bash
   # Time the response to RCPT TO commands
   time echo -e "EHLO test.com\r\nMAIL FROM:<test@test.com>\r\nRCPT TO:<admin@TARGET.com>\r\nQUIT\r" \
     | nc -w 30 TARGET 25
   ```

6. Check for size limits:
   ```bash
   echo -e "EHLO test.com\r" | nc -w 5 TARGET 25 | grep -i "SIZE"
   ```

7. Identify if server is behind a spam filter / gateway:
   ```bash
   # Compare MX record IP with SMTP banner hostname
   # Discrepancies may indicate a mail gateway (Proofpoint, Mimecast, Barracuda)
   dig +short MX TARGET.com
   dig +short $(dig +short MX TARGET.com | awk '{print $2}')
   ```

## Quick Reference

| Task                        | Command / Tool                                        |
|-----------------------------|-------------------------------------------------------|
| MX record lookup            | `dig +short MX TARGET.com`                            |
| SPF record check            | `dig +short TXT TARGET.com \| grep spf`              |
| SMTP banner grab            | `nc -vn -w 5 TARGET 25`                              |
| VRFY enumeration            | `smtp-user-enum -M VRFY -U users.txt -t TARGET`      |
| RCPT TO enumeration         | `smtp-user-enum -M RCPT -U users.txt -t TARGET`      |
| Open relay test             | `nmap -p 25 --script smtp-open-relay TARGET`          |
| STARTTLS test               | `openssl s_client -starttls smtp -connect TARGET:25`  |
| All SMTP NSE scripts        | `nmap --script "smtp-*" -p 25 TARGET`                 |
| SMTP auth brute force       | `hydra -L users.txt -P pass.txt smtp://TARGET`       |
| NTLM info leak              | `nmap --script smtp-ntlm-info -p 25 TARGET`          |

## Constraints

- SMTP user enumeration may be noisy and trigger intrusion detection systems.
- Many modern SMTP servers disable VRFY and EXPN; fall back to RCPT TO method.
- Open relay testing should send mail only to addresses you control.
- Brute-force authentication may trigger account lockouts; test conservatively.
- SMTP connections from untrusted sources may be rate-limited or greylisted.
- Catch-all configurations make RCPT TO enumeration unreliable.
- Some SMTP servers return 250 for all RCPT TO queries regardless of validity.
- SMTP authentication brute-forcing on port 587 requires STARTTLS first.
- Excessive SMTP testing may result in your source IP being blacklisted.
- Do not actually send phishing emails during the reconnaissance phase.
- SPF, DKIM, and DMARC analysis is passive and does not require authorization.
