---
name: smtp-user-enumeration
description: >
  SMTP VRFY command user validation, EXPN mailing list expansion, RCPT TO
  enumeration, smtp-user-enum tool, timing-based enumeration, automated user
  discovery against SMTP servers. Use when enumerating valid email users via
  SMTP commands.
---

# SMTP User Enumeration

## Purpose

Enumerate valid user accounts on SMTP servers by leveraging built-in SMTP commands
(VRFY, EXPN, RCPT TO) and timing-based analysis. SMTP user enumeration can reveal
valid usernames, email addresses, and mailing list memberships that feed into
password spraying, phishing campaigns, and social engineering during penetration
tests. Many SMTP servers still respond differently to valid versus invalid
recipients, creating a reliable user enumeration vector.

## Prerequisites

- Network access to target SMTP ports (TCP 25, TCP 465, TCP 587)
- Tools installed: smtp-user-enum, nmap, telnet/nc, swaks, hydra,
  ismtp, metasploit framework
- Username wordlists (e.g., /usr/share/seclists/Usernames/)
- Target domain name and MX record information
- Understanding of SMTP response codes (250, 252, 450, 550, 551, 553)
- Knowledge of the target organization's email naming conventions

## Core Workflow

### Phase 1: SMTP Service Discovery and Fingerprinting

Identify SMTP servers and gather configuration details.

1. Scan for SMTP services:
   ```
   nmap -p 25,465,587 --open -sV -oA smtp-discovery <target-range>
   ```

2. Enumerate SMTP service details with nmap scripts:
   ```
   nmap -p 25 --script smtp-commands -oN smtp-commands.txt <target>
   ```

3. Look up MX records for the target domain:
   ```
   dig MX <target-domain>
   host -t MX <target-domain>
   ```

4. Banner grab the SMTP service:
   ```
   nc -nv <target> 25
   ```

5. Check for open relay (helps understand server configuration):
   ```
   nmap -p 25 --script smtp-open-relay -oN smtp-relay.txt <target>
   ```

6. Enumerate supported SMTP extensions (EHLO):
   ```
   nmap -p 25 --script smtp-commands --script-args smtp-commands.domain=<target-domain> <target>
   ```

7. Test STARTTLS support:
   ```
   nmap -p 25,587 --script smtp-ntlm-info -oN smtp-ntlm.txt <target>
   ```

### Phase 2: VRFY Command Enumeration

Use the SMTP VRFY command to validate individual usernames.

1. Manual VRFY testing via telnet:
   ```
   telnet <target> 25
   EHLO test.local
   VRFY root
   VRFY admin
   VRFY postmaster
   VRFY nonexistentuser12345
   QUIT
   ```

2. Automated VRFY enumeration with smtp-user-enum:
   ```
   smtp-user-enum -M VRFY -U /usr/share/seclists/Usernames/xato-net-10-million-usernames-dup.txt \
     -t <target> -p 25
   ```

3. VRFY with domain-qualified addresses:
   ```
   smtp-user-enum -M VRFY -U usernames.txt -D <target-domain> -t <target> -p 25
   ```

4. Nmap VRFY enumeration script:
   ```
   nmap -p 25 --script smtp-enum-users \
     --script-args smtp-enum-users.methods={VRFY} <target>
   ```

5. Analyze VRFY response codes:
   - 250: User exists and is valid
   - 252: Cannot verify, but will attempt delivery (user may exist)
   - 550: User does not exist
   - 502: VRFY command disabled
   - 503: Bad sequence of commands

### Phase 3: EXPN Command Enumeration

Use the SMTP EXPN command to expand mailing lists and discover members.

1. Manual EXPN testing via telnet:
   ```
   telnet <target> 25
   EHLO test.local
   EXPN all
   EXPN staff
   EXPN admin
   EXPN postmaster
   QUIT
   ```

2. Automated EXPN enumeration with smtp-user-enum:
   ```
   smtp-user-enum -M EXPN -U /usr/share/seclists/Usernames/Names/names.txt \
     -t <target> -p 25
   ```

3. Nmap EXPN enumeration:
   ```
   nmap -p 25 --script smtp-enum-users \
     --script-args smtp-enum-users.methods={EXPN} <target>
   ```

4. Common mailing list names to test:
   ```
   all, staff, employees, team, engineering, sales, hr, finance,
   helpdesk, support, admins, sysadmin, it, security, management,
   executives, board, developers, ops, devops
   ```

5. Analyze EXPN response codes:
   - 250: Mailing list expanded successfully (members listed)
   - 550: Mailing list does not exist
   - 502: EXPN command disabled

### Phase 4: RCPT TO Enumeration

Use the RCPT TO command to determine valid recipients, the most commonly
available method as VRFY/EXPN are often disabled.

1. Manual RCPT TO testing via telnet:
   ```
   telnet <target> 25
   EHLO test.local
   MAIL FROM:<test@test.local>
   RCPT TO:<admin@target-domain>
   RCPT TO:<root@target-domain>
   RCPT TO:<nonexistent12345@target-domain>
   RSET
   QUIT
   ```

2. Automated RCPT TO enumeration with smtp-user-enum:
   ```
   smtp-user-enum -M RCPT -U /usr/share/seclists/Usernames/Names/names.txt \
     -D <target-domain> -t <target> -p 25
   ```

3. Nmap RCPT TO enumeration:
   ```
   nmap -p 25 --script smtp-enum-users \
     --script-args smtp-enum-users.methods={RCPT},smtp-enum-users.domain=<target-domain> <target>
   ```

4. RCPT TO with swaks (Swiss Army Knife for SMTP):
   ```
   swaks --to <user>@<target-domain> --from test@test.local \
     --server <target> --port 25 --quit-after RCPT
   ```

5. Batch RCPT TO testing with swaks:
   ```
   for user in $(cat usernames.txt); do
     swaks --to ${user}@<target-domain> --from test@test.local \
       --server <target> --quit-after RCPT 2>&1 | grep -E "RCPT|250|550"
   done
   ```

6. Analyze RCPT TO response codes:
   - 250: Recipient accepted (user exists)
   - 450: Mailbox unavailable (temporary, user may exist)
   - 550: Mailbox does not exist
   - 551: User not local
   - 553: Mailbox name not allowed

### Phase 5: Timing-Based and Advanced Enumeration

Detect valid users through response time differences and other indirect methods.

1. Measure response time differences:
   ```
   time swaks --to validuser@<target-domain> --server <target> --quit-after RCPT
   time swaks --to invaliduser@<target-domain> --server <target> --quit-after RCPT
   ```

2. Automated timing analysis (compare response patterns):
   ```
   for user in $(cat usernames.txt); do
     START=$(date +%s%N)
     swaks --to ${user}@<target-domain> --server <target> \
       --quit-after RCPT 2>/dev/null
     END=$(date +%s%N)
     ELAPSED=$(( (END - START) / 1000000 ))
     echo "${user}: ${ELAPSED}ms"
   done | sort -t: -k2 -n
   ```

3. NTLM authentication information leak via SMTP:
   ```
   nmap -p 25,587 --script smtp-ntlm-info <target>
   ```

4. Metasploit SMTP enumeration module:
   ```
   msfconsole -q -x "use auxiliary/scanner/smtp/smtp_enum; \
     set RHOSTS <target>; set USER_FILE /usr/share/seclists/Usernames/Names/names.txt; \
     set UNIXONLY true; run; exit"
   ```

5. ismtp for multi-method enumeration:
   ```
   ismtp -h <target>:25 -e /usr/share/seclists/Usernames/Names/names.txt
   ```

### Phase 6: Post-Enumeration Analysis and Exploitation Preparation

Process discovered users and prepare for next attack phases.

1. Compile unique validated usernames:
   ```
   sort -u smtp-enum-results.txt > validated-users.txt
   ```

2. Generate email address formats for the domain:
   ```
   for user in $(cat validated-users.txt); do
     echo "${user}@<target-domain>"
     echo "${user}"
   done > email-targets.txt
   ```

3. Cross-reference with OSINT data (LinkedIn naming conventions):
   - first.last
   - flast
   - firstl
   - first_last

4. Prepare username list for password spraying:
   ```
   cat validated-users.txt | sort -u > spray-targets.txt
   ```

5. Test for catch-all configuration (to avoid false positives):
   ```
   swaks --to definitelynotarealuser98765@<target-domain> \
     --server <target> --quit-after RCPT
   ```
   If this returns 250, the server is a catch-all and RCPT TO enumeration
   is unreliable.

## Quick Reference

| Method         | Command                                                   |
|----------------|-----------------------------------------------------------|
| VRFY enum      | `smtp-user-enum -M VRFY -U users.txt -t <target>`        |
| EXPN enum      | `smtp-user-enum -M EXPN -U users.txt -t <target>`        |
| RCPT TO enum   | `smtp-user-enum -M RCPT -U users.txt -D dom -t <target>` |
| Nmap enum      | `nmap -p25 --script smtp-enum-users <target>`             |
| swaks test     | `swaks --to user@dom --server <target> --quit-after RCPT` |
| SMTP commands  | `nmap -p25 --script smtp-commands <target>`               |
| NTLM info      | `nmap -p25,587 --script smtp-ntlm-info <target>`         |
| MSF module     | `auxiliary/scanner/smtp/smtp_enum`                        |
| Open relay     | `nmap -p25 --script smtp-open-relay <target>`             |

## Constraints

- Always operate within the authorized scope of engagement.
- SMTP enumeration generates connection logs on the target mail server.
- High-volume enumeration may trigger rate limiting or IP-based blocks.
- Catch-all mail servers will accept any RCPT TO address, rendering RCPT TO
  enumeration ineffective; always test for catch-all configuration first.
- VRFY and EXPN commands are disabled on many modern mail servers.
- Some servers return 252 (ambiguous) for all VRFY queries regardless of validity.
- Timing-based enumeration requires baseline measurements and statistical analysis
  to be reliable; single-request timing is not conclusive.
- Cloud-hosted email (O365, Google Workspace) typically does not expose direct
  SMTP enumeration; use alternative methods for those environments.
- Rate-limit enumeration attempts to avoid service disruption.
- Document all validated accounts and methods used for the engagement report.
