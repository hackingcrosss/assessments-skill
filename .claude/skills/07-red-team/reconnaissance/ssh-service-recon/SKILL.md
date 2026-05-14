---
name: ssh-service-recon
description: >
  SSH banner grabbing, ssh-audit for cipher/key analysis, authorized_keys discovery, SSH
  version vulnerabilities, key fingerprint comparison, SSH agent forwarding detection.
  Use when enumerating SSH services or assessing SSH configuration security.
---

# SSH Service Reconnaissance

## Purpose

Enumerate and assess Secure Shell (SSH) services to identify software versions, evaluate
cryptographic configurations, detect weak algorithms, discover authentication methods,
and identify known vulnerabilities. SSH is ubiquitous on Linux/Unix systems and increasingly
common on Windows. Weak SSH configurations enable downgrade attacks, key-based attacks,
and credential exploitation. This skill provides a systematic approach to SSH service
assessment.

## Prerequisites

- **ssh-audit**: SSH server and client configuration auditor
  - Install: `pip3 install ssh-audit`
- **Nmap**: With SSH NSE scripts
  - Install: `apt install nmap`
- **Hydra**: For SSH brute-force testing
  - Install: `apt install hydra`
- **Medusa**: Parallel SSH brute-force
  - Install: `apt install medusa`
- **ssh-keyscan**: SSH key fingerprint scanner (included with OpenSSH)
- **openssl**: For certificate-based SSH analysis
- **netcat/ncat**: For raw banner grabbing
- **Metasploit Framework**: For SSH auxiliary modules
- Authorization to test target SSH services

## Core Workflow

### Phase 1 -- SSH Service Discovery

Locate SSH services across the target environment.

1. Scan for SSH on standard and common alternate ports:
   ```bash
   nmap -sV -p 22,2222,2200,22222,830 --open -oA ssh-discovery TARGET_RANGE
   ```

2. Discover SSH on non-standard ports:
   ```bash
   nmap -sV -p- --open -oA ssh-allports TARGET_HOST \
     | grep -i "ssh"
   ```

3. Fast SSH discovery across large ranges:
   ```bash
   masscan TARGET_RANGE -p 22 --rate 10000 -oG ssh-masscan.gnmap
   ```

4. Extract SSH hosts from results:
   ```bash
   grep "22/open" ssh-discovery.gnmap | awk '{print $2}' > ssh-hosts.txt
   ```

5. Banner grab with netcat:
   ```bash
   nc -vn -w 5 TARGET 22
   ```
   Typical banner: `SSH-2.0-OpenSSH_8.9p1 Ubuntu-3ubuntu0.4`

6. Batch banner grab:
   ```bash
   while read host; do
     echo -n "$host: "
     echo "" | nc -vn -w 3 "$host" 22 2>/dev/null | head -1
   done < ssh-hosts.txt > ssh-banners.txt
   ```

### Phase 2 -- SSH Configuration Audit

Analyze SSH server cryptographic configuration and identify weaknesses.

1. Run ssh-audit for comprehensive analysis:
   ```bash
   ssh-audit TARGET
   ```
   ssh-audit evaluates: key exchange algorithms, host key algorithms, encryption
   ciphers, MAC algorithms, and provides security ratings.

2. Run ssh-audit in JSON mode for parsing:
   ```bash
   ssh-audit --json TARGET > ssh-audit-results.json
   ```

3. Audit multiple hosts:
   ```bash
   while read host; do
     echo "=== $host ==="
     ssh-audit "$host" 2>/dev/null
     echo ""
   done < ssh-hosts.txt > ssh-audit-all.txt
   ```

4. Check for specific weak algorithms:
   ```bash
   ssh-audit TARGET 2>/dev/null | grep -iE "fail|warn|WARN|FAIL"
   ```

5. Nmap SSH algorithms enumeration:
   ```bash
   nmap -p 22 --script ssh2-enum-algos TARGET
   ```

6. Check SSH host key types and sizes:
   ```bash
   ssh-keyscan -t rsa,ecdsa,ed25519 TARGET 2>/dev/null
   ```

7. Get SSH host key fingerprints:
   ```bash
   ssh-keyscan TARGET 2>/dev/null | ssh-keygen -lf -
   ```

8. Compare host key fingerprints across hosts (detect shared keys):
   ```bash
   while read host; do
     echo -n "$host: "
     ssh-keyscan "$host" 2>/dev/null | ssh-keygen -lf - 2>/dev/null
   done < ssh-hosts.txt > ssh-fingerprints.txt
   # Sort and find duplicates
   sort -t: -k2 ssh-fingerprints.txt | uniq -D -f1
   ```

### Phase 3 -- Authentication Method Enumeration

Determine which authentication methods the SSH server accepts.

1. Enumerate authentication methods with Nmap:
   ```bash
   nmap -p 22 --script ssh-auth-methods TARGET
   ```

2. Enumerate authentication methods for specific user:
   ```bash
   nmap -p 22 --script ssh-auth-methods \
     --script-args="ssh.user=root" TARGET
   ```

3. Test authentication methods manually:
   ```bash
   ssh -v -o PreferredAuthentications=none user@TARGET 2>&1 \
     | grep "Authentications that can continue"
   ```

4. Check if password authentication is enabled:
   ```bash
   ssh -v -o PreferredAuthentications=password -o PubkeyAuthentication=no \
     testuser@TARGET 2>&1 | grep -i "password"
   ```

5. Check if keyboard-interactive authentication is enabled:
   ```bash
   ssh -v -o PreferredAuthentications=keyboard-interactive \
     testuser@TARGET 2>&1 | grep -i "keyboard"
   ```

6. Check for SSH certificate-based authentication:
   ```bash
   ssh-keyscan -t rsa-cert-v01@openssh.com TARGET 2>/dev/null
   ```

7. Detect SSH agent forwarding on compromised hosts:
   ```bash
   # On a compromised host, check for forwarded agents
   ls -la /tmp/ssh-*/
   env | grep SSH_AUTH_SOCK
   ssh-add -l  # List forwarded keys
   ```

8. Metasploit SSH enumeration:
   ```bash
   msfconsole -q -x "
   use auxiliary/scanner/ssh/ssh_version
   set RHOSTS TARGET_RANGE
   run
   use auxiliary/scanner/ssh/ssh_enumusers
   set RHOSTS TARGET
   set USER_FILE /usr/share/wordlists/metasploit/unix_users.txt
   run
   exit
   "
   ```

### Phase 4 -- Vulnerability Assessment

Identify known SSH vulnerabilities based on version and configuration.

1. Check for user enumeration vulnerability (CVE-2018-15473):
   ```bash
   # OpenSSH < 7.7 is vulnerable
   nmap -p 22 --script ssh-enum-users \
     --script-args userdb=/usr/share/wordlists/metasploit/unix_users.txt TARGET
   ```

2. Check for Terrapin attack (CVE-2023-48795):
   ```bash
   ssh-audit TARGET 2>/dev/null | grep -i "terrapin"
   # Affected if ChaCha20-Poly1305 or CBC-EtM ciphers are offered
   ```

3. Check for libssh authentication bypass (CVE-2018-10933):
   ```bash
   nmap -p 22 --script ssh-auth-methods TARGET
   # Check banner for "libssh" instead of "OpenSSH"
   ```

4. Search for version-specific vulnerabilities:
   ```bash
   # Extract version from banner
   VERSION=$(echo "" | nc -w 3 TARGET 22 | head -1)
   echo "Detected: $VERSION"
   searchsploit "OpenSSH" 2>/dev/null | head -20
   ```

5. Check for weak host keys (Debian OpenSSL bug):
   ```bash
   # Affects Debian/Ubuntu systems from 2006-2008
   ssh-keyscan TARGET 2>/dev/null > target-hostkey.pub
   # Compare against known weak keys database
   ```

6. Test for CBC cipher vulnerability:
   ```bash
   ssh -v -o Ciphers=aes128-cbc testuser@TARGET 2>&1 \
     | grep "cipher"
   ```

7. Check for deprecated algorithms:
   ```bash
   ssh-audit TARGET 2>/dev/null \
     | grep -iE "diffie-hellman-group1-sha1|ssh-rsa|ssh-dss|arcfour|3des-cbc|blowfish-cbc"
   ```

8. Nmap comprehensive SSH vulnerability scan:
   ```bash
   nmap -p 22 --script "ssh-*" -oA ssh-vuln-scan TARGET
   ```

### Phase 5 -- Credential Testing

Test for weak SSH credentials (only with explicit authorization).

1. Test common default credentials:
   ```bash
   hydra -L ssh-users.txt -P ssh-passwords.txt ssh://TARGET -t 4 -V
   ```

2. Test with a single known username:
   ```bash
   hydra -l root -P /usr/share/wordlists/rockyou.txt ssh://TARGET -t 4 -V -f
   ```

3. Password spraying across multiple hosts:
   ```bash
   hydra -L users.txt -p 'Password123!' -M ssh-hosts.txt ssh -t 4
   ```

4. Medusa SSH brute-force:
   ```bash
   medusa -h TARGET -U users.txt -P passwords.txt -M ssh -t 4 -f
   ```

5. Test SSH key authentication with found keys:
   ```bash
   # If private keys were discovered during the engagement
   ssh -i found_key -o StrictHostKeyChecking=no user@TARGET
   ```

6. NetExec SSH authentication testing:
   ```bash
   netexec ssh TARGET -u users.txt -p passwords.txt
   ```

7. Check for password reuse from other compromised services:
   ```bash
   netexec ssh ssh-hosts.txt -u 'compromised_user' -p 'compromised_password'
   ```

## Quick Reference

| Task                        | Command / Tool                                        |
|-----------------------------|-------------------------------------------------------|
| SSH discovery               | `nmap -sV -p 22,2222 --open TARGET_RANGE`            |
| Banner grab                 | `nc -vn -w 5 TARGET 22`                              |
| Full config audit           | `ssh-audit TARGET`                                    |
| Algorithm enumeration       | `nmap --script ssh2-enum-algos -p 22 TARGET`         |
| Host key fingerprint        | `ssh-keyscan TARGET \| ssh-keygen -lf -`             |
| Auth method enum            | `nmap --script ssh-auth-methods -p 22 TARGET`        |
| User enumeration            | `nmap --script ssh-enum-users -p 22 TARGET`          |
| Terrapin check              | `ssh-audit TARGET \| grep terrapin`                  |
| Brute force                 | `hydra -L users.txt -P pass.txt ssh://TARGET`        |
| Weak algorithm check        | `ssh-audit TARGET \| grep -i "fail\|warn"`           |

## Constraints

- SSH brute-force testing may trigger account lockouts and fail2ban rules.
- User enumeration (CVE-2018-15473) only works on OpenSSH versions before 7.7.
- ssh-audit requires network access to the SSH port; results vary with server configuration.
- SSH honeypots (Cowrie, Kippo) may return misleading banners and accept any credentials.
- Rate limiting tools like fail2ban typically ban after 3-5 failed attempts.
- Key-based authentication cannot be brute-forced remotely without the private key.
- SSH agent forwarding detection requires access to the host (post-exploitation).
- Shared host key fingerprints may indicate VM cloning or configuration management issues.
- Deprecated algorithms (diffie-hellman-group1-sha1, ssh-dss) may still be required for
  legacy compatibility; note them but understand the context.
- Always check the password policy and lockout threshold before credential testing.
- Do not attempt to exploit SSH vulnerabilities during the reconnaissance phase.
