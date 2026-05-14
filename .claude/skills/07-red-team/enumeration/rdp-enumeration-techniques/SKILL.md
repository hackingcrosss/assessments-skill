---
name: rdp-enumeration-techniques
description: >
  RDP fingerprinting (rdp-sec-check), NLA configuration detection, encryption
  level testing, CredSSP/NLA enumeration, BlueKeep vulnerability checking, RDP
  certificate analysis, NTLMv2 hash capture via RDP. Use when performing
  detailed RDP service enumeration.
---

# RDP Enumeration Techniques

## Purpose

Perform detailed enumeration of Remote Desktop Protocol (RDP) services to
fingerprint configurations, assess encryption and authentication settings,
identify known vulnerabilities (such as BlueKeep), analyze RDP certificates
for information disclosure, and test for NTLMv2 hash capture opportunities.
RDP is a primary remote access protocol in Windows environments, and
thorough enumeration reveals security weaknesses including missing patches,
weak encryption, certificate misconfigurations, and authentication bypass
vectors.

## Prerequisites

- Network access to target RDP port (TCP 3389, or custom ports)
- Tools installed: nmap, rdp-sec-check, rdesktop, xfreerdp, ncrack, hydra,
  crowbar, metasploit framework, Responder (for hash capture), seth
- Knowledge of RDP security layers (Standard RDP Security, TLS, CredSSP/NLA)
- Understanding of RDP encryption levels (Low, Client Compatible, High, FIPS)
- Target IP addresses or ranges

## Core Workflow

### Phase 1: RDP Service Discovery and Fingerprinting

Identify hosts running RDP services and gather configuration details.

1. Scan for RDP services:
   ```
   nmap -p 3389 --open -sV -oA rdp-discovery <target-range>
   ```

2. Scan for non-standard RDP ports:
   ```
   nmap -p 3389,3390,3391,13389 --open -sV <target-range>
   ```

3. RDP fingerprinting with nmap scripts:
   ```
   nmap -p 3389 --script rdp-ntlm-info -oN rdp-ntlm-info.txt <target>
   ```

4. Extract detailed RDP information (hostname, domain, OS):
   ```
   nmap -p 3389 --script rdp-ntlm-info <target>
   ```
   This reveals: NetBIOS computer name, NetBIOS domain name, DNS computer name,
   DNS domain name, DNS tree name, OS version, product version, and build number.

5. RDP protocol enumeration:
   ```
   nmap -p 3389 --script rdp-enum-encryption -oN rdp-encryption.txt <target>
   ```

6. Comprehensive RDP security check with rdp-sec-check:
   ```
   rdp-sec-check <target>:3389
   ```

7. Test RDP connectivity with xfreerdp:
   ```
   xfreerdp /v:<target> /port:3389 /cert:ignore /auth-only 2>&1 | head -20
   ```

### Phase 2: NLA and Authentication Configuration Detection

Determine Network Level Authentication requirements and security settings.

1. Check NLA (CredSSP) requirement:
   ```
   rdp-sec-check <target>:3389 | grep -i "NLA\|CredSSP"
   ```

2. Nmap CredSSP detection:
   ```
   nmap -p 3389 --script rdp-enum-encryption <target> | grep -i "CredSSP"
   ```

3. Test if NLA can be bypassed:
   ```
   xfreerdp /v:<target> /u:"" /p:"" /cert:ignore /auth-only 2>&1
   ```

4. Check for RDP security layer (non-NLA, non-TLS legacy mode):
   ```
   rdp-sec-check <target>:3389 | grep "PROTOCOL_RDP"
   ```

5. Test authentication with specific protocol:
   ```
   xfreerdp /v:<target> /u:<username> /p:<password> /cert:ignore \
     /sec:nla 2>&1 | head -30
   xfreerdp /v:<target> /u:<username> /p:<password> /cert:ignore \
     /sec:tls 2>&1 | head -30
   xfreerdp /v:<target> /u:<username> /p:<password> /cert:ignore \
     /sec:rdp 2>&1 | head -30
   ```

6. Determine supported security protocols via rdp-sec-check output:
   - PROTOCOL_RDP: Standard RDP Security (weakest, MITM vulnerable)
   - PROTOCOL_SSL: TLS encryption
   - PROTOCOL_HYBRID: NLA (CredSSP + TLS)
   - PROTOCOL_HYBRID_EX: Enhanced NLA with early user auth

7. Check for restricted admin mode (pass-the-hash capable):
   ```
   xfreerdp /v:<target> /u:<username> /pth:<ntlm-hash> /cert:ignore 2>&1
   ```

### Phase 3: RDP Encryption Level Assessment

Evaluate the encryption strength of RDP connections.

1. Enumerate encryption levels:
   ```
   rdp-sec-check <target>:3389 | grep -i "encryption"
   ```

2. Encryption levels explained:
   - ENCRYPTION_LEVEL_NONE: No encryption (critical finding)
   - ENCRYPTION_LEVEL_LOW: Only client-to-server encrypted
   - ENCRYPTION_LEVEL_CLIENT_COMPATIBLE: Both directions, 56/128-bit
   - ENCRYPTION_LEVEL_HIGH: Both directions, maximum strength
   - ENCRYPTION_LEVEL_FIPS: FIPS 140-1 compliant

3. Check for 40-bit encryption (legacy):
   ```
   rdp-sec-check <target>:3389 | grep "40"
   ```

4. Nmap RDP encryption enumeration:
   ```
   nmap -p 3389 --script rdp-enum-encryption -oN rdp-enc-detail.txt <target>
   ```

5. Verify TLS version support:
   ```
   nmap -p 3389 --script ssl-enum-ciphers -oN rdp-tls.txt <target>
   ```

6. Check for SSL/TLS vulnerabilities on RDP:
   ```
   nmap -p 3389 --script ssl-heartbleed,ssl-poodle,ssl-ccs-injection <target>
   ```

### Phase 4: Vulnerability Assessment

Check for known RDP vulnerabilities.

1. BlueKeep (CVE-2019-0708) vulnerability check:
   ```
   nmap -p 3389 --script rdp-vuln-ms12-020 <target>
   ```

2. Metasploit BlueKeep scanner:
   ```
   msfconsole -q -x "use auxiliary/scanner/rdp/cve_2019_0708_bluekeep; \
     set RHOSTS <target>; run; exit"
   ```

3. MS12-020 (pre-BlueKeep RDP vulnerability) check:
   ```
   nmap -p 3389 --script rdp-vuln-ms12-020 -oN rdp-ms12-020.txt <target>
   ```

4. Metasploit MS12-020 check:
   ```
   msfconsole -q -x "use auxiliary/scanner/rdp/ms12_020_check; \
     set RHOSTS <target>; run; exit"
   ```

5. Check for DejaBlue (CVE-2019-1181/1182):
   ```
   # Version-based detection from rdp-ntlm-info output
   nmap -p 3389 --script rdp-ntlm-info <target>
   # Compare build number against patched versions
   ```

6. Check for RDP over UDP (UDP 3389):
   ```
   nmap -sU -p 3389 <target>
   ```

7. Batch vulnerability scan across a range:
   ```
   nmap -p 3389 --script "rdp-vuln-*" -oA rdp-vulns <target-range>
   ```

### Phase 5: RDP Certificate Analysis

Extract and analyze RDP server certificates for information disclosure.

1. Retrieve RDP certificate with openssl:
   ```
   echo | openssl s_client -connect <target>:3389 2>/dev/null | \
     openssl x509 -noout -text
   ```

2. Extract certificate subject and issuer:
   ```
   echo | openssl s_client -connect <target>:3389 2>/dev/null | \
     openssl x509 -noout -subject -issuer
   ```

3. Check certificate validity dates:
   ```
   echo | openssl s_client -connect <target>:3389 2>/dev/null | \
     openssl x509 -noout -dates
   ```

4. Extract Subject Alternative Names (potential hostnames):
   ```
   echo | openssl s_client -connect <target>:3389 2>/dev/null | \
     openssl x509 -noout -ext subjectAltName
   ```

5. Check for self-signed certificates:
   ```
   echo | openssl s_client -connect <target>:3389 2>/dev/null | \
     openssl x509 -noout -subject -issuer | \
     awk -F'=' '/subject/{s=$NF}/issuer/{i=$NF}END{if(s==i)print "Self-signed"}'
   ```

6. Nmap SSL certificate extraction:
   ```
   nmap -p 3389 --script ssl-cert -oN rdp-cert.txt <target>
   ```

7. Batch certificate analysis across range:
   ```
   for host in $(cat rdp-hosts.txt); do
     echo "=== ${host} ==="
     echo | openssl s_client -connect ${host}:3389 2>/dev/null | \
       openssl x509 -noout -subject -dates 2>/dev/null
   done > rdp-certs-all.txt
   ```

### Phase 6: NTLMv2 Hash Capture via RDP

Capture NTLM authentication hashes through RDP connection manipulation.

1. Use seth for RDP MITM and hash capture:
   ```
   seth <interface> <attacker-ip> <target> <rdp-server>
   ```

2. Responder for NTLM hash capture (if RDP triggers NTLM auth):
   ```
   responder -I <interface> -rdv
   ```

3. Capture RDP authentication with PyRDP:
   ```
   pyrdp-mitm <target>:3389 -o /tmp/rdp-capture/
   ```

4. Analyze captured NTLM hashes:
   ```
   # NTLMv2 hashes captured by seth/Responder can be cracked:
   hashcat -m 5600 captured-hashes.txt wordlist.txt
   ```

5. RDP credential brute-forcing (rate-limited approach):
   ```
   crowbar -b rdp -s <target>/32 -u <username> -C passwords.txt -n 1
   ```

6. Hydra RDP brute-force:
   ```
   hydra -l <username> -P passwords.txt rdp://<target> -t 1 -W 5
   ```

7. Ncrack RDP brute-force:
   ```
   ncrack -vv --user <username> -P passwords.txt rdp://<target>
   ```

## Quick Reference

| Task                              | Command                                           |
|-----------------------------------|---------------------------------------------------|
| Discover RDP hosts                | `nmap -p 3389 --open <range>`                     |
| Full RDP security check           | `rdp-sec-check <target>:3389`                     |
| NTLM info extraction              | `nmap -p3389 --script rdp-ntlm-info <target>`     |
| Encryption enumeration            | `nmap -p3389 --script rdp-enum-encryption <target>` |
| BlueKeep check                    | `auxiliary/scanner/rdp/cve_2019_0708_bluekeep`    |
| MS12-020 check                    | `nmap -p3389 --script rdp-vuln-ms12-020 <target>` |
| Certificate extraction            | `openssl s_client -connect <target>:3389`         |
| RDP brute-force                   | `crowbar -b rdp -s <target>/32 -u user -C pass.txt` |
| NLA test                          | `xfreerdp /v:<target> /sec:nla /cert:ignore`      |
| RDP MITM                          | `seth <iface> <attacker> <victim> <server>`       |

## Constraints

- Always operate within the authorized scope of engagement.
- RDP brute-forcing will trigger account lockout; respect lockout policies and
  use minimal attempt rates.
- BlueKeep exploitation can cause system crashes (Blue Screen of Death); the
  scanner module is safe, but the exploit module should only be used against
  test systems.
- MS12-020 checks can occasionally cause target instability on unpatched systems.
- RDP MITM attacks (seth, PyRDP) require network positioning (ARP spoofing or
  similar) and may disrupt legitimate sessions.
- NTLMv2 hash capture requires active MITM positioning in the network.
- Certificate analysis may reveal internal domain names and hostnames; protect
  this information in reports.
- Rate-limit all brute-force attempts to avoid service disruption.
- Document all findings including NLA status, encryption levels, certificate
  details, and vulnerability states.
- Some RDP configurations may require specific xfreerdp flags for connectivity.
