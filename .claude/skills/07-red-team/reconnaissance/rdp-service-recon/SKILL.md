---
name: rdp-service-recon
description: >
  RDP enumeration with Nmap rdp-enum-encryption, NLA detection, RDP version identification,
  BlueKeep (CVE-2019-0708) checking, rdp-sec-check, NTLMv2 hash capture via RDP.
  Use when discovering or assessing RDP services.
---

# RDP Service Reconnaissance

## Purpose

Discover and assess Remote Desktop Protocol (RDP) services to identify server versions,
evaluate encryption and authentication configurations, detect critical vulnerabilities
such as BlueKeep, and assess Network Level Authentication (NLA) enforcement. RDP is a
primary remote access vector in Windows environments, and its misconfigurations represent
high-value findings in penetration tests.

## Prerequisites

- **Nmap**: With RDP NSE scripts
  - Install: `apt install nmap`
- **rdp-sec-check**: RDP security configuration scanner
  - Install: `cpan Encoding::BER` then clone from GitHub
  - Alternative: `git clone https://github.com/CiscoCXSecurity/rdp-sec-check.git`
- **xfreerdp** / **rdesktop**: RDP client tools
  - Install: `apt install freerdp2-x11 rdesktop`
- **Hydra**: For RDP brute-force testing
  - Install: `apt install hydra`
- **NetExec** (formerly CrackMapExec): Network exploitation framework
  - Install: `pip3 install netexec`
- **Crowbar**: RDP brute-force tool
  - Install: `pip3 install crowbar`
- **Metasploit Framework**: For BlueKeep and RDP auxiliary modules
- **Responder** / **ntlmrelayx**: For NTLM hash capture
- Authorization to test target RDP services

## Core Workflow

### Phase 1 -- RDP Service Discovery

Identify hosts with RDP services across the target environment.

1. Scan for RDP on standard and alternate ports:
   ```bash
   nmap -sV -p 3389,3390,3391,13389 --open -oA rdp-discovery TARGET_RANGE
   ```

2. Discover RDP on non-standard ports:
   ```bash
   nmap -sV -p- --open -oA rdp-allports TARGET_HOST \
     | grep -i "ms-wbt-server\|rdp"
   ```

3. Fast RDP discovery across large networks:
   ```bash
   masscan TARGET_RANGE -p 3389 --rate 10000 -oG rdp-masscan.gnmap
   ```

4. Discover RDP with NetExec:
   ```bash
   netexec rdp TARGET_RANGE
   ```

5. Extract RDP hosts:
   ```bash
   grep "3389/open" rdp-discovery.gnmap | awk '{print $2}' > rdp-hosts.txt
   ```

6. Verify RDP with connection attempt:
   ```bash
   xfreerdp /v:TARGET /port:3389 /cert:ignore +auth-only 2>&1 | head -5
   ```

### Phase 2 -- RDP Security Configuration Assessment

Evaluate encryption levels, authentication methods, and security layer negotiation.

1. Run rdp-sec-check for comprehensive assessment:
   ```bash
   perl rdp-sec-check.pl TARGET:3389
   ```
   This reports: supported security protocols (SSL, CredSSP, RDP), encryption levels
   (None, Low, Client Compatible, High, FIPS), and NLA status.

2. Nmap RDP encryption enumeration:
   ```bash
   nmap -p 3389 --script rdp-enum-encryption TARGET
   ```

3. Check for NLA (Network Level Authentication):
   ```bash
   nmap -p 3389 --script rdp-enum-encryption TARGET \
     | grep -i "CredSSP\|NLA"
   ```
   NLA requires credentials before establishing a session; its absence is a finding.

4. Detailed Nmap RDP enumeration:
   ```bash
   nmap -p 3389 --script "rdp-*" -oA rdp-enum TARGET
   ```

5. Extract NTLM information from RDP:
   ```bash
   nmap -p 3389 --script rdp-ntlm-info TARGET
   ```
   This may reveal: NetBIOS domain name, NetBIOS computer name, DNS domain name,
   DNS computer name, DNS tree name, OS version, and build number.

6. Test RDP security with xfreerdp negotiation:
   ```bash
   # Test TLS connection
   xfreerdp /v:TARGET /sec:tls /cert:ignore +auth-only 2>&1

   # Test NLA connection
   xfreerdp /v:TARGET /sec:nla /cert:ignore /u:test /p:test 2>&1

   # Test RDP security (legacy, weakest)
   xfreerdp /v:TARGET /sec:rdp /cert:ignore +auth-only 2>&1
   ```

7. Check TLS certificate details:
   ```bash
   openssl s_client -connect TARGET:3389 </dev/null 2>/dev/null \
     | openssl x509 -noout -text
   ```

8. Enumerate RDP via WMI (if credentials available):
   ```bash
   netexec rdp TARGET -u 'username' -p 'password'
   ```

### Phase 3 -- Vulnerability Assessment

Check for critical RDP vulnerabilities.

1. BlueKeep (CVE-2019-0708) detection with Nmap:
   ```bash
   nmap -p 3389 --script rdp-vuln-ms12-020 TARGET
   ```

2. BlueKeep detection with Metasploit:
   ```bash
   msfconsole -q -x "
   use auxiliary/scanner/rdp/cve_2019_0708_bluekeep
   set RHOSTS TARGET_RANGE
   set THREADS 10
   run
   exit
   "
   ```

3. MS12-020 (RDP DoS / pre-auth RCE) check:
   ```bash
   nmap -p 3389 --script rdp-vuln-ms12-020 TARGET
   ```

4. MS12-020 check with Metasploit:
   ```bash
   msfconsole -q -x "
   use auxiliary/scanner/rdp/ms12_020_check
   set RHOSTS TARGET_RANGE
   run
   exit
   "
   ```

5. DejaBlue (CVE-2019-1181/1182) assessment:
   ```bash
   # Affected: Windows 7 SP1 through Windows 10 / Server 2019
   # Check OS version from rdp-ntlm-info output
   nmap -p 3389 --script rdp-ntlm-info TARGET \
     | grep -i "Product_Version"
   ```

6. Check for RemoteFX vulnerabilities (CVE-2020-1210):
   ```bash
   # Identify if RemoteFX/GPU acceleration is enabled
   # Requires OS version mapping from NTLM info
   ```

7. Assess RDP Gateway exposure:
   ```bash
   nmap -sV -p 443,3391 --script ssl-enum-ciphers TARGET
   # RDP Gateway typically runs on port 443
   ```

8. Bulk vulnerability scan across all RDP hosts:
   ```bash
   nmap -p 3389 --script "rdp-vuln-*,rdp-enum-encryption,rdp-ntlm-info" \
     -iL rdp-hosts.txt -oA rdp-vuln-scan
   ```

### Phase 4 -- NTLM Hash Capture and Authentication Testing

Exploit RDP authentication for credential capture and testing.

1. Capture NTLMv2 hashes via RDP (requires MITM position or redirect):
   ```bash
   # Set up Responder to capture NTLM hashes
   responder -I eth0 -rdv

   # Or use a rogue RDP server
   # Metasploit capture module
   msfconsole -q -x "
   use auxiliary/server/capture/http_ntlm
   run
   exit
   "
   ```

2. Test RDP credentials with xfreerdp:
   ```bash
   xfreerdp /v:TARGET /u:'DOMAIN\username' /p:'password' /cert:ignore \
     +auth-only 2>&1
   ```
   Exit code 0 indicates successful authentication.

3. Test RDP credentials with NetExec:
   ```bash
   netexec rdp TARGET -u 'username' -p 'password' -d 'DOMAIN'
   ```

4. RDP brute-force with Hydra:
   ```bash
   hydra -L users.txt -P passwords.txt rdp://TARGET -t 4 -V
   ```

5. RDP brute-force with Crowbar:
   ```bash
   crowbar -b rdp -s TARGET/32 -U users.txt -C passwords.txt -n 4
   ```

6. RDP password spray across multiple hosts:
   ```bash
   netexec rdp rdp-hosts.txt -u users.txt -p 'Password123!' \
     --continue-on-success
   ```

7. Test pass-the-hash via RDP (restricted admin mode):
   ```bash
   xfreerdp /v:TARGET /u:'administrator' /pth:NTLM_HASH /cert:ignore
   ```
   Requires Restricted Admin mode enabled on target.

8. Verify local admin access via RDP:
   ```bash
   netexec rdp TARGET -u 'admin' -p 'password' --local-auth
   ```

### Phase 5 -- RDP Session Intelligence

Extract additional intelligence from RDP service interactions.

1. Screenshot RDP login screens (without authentication):
   ```bash
   nmap -p 3389 --script rdp-enum-encryption TARGET
   # Login screen may reveal: domain name, last logged-in user, custom banners
   ```

2. Identify Windows version from NTLM info:
   ```bash
   nmap -p 3389 --script rdp-ntlm-info TARGET -oX rdp-ntlm.xml
   # Parse Product_Version to determine Windows version:
   # 10.0.xxxxx = Windows 10/11 or Server 2016/2019/2022
   # 6.3.9600 = Windows 8.1 / Server 2012 R2
   # 6.1.7601 = Windows 7 SP1 / Server 2008 R2
   ```

3. Check for RDP clipboard sharing (data exfil vector):
   ```bash
   # This requires an authenticated session
   xfreerdp /v:TARGET /u:'user' /p:'pass' /cert:ignore \
     +clipboard 2>&1 | grep -i "cliprdr"
   ```

4. Check for RDP drive redirection:
   ```bash
   xfreerdp /v:TARGET /u:'user' /p:'pass' /cert:ignore \
     /drive:test,/tmp 2>&1 | grep -i "rdpdr"
   ```

5. Consolidate RDP findings:
   ```bash
   echo "=== RDP Reconnaissance Report ===" > rdp-report.txt
   echo "Hosts with RDP: $(wc -l < rdp-hosts.txt)" >> rdp-report.txt
   echo "" >> rdp-report.txt
   echo "Hosts without NLA:" >> rdp-report.txt
   grep -l "CredSSP.*not supported" rdp-enum-*.txt >> rdp-report.txt 2>/dev/null
   echo "" >> rdp-report.txt
   echo "BlueKeep Vulnerable:" >> rdp-report.txt
   grep -l "VULNERABLE" rdp-vuln-scan.nmap >> rdp-report.txt 2>/dev/null
   ```

## Quick Reference

| Task                        | Command / Tool                                        |
|-----------------------------|-------------------------------------------------------|
| RDP discovery               | `nmap -sV -p 3389 --open TARGET_RANGE`               |
| Security config check       | `rdp-sec-check.pl TARGET:3389`                       |
| Encryption enumeration      | `nmap --script rdp-enum-encryption -p 3389 TARGET`   |
| NTLM info extraction        | `nmap --script rdp-ntlm-info -p 3389 TARGET`         |
| BlueKeep check              | Metasploit `cve_2019_0708_bluekeep` scanner           |
| MS12-020 check              | `nmap --script rdp-vuln-ms12-020 -p 3389 TARGET`     |
| NLA detection               | `rdp-sec-check` or `rdp-enum-encryption` output      |
| Credential testing          | `netexec rdp TARGET -u user -p pass`                 |
| Brute force                 | `hydra -L users.txt -P pass.txt rdp://TARGET`        |
| Pass-the-hash               | `xfreerdp /v:TARGET /u:admin /pth:HASH`              |

## Constraints

- RDP brute-force triggers account lockouts quickly; check lockout policy first.
- BlueKeep exploitation is high-risk and may crash the target; scanning is safe.
- NLA prevents pre-authentication vulnerability exploitation (like BlueKeep).
- Restricted Admin mode for pass-the-hash is disabled by default on most systems.
- RDP connections are logged in Windows Event Logs (Event IDs 4624, 4625, 1149).
- Some organizations use RDP gateways that proxy all RDP traffic through HTTPS.
- RDP certificate warnings may indicate MITM or self-signed certificates.
- Network-level throttling may slow brute-force significantly.
- Multiple failed RDP logins generate security events visible to defenders.
- RDP session recording solutions may capture all activity; assume monitoring.
- Always document successful and failed authentication attempts for the report.
