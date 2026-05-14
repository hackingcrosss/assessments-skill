---
name: smb-service-recon
description: >
  SMB enumeration with enum4linux-ng, smbclient, CrackMapExec/NetExec, null session testing,
  share listing, SMB version detection, SMB signing check, user/group enumeration.
  Use when enumerating SMB/CIFS services, shares, or users.
---

# SMB Service Reconnaissance

## Purpose

Enumerate Server Message Block (SMB) and Common Internet File System (CIFS) services to
discover shared resources, users, groups, policies, and configuration weaknesses. SMB is
central to Windows networking and Active Directory environments, making it one of the most
valuable services to enumerate during penetration tests. Misconfigurations such as null
sessions, open shares, and disabled SMB signing are common and exploitable.

## Prerequisites

- **enum4linux-ng**: Next-generation SMB enumeration tool
  - Install: `pip3 install enum4linux-ng`
- **smbclient**: SMB client from Samba suite
  - Install: `apt install smbclient`
- **NetExec** (formerly CrackMapExec): Network service exploitation tool
  - Install: `pip3 install netexec`
- **smbmap**: SMB share enumeration and access checker
  - Install: `pip3 install smbmap`
- **Nmap**: With SMB NSE scripts
  - Install: `apt install nmap`
- **rpcclient**: RPC client for Windows enumeration
  - Install: `apt install smbclient` (includes rpcclient)
- **Impacket**: Python network protocol library
  - Install: `pip3 install impacket`
- **nbtscan**: NetBIOS scanner
  - Install: `apt install nbtscan`
- Authorization to test target SMB services

## Core Workflow

### Phase 1 -- SMB Service Discovery

Identify hosts running SMB services in the target environment.

1. Scan for SMB on standard ports:
   ```bash
   nmap -sV -p 139,445 --open -oA smb-discovery TARGET_RANGE
   ```

2. NetBIOS name scan for Windows hosts:
   ```bash
   nbtscan -r TARGET_RANGE
   ```

3. Discover SMB hosts with NetExec:
   ```bash
   netexec smb TARGET_RANGE
   ```
   This outputs hostname, domain, SMB version, and signing status.

4. Extract SMB hosts from scan results:
   ```bash
   grep "445/open" smb-discovery.gnmap | awk '{print $2}' > smb-hosts.txt
   ```

5. Identify SMB version with Nmap:
   ```bash
   nmap -p 445 --script smb-protocols TARGET
   ```

6. Check for SMBv1 (legacy, vulnerable):
   ```bash
   nmap -p 445 --script smb-protocols TARGET \
     | grep -i "SMBv1\|NT LM 0.12"
   ```

### Phase 2 -- Null Session and Anonymous Access Testing

Test whether the target permits unauthenticated SMB access.

1. Test null session with smbclient:
   ```bash
   smbclient -L //TARGET -N
   ```

2. Test null session with rpcclient:
   ```bash
   rpcclient -U "" -N TARGET
   # If connected, try:
   # srvinfo
   # enumdomusers
   # enumdomgroups
   # querydispinfo
   # netshareenum
   ```

3. Test null session with NetExec:
   ```bash
   netexec smb TARGET -u '' -p ''
   netexec smb TARGET -u 'guest' -p ''
   ```

4. Test null session with smbmap:
   ```bash
   smbmap -H TARGET -u null
   smbmap -H TARGET -u '' -p ''
   smbmap -H TARGET -u 'guest' -p ''
   ```

5. Test null session with enum4linux-ng:
   ```bash
   enum4linux-ng -A TARGET
   ```

6. Impacket null session test:
   ```bash
   impacket-smbclient -no-pass TARGET
   impacket-lookupsid -no-pass TARGET
   ```

### Phase 3 -- Share Enumeration and Access Assessment

List all SMB shares and determine access permissions.

1. List shares with smbclient:
   ```bash
   smbclient -L //TARGET -N
   smbclient -L //TARGET -U 'username%password'
   ```

2. Map share permissions with smbmap:
   ```bash
   smbmap -H TARGET -u 'username' -p 'password'
   ```
   Output shows READ, WRITE, or NO ACCESS for each share.

3. List shares with NetExec:
   ```bash
   netexec smb TARGET -u 'username' -p 'password' --shares
   ```

4. Recursive file listing on accessible shares:
   ```bash
   smbmap -H TARGET -u 'username' -p 'password' -R
   ```

5. Search for specific file patterns in shares:
   ```bash
   smbmap -H TARGET -u 'username' -p 'password' -R \
     --pattern "*.conf,*.config,*.txt,*.bak,*.sql,*.key,*.pem"
   ```

6. Connect to a specific share and browse:
   ```bash
   smbclient //TARGET/ShareName -U 'username%password'
   # Commands: ls, cd, get, mget, dir, recurse, prompt off, mget *
   ```

7. Download all files from a share:
   ```bash
   smbclient //TARGET/ShareName -U 'username%password' \
     -c "recurse; prompt off; mget *"
   ```

8. Mount SMB share locally for easier browsing:
   ```bash
   mkdir -p /mnt/smb-target
   mount -t cifs //TARGET/ShareName /mnt/smb-target \
     -o username=user,password=pass,domain=DOMAIN
   ```

### Phase 4 -- User and Group Enumeration

Extract user accounts, groups, and domain information via SMB/RPC.

1. Full enumeration with enum4linux-ng:
   ```bash
   enum4linux-ng -A -R TARGET -oJ enum4linux-results
   ```

2. Enumerate domain users via rpcclient:
   ```bash
   rpcclient -U 'username%password' TARGET -c "enumdomusers"
   ```

3. Enumerate domain groups:
   ```bash
   rpcclient -U 'username%password' TARGET -c "enumdomgroups"
   ```

4. Get group membership:
   ```bash
   rpcclient -U 'username%password' TARGET -c "querygroupmem 0x200"
   # 0x200 = Domain Admins RID
   ```

5. Get user details by RID:
   ```bash
   rpcclient -U 'username%password' TARGET -c "queryuser 0x1f4"
   # 0x1f4 = Administrator (RID 500)
   ```

6. RID cycling to enumerate users (brute-force RID):
   ```bash
   impacket-lookupsid 'username:password@TARGET' 20000
   ```

7. User enumeration with NetExec:
   ```bash
   netexec smb TARGET -u 'username' -p 'password' --users
   netexec smb TARGET -u 'username' -p 'password' --groups
   ```

8. Enumerate password policy:
   ```bash
   netexec smb TARGET -u 'username' -p 'password' --pass-pol
   rpcclient -U 'username%password' TARGET -c "getdompwinfo"
   ```

9. Nmap SMB user enumeration scripts:
   ```bash
   nmap -p 445 --script smb-enum-users TARGET
   nmap -p 445 --script smb-enum-shares,smb-enum-users TARGET
   ```

### Phase 5 -- Security Configuration Assessment

Evaluate SMB security settings and identify exploitable weaknesses.

1. Check SMB signing status:
   ```bash
   nmap -p 445 --script smb-security-mode TARGET
   ```
   SMB signing "disabled" or "not required" enables relay attacks.

2. Check SMB signing with NetExec (shown in default output):
   ```bash
   netexec smb TARGET_RANGE | grep -i "signing:False"
   ```

3. Test for MS17-010 (EternalBlue):
   ```bash
   nmap -p 445 --script smb-vuln-ms17-010 TARGET
   ```

4. Test for other SMB vulnerabilities:
   ```bash
   nmap -p 445 --script "smb-vuln-*" TARGET
   ```

5. Check for SMB guest access on domain controllers:
   ```bash
   netexec smb TARGET -u '' -p '' --shares
   ```

6. Test for WebDAV on SMB:
   ```bash
   netexec smb TARGET -u 'username' -p 'password' -M webdav
   ```

7. Check for PrintNightmare (CVE-2021-34527):
   ```bash
   rpcclient -U 'username%password' TARGET -c "enumprinters"
   impacket-rpcdump TARGET | grep -i "MS-RPRN\|MS-PAR"
   ```

8. Test credential validity across multiple hosts:
   ```bash
   netexec smb smb-hosts.txt -u 'username' -p 'password'
   ```

9. Spray a single password against discovered users:
   ```bash
   netexec smb TARGET -u users.txt -p 'Password123!' --continue-on-success
   ```

## Quick Reference

| Task                        | Command / Tool                                        |
|-----------------------------|-------------------------------------------------------|
| SMB host discovery          | `netexec smb TARGET_RANGE`                            |
| Null session test           | `smbclient -L //TARGET -N`                            |
| Full auto-enum              | `enum4linux-ng -A TARGET`                             |
| Share listing               | `smbmap -H TARGET -u user -p pass`                   |
| Recursive file listing      | `smbmap -H TARGET -R -u user -p pass`                |
| User enumeration            | `rpcclient -U 'user%pass' TARGET -c enumdomusers`    |
| RID brute-force             | `impacket-lookupsid user:pass@TARGET 20000`           |
| SMB signing check           | `nmap -p 445 --script smb-security-mode TARGET`      |
| EternalBlue check           | `nmap -p 445 --script smb-vuln-ms17-010 TARGET`      |
| Password policy             | `netexec smb TARGET -u user -p pass --pass-pol`      |

## Constraints

- SMB brute-forcing and password spraying may trigger account lockouts; check the
  password policy first and stay below the lockout threshold.
- Null session access has been restricted in modern Windows versions but persists in
  legacy environments and misconfigurations.
- NetExec output includes "Pwn3d!" when local admin access is confirmed; note these hosts.
- SMB enumeration on domain controllers yields the most information but is also the most
  monitored.
- Mounting SMB shares requires root/sudo privileges on the testing machine.
- SMB signing status is critical for relay attacks; document all hosts without signing.
- Large share enumeration with recursive listing generates significant network traffic.
- Some shares may contain sensitive data; document access but do not exfiltrate beyond
  what is needed to demonstrate the finding.
- Guest access on Windows 10+ is disabled by default but may be re-enabled.
- Always verify that discovered credentials work before using them in further attacks.
