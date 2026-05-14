---
name: smb-share-enumeration
description: >
  SMB share enumeration with smbclient, enum4linux-ng, CrackMapExec/NetExec,
  null session access, anonymous share listing, share permission analysis,
  file content enumeration, IPC$ access testing. Use when enumerating SMB shares,
  testing null sessions, or accessing shared files.
---

# SMB Share Enumeration

## Purpose

Systematically discover and enumerate SMB (Server Message Block) shares on target
systems to identify accessible file shares, test null session and anonymous access,
analyze share permissions, and extract sensitive file contents. SMB enumeration is
a critical step in network penetration testing as misconfigured shares frequently
expose credentials, configuration files, and internal documentation.

## Prerequisites

- Network access to target SMB ports (TCP 139, TCP 445)
- Tools installed: smbclient, enum4linux-ng, CrackMapExec or NetExec, nmap,
  rpcclient, smbmap, impacket suite (smbclient.py, lookupsid.py)
- Optional: valid domain credentials for authenticated enumeration
- Knowledge of target IP ranges or specific host addresses
- Understanding of SMB protocol versions (SMBv1, SMBv2, SMBv3)

## Core Workflow

### Phase 1: SMB Service Discovery and Version Detection

Identify hosts running SMB services and determine protocol versions.

1. Scan for SMB services on the network:
   ```
   nmap -p 139,445 --open -sV -oA smb-discovery <target-range>
   ```

2. Determine SMB protocol version and OS detection:
   ```
   nmap -p 445 --script smb-protocols -oN smb-protocols.txt <target>
   ```

3. Check SMB security mode (signing required/enabled):
   ```
   nmap -p 445 --script smb-security-mode -oN smb-secmode.txt <target>
   ```

4. Identify the operating system via SMB:
   ```
   nmap -p 445 --script smb-os-discovery -oN smb-os.txt <target>
   ```

5. NetExec quick SMB fingerprint across a range:
   ```
   netexec smb <target-range> --gen-relay-list relay-targets.txt
   ```

### Phase 2: Null Session and Anonymous Access Testing

Test whether the target permits unauthenticated SMB access.

1. Test null session with smbclient:
   ```
   smbclient -L //<target> -N
   ```

2. Test null session with rpcclient:
   ```
   rpcclient -U "" -N <target> -c "enumdomusers"
   ```

3. Test null session with CrackMapExec/NetExec:
   ```
   netexec smb <target> -u "" -p "" --shares
   ```

4. Test anonymous access with guest account:
   ```
   netexec smb <target> -u "guest" -p "" --shares
   ```

5. Test IPC$ null session access specifically:
   ```
   smbclient //<target>/IPC$ -N -c "help"
   ```

6. Enumerate via null session with enum4linux-ng:
   ```
   enum4linux-ng -A <target>
   ```

7. Test with smbmap for null session permissions:
   ```
   smbmap -H <target> -u "" -p ""
   ```

### Phase 3: Share Enumeration and Permission Analysis

List all available shares and determine access levels.

1. List shares with smbmap showing permissions:
   ```
   smbmap -H <target> -u <username> -p <password>
   ```

2. List shares with detailed permissions via NetExec:
   ```
   netexec smb <target> -u <username> -p <password> --shares
   ```

3. Enumerate shares with enum4linux-ng (authenticated):
   ```
   enum4linux-ng -u <username> -p <password> -S <target>
   ```

4. List shares with smbclient (authenticated):
   ```
   smbclient -L //<target> -U '<domain>\<username>%<password>'
   ```

5. Recursive directory listing of accessible shares:
   ```
   smbmap -H <target> -u <username> -p <password> -R <sharename> --depth 5
   ```

6. Test write access to shares:
   ```
   smbmap -H <target> -u <username> -p <password> --upload /tmp/test.txt <sharename>/test.txt
   ```

7. Enumerate share ACLs with impacket:
   ```
   python3 smbclient.py <domain>/<username>:<password>@<target>
   ```

### Phase 4: File Content Enumeration and Data Extraction

Search for and retrieve sensitive files from accessible shares.

1. Search for interesting files recursively:
   ```
   smbmap -H <target> -u <username> -p <password> -R <sharename> \
     --pattern "*.txt,*.xml,*.config,*.ini,*.cfg,*.bak,*.sql,*.kdbx,*.pfx"
   ```

2. Download specific files with smbclient:
   ```
   smbclient //<target>/<sharename> -U '<username>%<password>' \
     -c "get path/to/interesting-file.txt /tmp/loot/interesting-file.txt"
   ```

3. Recursive download of an entire share:
   ```
   smbclient //<target>/<sharename> -U '<username>%<password>' \
     -c "recurse ON; prompt OFF; mget *"
   ```

4. Search for files containing passwords or credentials:
   ```
   smbmap -H <target> -u <username> -p <password> -R <sharename> \
     --pattern "*.txt,*.xml,*.ini" --search-content "password"
   ```

5. Spider shares for sensitive content with NetExec:
   ```
   netexec smb <target> -u <username> -p <password> -M spider_plus \
     -o EXCLUDE_DIR=Windows,ProgramData
   ```

6. Extract Group Policy Preferences (GPP) passwords:
   ```
   netexec smb <target> -u <username> -p <password> -M gpp_password
   ```

7. Look for registry backup files (SAM, SYSTEM, SECURITY):
   ```
   smbmap -H <target> -u <username> -p <password> -R <sharename> \
     --pattern "SAM,SYSTEM,SECURITY,ntds.dit,*.hiv"
   ```

### Phase 5: User and Domain Enumeration via SMB

Extract user, group, and domain information through SMB sessions.

1. Enumerate domain users via RID cycling:
   ```
   netexec smb <target> -u <username> -p <password> --rid-brute 5000
   ```

2. Enumerate users with impacket lookupsid:
   ```
   impacket-lookupsid <domain>/<username>:<password>@<target> 5000
   ```

3. Enumerate domain groups:
   ```
   rpcclient -U '<username>%<password>' <target> -c "enumdomgroups"
   ```

4. Query specific group membership (e.g., Domain Admins, RID 512):
   ```
   rpcclient -U '<username>%<password>' <target> -c "querygroupmem 0x200"
   ```

5. Enumerate password policy:
   ```
   netexec smb <target> -u <username> -p <password> --pass-pol
   ```

6. Enumerate logged-on users:
   ```
   netexec smb <target> -u <username> -p <password> --loggedon-users
   ```

### Phase 6: Mass SMB Enumeration Across Networks

Scale enumeration across multiple targets.

1. Enumerate shares across a subnet:
   ```
   netexec smb <target-range> -u <username> -p <password> --shares
   ```

2. Identify hosts with SMB signing disabled:
   ```
   netexec smb <target-range> --gen-relay-list relay-candidates.txt
   ```

3. Batch null session testing:
   ```
   netexec smb <target-range> -u "" -p "" --shares
   ```

4. Spider all accessible shares across the network:
   ```
   netexec smb <target-range> -u <username> -p <password> -M spider_plus
   ```

5. Identify ADMIN$ access (local admin on remote hosts):
   ```
   netexec smb <target-range> -u <username> -p <password> --admin-access
   ```

## Quick Reference

| Task                          | Tool / Command                                              |
|-------------------------------|-------------------------------------------------------------|
| Discover SMB hosts            | `nmap -p 139,445 --open <range>`                            |
| List shares (null session)    | `smbclient -L //<target> -N`                                |
| List shares (authenticated)   | `netexec smb <target> -u USER -p PASS --shares`             |
| Map share permissions         | `smbmap -H <target> -u USER -p PASS`                        |
| Recursive file listing        | `smbmap -H <target> -R <share> --depth 5`                   |
| Test IPC$ access              | `smbclient //<target>/IPC$ -N`                              |
| Full auto-enum                | `enum4linux-ng -A <target>`                                  |
| Spider shares for secrets     | `netexec smb <target> -M spider_plus`                       |
| RID brute-force users         | `netexec smb <target> --rid-brute 5000`                     |
| Extract GPP passwords         | `netexec smb <target> -M gpp_password`                      |
| SMB signing check             | `nmap --script smb-security-mode -p 445 <target>`           |
| Download file                 | `smbclient //<target>/<share> -c "get file local"`          |

## Constraints

- Always operate within the authorized scope of engagement.
- Null session and anonymous access testing may trigger IDS/IPS alerts.
- Avoid writing files to production shares unless explicitly authorized.
- CrackMapExec/NetExec module outputs can be large; filter results appropriately.
- SMBv1 scanning may be required for legacy systems but should be noted as a risk.
- Recursive downloads from large shares can consume significant disk space and
  bandwidth; apply depth limits and file pattern filters.
- Account lockout policies apply; limit brute-force attempts accordingly.
- Clean up any test files uploaded to shares during write-access testing.
- Log all accessed files and shares for the engagement report.
- Some organizations treat IPC$ enumeration as a high-severity finding.
