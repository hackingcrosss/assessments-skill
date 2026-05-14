---
name: snmp-oid-enumeration
description: >
  SNMP OID walking with snmpwalk/snmpbulkwalk, community string brute-forcing
  (onesixtyone), MIB tree exploration, extracting system info/users/processes/
  network interfaces/installed software/TCP connections. Use when performing
  detailed SNMP enumeration or extracting system information via SNMP.
---

# SNMP OID Enumeration

## Purpose

Enumerate Simple Network Management Protocol (SNMP) services to extract detailed
system information including running processes, installed software, user accounts,
network interfaces, routing tables, and TCP connections. SNMP is frequently
misconfigured with default or weak community strings, making it a high-value
enumeration target that can reveal substantial internal system details without
requiring traditional authentication.

## Prerequisites

- Network access to target SNMP ports (UDP 161 for queries, UDP 162 for traps)
- Tools installed: snmpwalk, snmpbulkwalk, snmpget, snmpset, onesixtyone,
  snmp-check, nmap, braa, snmpenum, net-snmp suite
- SNMP MIB files installed (snmp-mibs-downloader on Debian/Ubuntu)
- Common community string wordlists (e.g., /usr/share/seclists/Discovery/SNMP/)
- Understanding of SNMP versions (v1, v2c, v3) and their security models
- Target IP addresses or ranges

## Core Workflow

### Phase 1: SNMP Service Discovery

Identify hosts running SNMP services on the network.

1. Scan for SNMP services with nmap UDP scan:
   ```
   nmap -sU -p 161,162 --open -sV -oA snmp-discovery <target-range>
   ```

2. Fast SNMP discovery with onesixtyone using default strings:
   ```
   onesixtyone -c /usr/share/seclists/Discovery/SNMP/common-snmp-community-strings.txt \
     <target-range> -o snmp-alive.txt
   ```

3. Nmap SNMP info script for version detection:
   ```
   nmap -sU -p 161 --script snmp-info -oN snmp-info.txt <target>
   ```

4. Check for SNMP v3 support:
   ```
   nmap -sU -p 161 --script snmp-v3-enum -oN snmpv3.txt <target>
   ```

5. Broadcast discovery on local subnet:
   ```
   onesixtyone -c /usr/share/seclists/Discovery/SNMP/common-snmp-community-strings.txt \
     -i target-ips.txt
   ```

### Phase 2: Community String Brute-Forcing

Discover valid SNMP community strings for read and write access.

1. Brute-force with onesixtyone using extended wordlist:
   ```
   onesixtyone -c /usr/share/seclists/Discovery/SNMP/snmp-onesixtyone.txt <target>
   ```

2. Nmap community string brute-force:
   ```
   nmap -sU -p 161 --script snmp-brute \
     --script-args snmp-brute.communitiesdb=/usr/share/seclists/Discovery/SNMP/common-snmp-community-strings.txt \
     <target>
   ```

3. Test common default community strings manually:
   ```
   snmpwalk -v2c -c public <target> 1.3.6.1.2.1.1.1.0
   snmpwalk -v2c -c private <target> 1.3.6.1.2.1.1.1.0
   snmpwalk -v2c -c manager <target> 1.3.6.1.2.1.1.1.0
   ```

4. Brute-force with braa for speed:
   ```
   braa <community>@<target>:.1.3.6.1.2.1.1
   ```

5. Check for write access (private community string):
   ```
   snmpset -v2c -c private <target> 1.3.6.1.2.1.1.6.0 s "test-location"
   ```
   Note: Only attempt writes if explicitly authorized.

6. Test SNMPv3 with common credentials:
   ```
   snmpwalk -v3 -l authNoPriv -u <username> -a MD5 -A <authpass> <target> system
   snmpwalk -v3 -l authPriv -u <username> -a SHA -A <authpass> -x AES -X <privpass> <target> system
   ```

### Phase 3: System Information Extraction

Walk core OID branches to gather system details.

1. Full MIB tree walk (can be slow on large systems):
   ```
   snmpwalk -v2c -c <community> <target> . > full-walk.txt
   ```

2. System description and basic info:
   ```
   snmpwalk -v2c -c <community> <target> 1.3.6.1.2.1.1
   ```

3. Extract system description:
   ```
   snmpget -v2c -c <community> <target> 1.3.6.1.2.1.1.1.0
   ```

4. Extract hostname (sysName):
   ```
   snmpget -v2c -c <community> <target> 1.3.6.1.2.1.1.5.0
   ```

5. Extract system uptime:
   ```
   snmpget -v2c -c <community> <target> 1.3.6.1.2.1.1.3.0
   ```

6. Extract system contact and location:
   ```
   snmpget -v2c -c <community> <target> 1.3.6.1.2.1.1.4.0
   snmpget -v2c -c <community> <target> 1.3.6.1.2.1.1.6.0
   ```

7. Bulk walk for faster enumeration:
   ```
   snmpbulkwalk -v2c -c <community> -Cr50 <target> 1.3.6.1.2.1.1
   ```

### Phase 4: User and Process Enumeration

Extract user accounts and running processes.

1. Enumerate running processes (hrSWRunName):
   ```
   snmpwalk -v2c -c <community> <target> 1.3.6.1.2.1.25.4.2.1.2
   ```

2. Enumerate process paths (hrSWRunPath):
   ```
   snmpwalk -v2c -c <community> <target> 1.3.6.1.2.1.25.4.2.1.4
   ```

3. Enumerate process parameters (hrSWRunParameters):
   ```
   snmpwalk -v2c -c <community> <target> 1.3.6.1.2.1.25.4.2.1.5
   ```

4. Enumerate Windows user accounts (if Windows target):
   ```
   snmpwalk -v2c -c <community> <target> 1.3.6.1.4.1.77.1.2.25
   ```

5. Enumerate installed software:
   ```
   snmpwalk -v2c -c <community> <target> 1.3.6.1.2.1.25.6.3.1.2
   ```

6. Enumerate storage information (disk partitions):
   ```
   snmpwalk -v2c -c <community> <target> 1.3.6.1.2.1.25.2.3.1
   ```

7. Use snmp-check for automated extraction:
   ```
   snmp-check -c <community> <target>
   ```

### Phase 5: Network Information Extraction

Enumerate network interfaces, routes, and active connections.

1. Enumerate network interfaces:
   ```
   snmpwalk -v2c -c <community> <target> 1.3.6.1.2.1.2.2.1.2
   ```

2. Enumerate interface IP addresses:
   ```
   snmpwalk -v2c -c <community> <target> 1.3.6.1.2.1.4.20.1.1
   ```

3. Enumerate interface subnet masks:
   ```
   snmpwalk -v2c -c <community> <target> 1.3.6.1.2.1.4.20.1.3
   ```

4. Enumerate IP routing table:
   ```
   snmpwalk -v2c -c <community> <target> 1.3.6.1.2.1.4.21.1
   ```

5. Enumerate active TCP connections:
   ```
   snmpwalk -v2c -c <community> <target> 1.3.6.1.2.1.6.13.1.3
   ```

6. Enumerate TCP listening ports:
   ```
   snmpwalk -v2c -c <community> <target> 1.3.6.1.2.1.6.13
   ```

7. Enumerate ARP table:
   ```
   snmpwalk -v2c -c <community> <target> 1.3.6.1.2.1.4.22.1
   ```

8. Enumerate UDP listening ports:
   ```
   snmpwalk -v2c -c <community> <target> 1.3.6.1.2.1.7.5.1
   ```

### Phase 6: Automated Full Enumeration

Use automated tools for comprehensive data extraction.

1. Full enumeration with snmp-check:
   ```
   snmp-check -v2c -c <community> <target> -w > snmp-check-output.txt
   ```

2. Nmap SNMP enumeration scripts:
   ```
   nmap -sU -p 161 --script "snmp-*" -oN snmp-nmap-full.txt <target>
   ```

3. Extract all with human-readable MIB names:
   ```
   snmpwalk -v2c -c <community> -O e <target> . > snmp-readable.txt
   ```

4. Enumerate SNMP system processes via nmap:
   ```
   nmap -sU -p 161 --script snmp-processes -oN snmp-procs.txt <target>
   ```

5. Enumerate Windows shares via SNMP:
   ```
   snmpwalk -v2c -c <community> <target> 1.3.6.1.4.1.77.1.2.27
   ```

6. Enumerate Windows domain (if applicable):
   ```
   snmpwalk -v2c -c <community> <target> 1.3.6.1.4.1.77.1.4.1.0
   ```

## Quick Reference

| OID Branch                        | Information Extracted                |
|-----------------------------------|--------------------------------------|
| 1.3.6.1.2.1.1                     | System information (description, uptime, name) |
| 1.3.6.1.2.1.2.2.1.2              | Network interface names              |
| 1.3.6.1.2.1.4.20.1.1             | Interface IP addresses               |
| 1.3.6.1.2.1.4.21.1               | IP routing table                     |
| 1.3.6.1.2.1.4.22.1               | ARP table entries                    |
| 1.3.6.1.2.1.6.13                  | TCP connections                      |
| 1.3.6.1.2.1.25.4.2.1.2           | Running processes                    |
| 1.3.6.1.2.1.25.6.3.1.2           | Installed software                   |
| 1.3.6.1.2.1.25.2.3.1             | Storage/disk information             |
| 1.3.6.1.4.1.77.1.2.25            | Windows user accounts                |
| 1.3.6.1.4.1.77.1.2.27            | Windows shared resources             |

| Task                              | Command                              |
|-----------------------------------|--------------------------------------|
| Community string brute-force      | `onesixtyone -c wordlist.txt <target>` |
| Full MIB walk                     | `snmpwalk -v2c -c public <target> .` |
| Bulk walk (faster)                | `snmpbulkwalk -v2c -c public <target> .` |
| Automated full enum               | `snmp-check -c public <target>`      |
| Nmap SNMP scripts                 | `nmap -sU -p161 --script "snmp-*" <target>` |

## Constraints

- SNMP uses UDP, so scans are slower and less reliable than TCP-based enumeration.
- Full MIB tree walks generate significant network traffic and may take many minutes.
- SNMPv1/v2c community strings are transmitted in cleartext; monitor network exposure.
- Write community strings (e.g., "private") can be dangerous; never modify production
  OID values without explicit authorization.
- Some devices rate-limit SNMP queries; adjust request intervals if responses drop.
- MIB file installation may be required for human-readable OID name resolution.
- SNMPv3 with authPriv provides encryption; note when targets use weaker security.
- Log all discovered community strings and extracted data for reporting.
- Account for SNMP access control lists (ACLs) that may restrict queries by source IP.
- Large-scale SNMP scanning can trigger network monitoring alerts.
