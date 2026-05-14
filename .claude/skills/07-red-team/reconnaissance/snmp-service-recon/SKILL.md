---
name: snmp-service-recon
description: >
  SNMP community string brute-forcing (onesixtyone), snmpwalk for OID enumeration,
  snmp-check, extracting system info/network interfaces/running processes/installed software
  via SNMP. Use when discovering SNMP services or extracting information via SNMP.
---

# SNMP Service Reconnaissance

## Purpose

Discover and enumerate Simple Network Management Protocol (SNMP) services to extract system
information, network configurations, running processes, installed software, user accounts,
and other valuable intelligence. SNMP is deployed widely on network devices, servers, printers,
and IoT equipment, often with default or weak community strings that permit unauthenticated
read (and sometimes write) access to management information bases (MIBs).

## Prerequisites

- **snmpwalk**: SNMP MIB tree walker
  - Install: `apt install snmp`
- **snmp-mibs-downloader**: Standard MIB definitions
  - Install: `apt install snmp-mibs-downloader`
- **onesixtyone**: Fast SNMP community string scanner
  - Install: `apt install onesixtyone`
- **snmp-check**: SNMP device enumerator
  - Install: `apt install snmp-check` or from Nothink
- **snmpbulkwalk**: High-performance SNMP enumeration
  - Install: Included with `snmp` package
- **Nmap**: With SNMP NSE scripts
  - Install: `apt install nmap`
- **Braa**: Mass SNMP scanner
  - Install: `apt install braa`
- **Metasploit Framework**: For SNMP auxiliary modules
- **Hydra**: For SNMPv3 credential testing
- Authorization to test target SNMP services

Enable MIB translations (makes output human-readable):
```bash
# Comment out or remove the "mibs :" line in snmp.conf
sudo sed -i 's/^mibs :/#mibs :/' /etc/snmp/snmp.conf
```

## Core Workflow

### Phase 1 -- SNMP Service Discovery

Identify hosts with SNMP services listening on UDP ports.

1. Scan for SNMP on standard port (UDP 161):
   ```bash
   nmap -sU -p 161 --open -oA snmp-discovery TARGET_RANGE
   ```

2. Scan for SNMP trap port as well:
   ```bash
   nmap -sU -p 161,162,10161,10162 --open -oA snmp-full TARGET_RANGE
   ```

3. Fast SNMP discovery with onesixtyone:
   ```bash
   onesixtyone -c /usr/share/seclists/Discovery/SNMP/common-snmp-community-strings.txt \
     -i target-ips.txt -o snmp-discovered.txt
   ```

4. Extract SNMP-responsive hosts:
   ```bash
   grep "161/open" snmp-discovery.gnmap | awk '{print $2}' > snmp-hosts.txt
   ```

5. Nmap SNMP service version detection:
   ```bash
   nmap -sU -sV -p 161 --open TARGET_RANGE -oA snmp-versions
   ```

6. Quick community string test with snmpwalk:
   ```bash
   snmpwalk -v2c -c public TARGET 1.3.6.1.2.1.1.1.0
   ```
   A response confirms SNMP is accessible with the "public" community string.

### Phase 2 -- Community String Brute-Forcing

Discover valid SNMP community strings that grant access to the device.

1. Brute-force community strings with onesixtyone:
   ```bash
   onesixtyone TARGET -c /usr/share/seclists/Discovery/SNMP/common-snmp-community-strings.txt
   ```

2. Brute-force with a custom wordlist:
   ```bash
   cat > snmp-communities.txt <<EOF
   public
   private
   community
   manager
   admin
   snmp
   default
   monitor
   read
   write
   secret
   cisco
   router
   switch
   EOF
   onesixtyone TARGET -c snmp-communities.txt
   ```

3. Nmap SNMP brute-force script:
   ```bash
   nmap -sU -p 161 --script snmp-brute \
     --script-args snmp-brute.communitiesdb=/usr/share/seclists/Discovery/SNMP/common-snmp-community-strings.txt \
     TARGET
   ```

4. Hydra SNMP community string brute-force:
   ```bash
   hydra -P snmp-communities.txt TARGET snmp
   ```

5. Metasploit SNMP community scanner:
   ```bash
   msfconsole -q -x "
   use auxiliary/scanner/snmp/snmp_login
   set RHOSTS TARGET_RANGE
   set PASS_FILE /usr/share/seclists/Discovery/SNMP/common-snmp-community-strings.txt
   set THREADS 10
   run
   exit
   "
   ```

6. Mass SNMP scan with Braa:
   ```bash
   braa public@TARGET:.1.3.6.1.2.1.1.1.0
   ```

7. Check for write-enabled community strings:
   ```bash
   snmpset -v2c -c private TARGET 1.3.6.1.2.1.1.6.0 s "test_write"
   ```
   If this succeeds, the "private" string has write access.

### Phase 3 -- System Information Extraction

Extract detailed system information using discovered community strings.

1. Full enumeration with snmp-check:
   ```bash
   snmp-check TARGET -c public -v 2c
   ```
   This extracts: system info, user accounts, processes, network interfaces, shares,
   installed software, storage, and routing.

2. Get system description (OS, version):
   ```bash
   snmpwalk -v2c -c public TARGET 1.3.6.1.2.1.1.1.0
   # OID: sysDescr
   ```

3. Get system name (hostname):
   ```bash
   snmpwalk -v2c -c public TARGET 1.3.6.1.2.1.1.5.0
   # OID: sysName
   ```

4. Get system uptime:
   ```bash
   snmpwalk -v2c -c public TARGET 1.3.6.1.2.1.1.3.0
   # OID: sysUpTime
   ```

5. Get system contact and location:
   ```bash
   snmpwalk -v2c -c public TARGET 1.3.6.1.2.1.1.4.0
   # OID: sysContact
   snmpwalk -v2c -c public TARGET 1.3.6.1.2.1.1.6.0
   # OID: sysLocation
   ```

6. Enumerate network interfaces:
   ```bash
   snmpwalk -v2c -c public TARGET 1.3.6.1.2.1.2.2.1.2
   # OID: ifDescr (interface descriptions)
   snmpwalk -v2c -c public TARGET 1.3.6.1.2.1.4.20.1.1
   # OID: ipAdEntAddr (IP addresses on interfaces)
   ```

7. Enumerate ARP table (neighboring hosts):
   ```bash
   snmpwalk -v2c -c public TARGET 1.3.6.1.2.1.4.22.1.2
   # OID: ipNetToMediaPhysAddress
   ```

8. Enumerate routing table:
   ```bash
   snmpwalk -v2c -c public TARGET 1.3.6.1.2.1.4.21.1
   # OID: ipRouteTable
   ```

### Phase 4 -- Process and Software Enumeration

Extract running processes, installed software, and service information.

1. Enumerate running processes (Windows):
   ```bash
   snmpwalk -v2c -c public TARGET 1.3.6.1.2.1.25.4.2.1.2
   # OID: hrSWRunName
   ```

2. Enumerate running process paths:
   ```bash
   snmpwalk -v2c -c public TARGET 1.3.6.1.2.1.25.4.2.1.4
   # OID: hrSWRunPath
   ```

3. Enumerate running process parameters:
   ```bash
   snmpwalk -v2c -c public TARGET 1.3.6.1.2.1.25.4.2.1.5
   # OID: hrSWRunParameters (may reveal sensitive command-line arguments)
   ```

4. Enumerate installed software:
   ```bash
   snmpwalk -v2c -c public TARGET 1.3.6.1.2.1.25.6.3.1.2
   # OID: hrSWInstalledName
   ```

5. Enumerate TCP listening ports:
   ```bash
   snmpwalk -v2c -c public TARGET 1.3.6.1.2.1.6.13.1.3
   # OID: tcpConnLocalPort
   ```

6. Enumerate UDP listening ports:
   ```bash
   snmpwalk -v2c -c public TARGET 1.3.6.1.2.1.7.5.1.2
   # OID: udpLocalPort
   ```

7. Enumerate Windows user accounts via SNMP:
   ```bash
   snmpwalk -v2c -c public TARGET 1.3.6.1.4.1.77.1.2.25
   # OID: Microsoft user accounts
   ```

8. Enumerate storage/disk information:
   ```bash
   snmpwalk -v2c -c public TARGET 1.3.6.1.2.1.25.2.3.1
   # OID: hrStorageTable
   ```

9. Full MIB tree walk (comprehensive but slow):
   ```bash
   snmpbulkwalk -v2c -c public TARGET . > full-mib-walk.txt
   ```

### Phase 5 -- SNMPv3 and Advanced Enumeration

Handle SNMPv3 environments and extract additional intelligence.

1. Enumerate SNMPv3 users:
   ```bash
   nmap -sU -p 161 --script snmp-info TARGET
   ```

2. Attempt SNMPv3 authentication:
   ```bash
   snmpwalk -v3 -u USERNAME -l authPriv -a SHA -A 'AUTHPASS' \
     -x AES -X 'PRIVPASS' TARGET 1.3.6.1.2.1.1.1.0
   ```

3. SNMPv3 user enumeration with Metasploit:
   ```bash
   msfconsole -q -x "
   use auxiliary/scanner/snmp/snmp_enumusers
   set RHOSTS TARGET
   run
   exit
   "
   ```

4. Extract SNMP extended information via Nmap:
   ```bash
   nmap -sU -p 161 --script snmp-info,snmp-sysdescr,snmp-interfaces,snmp-netstat \
     TARGET
   ```

5. Search for sensitive strings in full MIB walk:
   ```bash
   grep -iE "password|community|secret|key|credential|login" full-mib-walk.txt
   ```

6. Extract VLAN information from switches:
   ```bash
   snmpwalk -v2c -c public TARGET 1.3.6.1.4.1.9.9.46.1.3.1.1.2
   # Cisco VLAN table OID
   ```

## Quick Reference

| Task                       | Command / Tool                                         |
|----------------------------|--------------------------------------------------------|
| SNMP discovery             | `nmap -sU -p 161 --open TARGET_RANGE`                 |
| Community string brute     | `onesixtyone TARGET -c community-list.txt`             |
| Full auto-enum             | `snmp-check TARGET -c public -v 2c`                   |
| System description         | `snmpwalk -v2c -c public TARGET sysDescr`              |
| Network interfaces         | `snmpwalk -v2c -c public TARGET ifDescr`               |
| Running processes          | `snmpwalk -v2c -c public TARGET hrSWRunName`           |
| Installed software         | `snmpwalk -v2c -c public TARGET hrSWInstalledName`     |
| User accounts (Windows)    | `snmpwalk -v2c -c public TARGET 1.3.6.1.4.1.77.1.2.25`|
| TCP connections            | `snmpwalk -v2c -c public TARGET tcpConnLocalPort`      |
| Full MIB walk              | `snmpbulkwalk -v2c -c public TARGET .`                 |

## Constraints

- SNMP runs on UDP; ensure your scanner handles UDP correctly (slower, less reliable).
- Default "public" community string is read-only; "private" may have read-write access.
- SNMPv1 and SNMPv2c send community strings in cleartext; intercept risk exists.
- SNMPv3 adds authentication and encryption; require valid credentials to enumerate.
- Large MIB walks generate significant SNMP traffic; may trigger network monitoring.
- Some devices rate-limit SNMP responses; use snmpbulkwalk for efficiency.
- Community string brute-forcing with many targets generates substantial UDP traffic.
- Process enumeration may reveal sensitive command-line arguments (passwords in args).
- Write access via SNMP can modify device configuration; only test with explicit approval.
- SNMP traps (port 162) are outbound from devices; monitoring them requires network access.
- Enable MIB translation for human-readable output by configuring snmp.conf appropriately.
