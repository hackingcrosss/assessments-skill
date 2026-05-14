---
name: nmap-advanced-guide
description: Nmap Scripting Engine (NSE) usage, writing custom NSE scripts, advanced scan types (SCTP, IP protocol, idle scan), timing optimization, firewall/IDS evasion techniques, output parsing (grep/xml), scan performance tuning, zenmap. Use when performing advanced Nmap scanning or writing NSE scripts.
---

# Nmap Advanced Guide

## Purpose

Provide comprehensive guidance for advanced Nmap usage beyond basic port scanning. Covers the Nmap Scripting Engine (NSE), custom script development, advanced scan techniques, firewall and IDS evasion, scan performance optimization, and output parsing. Serves as a practical reference for penetration testers who need to maximize Nmap's capabilities during engagements.

## Prerequisites

- Nmap 7.90+ installed (latest stable recommended)
- Root/sudo access for SYN scans and raw packet operations
- NSE script library up to date (`nmap --script-updatedb`)
- Understanding of TCP/IP fundamentals and networking protocols
- Familiarity with basic Nmap scan types (-sS, -sT, -sU, -sV)
- Lua programming basics for custom NSE script development
- Wireshark or tcpdump for verifying scan behavior

## Core Workflow

### Phase 1 - Advanced Scan Types

1. Select appropriate scan technique based on target environment
2. Configure scan parameters for accuracy and stealth
3. Execute scans with proper timing and output options
4. Validate results with complementary scan types

```bash
# TCP SYN scan (default, requires root)
sudo nmap -sS -p- -T4 --reason -oA syn_scan TARGET

# TCP Connect scan (no root required, less stealthy)
nmap -sT -p- -T4 --reason -oA connect_scan TARGET

# UDP scan (slow, combine with version detection)
sudo nmap -sU --top-ports 1000 -sV --version-intensity 0 \
  -T4 --reason -oA udp_scan TARGET

# SCTP INIT scan (for SCTP services like SS7, SIGTRAN)
sudo nmap -sY -p- -T4 --reason -oA sctp_scan TARGET

# SCTP COOKIE-ECHO scan (more stealthy SCTP scan)
sudo nmap -sZ -p- -T4 --reason -oA sctp_cookie_scan TARGET

# IP Protocol scan (identify supported IP protocols)
sudo nmap -sO -T4 --reason -oA protocol_scan TARGET

# TCP ACK scan (map firewall rules, not port states)
sudo nmap -sA -p- -T4 --reason -oA ack_scan TARGET

# TCP Window scan (variant of ACK scan, may differentiate open/closed)
sudo nmap -sW -p- -T4 --reason -oA window_scan TARGET

# TCP Maimon scan (FIN/ACK, works against some BSD systems)
sudo nmap -sM -p- -T4 --reason -oA maimon_scan TARGET

# Idle scan (extremely stealthy, uses zombie host)
# First, find a suitable zombie (predictable IP ID sequence)
sudo nmap -O -v POTENTIAL_ZOMBIE
# Then perform idle scan
sudo nmap -sI ZOMBIE_IP:PORT -p- -T4 -oA idle_scan TARGET

# FTP bounce scan (through vulnerable FTP server)
sudo nmap -b FTP_USER:FTP_PASS@FTP_SERVER TARGET
```

### Phase 2 - NSE Script Usage

1. Identify appropriate NSE script categories for the engagement
2. Execute targeted scripts against discovered services
3. Combine scripts for comprehensive enumeration
4. Parse and interpret script output

```bash
# NSE script categories:
# auth     - Authentication testing
# broadcast - Network broadcast discovery
# brute    - Brute force attacks
# default  - Safe default scripts (run with -sC)
# discovery - Service and host discovery
# dos      - Denial of service (use with extreme caution)
# exploit  - Active exploitation
# external - Queries external services
# fuzzer   - Fuzzing
# intrusive - May crash services
# malware  - Malware detection
# safe     - Safe to run against production
# version  - Enhanced version detection
# vuln     - Vulnerability detection

# Run default scripts (safe + version)
nmap -sC -sV -p 80,443,22 TARGET

# Run specific script category
nmap --script=vuln -p 80,443 TARGET

# Run multiple categories
nmap --script="safe and discovery" -p- TARGET

# Run specific scripts
nmap --script=http-enum,http-headers,http-methods -p 80,443 TARGET

# SMB enumeration scripts
nmap --script="smb-enum-*" -p 445 TARGET
nmap --script=smb-vuln-ms17-010 -p 445 TARGET

# HTTP enumeration
nmap --script=http-enum,http-title,http-robots.txt,http-sitemap-generator \
  -p 80,443 TARGET

# SSL/TLS testing
nmap --script=ssl-enum-ciphers,ssl-cert,ssl-known-key \
  -p 443 TARGET

# DNS enumeration
nmap --script=dns-brute,dns-zone-transfer \
  --script-args dns-brute.threads=10 -p 53 DNS_SERVER

# SNMP enumeration
nmap --script=snmp-brute,snmp-info,snmp-interfaces,snmp-processes \
  -sU -p 161 TARGET

# Script arguments
nmap --script=http-brute \
  --script-args="http-brute.path=/admin,userdb=users.txt,passdb=pass.txt" \
  -p 80 TARGET

# List available scripts
ls /usr/share/nmap/scripts/ | grep http
nmap --script-help "http-*"
```

### Phase 3 - Writing Custom NSE Scripts

1. Understand NSE script structure and API
2. Define script metadata and execution rules
3. Implement scan logic using NSE libraries
4. Test and debug custom scripts

```lua
-- Custom NSE script template: custom-http-check.nse
-- Save to /usr/share/nmap/scripts/ or use --script=./custom-http-check.nse

local http = require "http"
local shortport = require "shortport"
local stdnse = require "stdnse"

description = [[
Checks for a specific HTTP response pattern indicating a vulnerability.
]]

author = "Pentester"
license = "Same as Nmap--See https://nmap.org/book/man-legal.html"
categories = {"safe", "discovery"}

-- Define when this script should run
portrule = shortport.http

-- Main action function
action = function(host, port)
  local response = http.get(host, port, "/api/version")

  if response.status == 200 then
    local body = response.body
    if body and body:match("version.*1%.0") then
      return "VULNERABLE: Outdated API version 1.0 detected"
    end
  end

  return nil  -- Return nil for no output
end

-- After saving, update the script database:
-- nmap --script-updatedb
-- Run with:
-- nmap --script=custom-http-check -p 80,443 TARGET
```

```lua
-- NSE script with arguments and structured output
local http = require "http"
local shortport = require "shortport"
local stdnse = require "stdnse"
local table = require "table"

description = [[
Enumerates directories from a custom wordlist.
]]

author = "Pentester"
license = "Same as Nmap--See https://nmap.org/book/man-legal.html"
categories = {"discovery", "intrusive"}

portrule = shortport.http

action = function(host, port)
  local wordlist = stdnse.get_script_args("dir-enum.wordlist")
    or "/usr/share/wordlists/dirb/common.txt"
  local results = {}

  local file = io.open(wordlist, "r")
  if not file then
    return "ERROR: Cannot open wordlist: " .. wordlist
  end

  for line in file:lines() do
    local path = "/" .. line
    local response = http.get(host, port, path)
    if response.status and response.status ~= 404 then
      table.insert(results,
        string.format("%-30s [Status: %d, Size: %d]",
          path, response.status, #(response.body or "")))
    end
  end
  file:close()

  if #results > 0 then
    return "\n" .. table.concat(results, "\n")
  end
  return nil
end

-- Run with:
-- nmap --script=dir-enum --script-args="dir-enum.wordlist=/path/to/list.txt" \
--   -p 80 TARGET
```

### Phase 4 - Firewall and IDS Evasion

1. Identify filtering and detection mechanisms
2. Select appropriate evasion techniques
3. Combine multiple evasion methods for layered bypass
4. Verify evasion effectiveness

```bash
# Fragment packets (bypass simple packet inspection)
sudo nmap -f -p 80,443 TARGET            # 8-byte fragments
sudo nmap -f -f -p 80,443 TARGET         # 16-byte fragments
sudo nmap --mtu 24 -p 80,443 TARGET      # Custom MTU

# Decoy scanning (blend with fake source IPs)
sudo nmap -D decoy1,decoy2,ME,decoy3 -p 80 TARGET
sudo nmap -D RND:10 -p 80 TARGET         # 10 random decoys

# Source port manipulation (use trusted ports)
sudo nmap --source-port 53 -p 80,443 TARGET   # DNS source port
sudo nmap --source-port 88 -p 445 TARGET       # Kerberos source port

# IP spoofing (requires sniffing capability for responses)
sudo nmap -S SPOOFED_IP -e eth0 -Pn -p 80 TARGET

# MAC address spoofing
sudo nmap --spoof-mac 0 -p 80 TARGET          # Random MAC
sudo nmap --spoof-mac Dell -p 80 TARGET        # Dell vendor prefix
sudo nmap --spoof-mac 00:11:22:33:44:55 TARGET # Specific MAC

# Custom packet with specific flags
sudo nmap --scanflags URGACKPSHRSTSYNFIN -p 80 TARGET

# Append random data to packets
sudo nmap --data-length 50 -p 80 TARGET

# Set IP TTL (bypass TTL-based filtering)
sudo nmap --ttl 128 -p 80 TARGET

# Bad checksum (test if firewall validates checksums)
sudo nmap --badsum -p 80 TARGET

# Combine multiple evasion techniques
sudo nmap -f --data-length 50 --source-port 53 \
  -D RND:5 --ttl 128 -T2 -p 80,443 TARGET
```

### Phase 5 - Timing and Performance Optimization

1. Select appropriate timing template for the environment
2. Fine-tune parallelism and rate limiting
3. Optimize for large network scans
4. Balance speed against accuracy and stealth

```bash
# Timing templates (T0 through T5)
nmap -T0 TARGET  # Paranoid: IDS evasion, very slow
nmap -T1 TARGET  # Sneaky: IDS evasion, slow
nmap -T2 TARGET  # Polite: reduced bandwidth/load
nmap -T3 TARGET  # Normal: default timing
nmap -T4 TARGET  # Aggressive: fast, reliable networks
nmap -T5 TARGET  # Insane: very fast, may miss results

# Fine-grained timing controls
# Minimum/maximum round-trip time
nmap --min-rtt-timeout 100ms --max-rtt-timeout 500ms TARGET

# Host timeout (skip slow hosts)
nmap --host-timeout 30m TARGET

# Scan delay (time between probes to single host)
nmap --scan-delay 500ms TARGET
nmap --max-scan-delay 5s TARGET

# Parallelism controls
nmap --min-hostgroup 64 --max-hostgroup 256 NETWORK/24
nmap --min-parallelism 50 --max-parallelism 200 TARGET

# Rate limiting
nmap --min-rate 1000 --max-rate 5000 TARGET

# Retries (reduce for faster scans, increase for unreliable networks)
nmap --max-retries 2 TARGET  # Default is 10

# Optimized large network scan
sudo nmap -sS -p 80,443,22,445,3389,8080 \
  --min-hostgroup 128 --min-parallelism 100 \
  --max-retries 2 --host-timeout 15m \
  --min-rate 1000 -T4 -oA large_scan NETWORK/16

# Two-phase scanning (fast discovery then deep scan)
# Phase 1: Fast host discovery
sudo nmap -sn --min-rate 5000 -oG alive_hosts.gnmap NETWORK/16
# Phase 2: Deep port scan on discovered hosts
grep "Status: Up" alive_hosts.gnmap | awk '{print $2}' > live_ips.txt
sudo nmap -sS -sV -sC -p- -T4 -iL live_ips.txt -oA deep_scan
```

### Phase 6 - Output Parsing and Analysis

1. Generate output in multiple formats for different use cases
2. Parse XML output for automation and reporting
3. Use grepable output for quick analysis
4. Integrate Nmap results with other tools

```bash
# Output format options
nmap -oN normal.txt TARGET     # Normal output
nmap -oG grepable.gnmap TARGET # Grepable output
nmap -oX output.xml TARGET     # XML output
nmap -oA all_formats TARGET    # All three formats
nmap -oS script_kiddie TARGET  # Script kiddie output (fun only)

# Grepable output parsing
# Find hosts with specific port open
grep "80/open" scan.gnmap | awk '{print $2}'

# Extract all open ports for a host
grep "HOST_IP" scan.gnmap | grep -oP '\d+/open' | cut -d/ -f1

# Count hosts with open web ports
grep -c "80/open\|443/open\|8080/open" scan.gnmap

# XML parsing with xmlstarlet
# Extract all open ports
xmlstarlet sel -t -m "//port[@protocol='tcp'][state/@state='open']" \
  -v "concat(../../address/@addr,':',@portid,' ',service/@name)" \
  -n scan.xml

# XML parsing with Python
python3 -c "
import xml.etree.ElementTree as ET
tree = ET.parse('scan.xml')
for host in tree.findall('.//host'):
    addr = host.find('address').get('addr')
    for port in host.findall('.//port'):
        state = port.find('state').get('state')
        if state == 'open':
            portid = port.get('portid')
            service = port.find('service')
            name = service.get('name','unknown') if service is not None else 'unknown'
            print(f'{addr}:{portid} ({name})')
"

# Convert Nmap XML to HTML report
xsltproc scan.xml -o scan.html

# Ndiff - compare two scans
ndiff scan1.xml scan2.xml

# Import to Metasploit database
msfconsole -q -x "db_import scan.xml; hosts; services; exit"
```

## Quick Reference

| Item | Detail |
|------|--------|
| Default SYN Scan | `sudo nmap -sS -T4 TARGET` |
| Full Port Scan | `nmap -p- TARGET` (all 65535 TCP ports) |
| Version Detection | `-sV` with `--version-intensity 0-9` |
| OS Detection | `-O` (requires at least one open and one closed port) |
| Default Scripts | `-sC` (equivalent to `--script=default`) |
| NSE Script Path | `/usr/share/nmap/scripts/` |
| Script Database | `/usr/share/nmap/scripts/script.db` |
| Update Scripts | `nmap --script-updatedb` |
| Timing Templates | T0 (paranoid) through T5 (insane) |
| Output All Formats | `-oA basename` (creates .nmap, .gnmap, .xml) |
| Evasion Combo | `-f --data-length 50 --source-port 53 -D RND:5` |
| Idle Scan | `-sI zombie_ip TARGET` |

## Constraints

- Always obtain written authorization before scanning any network
- SYN scans (-sS) require root/sudo privileges
- Aggressive timing (-T5) may cause network disruption or miss results
- Idle scans require a suitable zombie host with predictable IP ID sequence
- Decoy scans may trigger IDS/IPS alerts on decoy source IPs
- UDP scanning is inherently slow and may require extended timeframes
- NSE scripts in the "intrusive" or "dos" category may crash target services
- Firewall evasion techniques may violate engagement rules of engagement
- Large network scans can generate significant bandwidth; coordinate with network teams
- Custom NSE scripts should be tested in lab environments before production use
