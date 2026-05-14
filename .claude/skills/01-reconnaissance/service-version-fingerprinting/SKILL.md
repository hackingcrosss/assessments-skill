---
name: service-version-fingerprinting
description: >
  Nmap -sV version detection, banner grabbing with netcat/ncat, amap, identifying non-standard ports,
  service detection on custom ports.
  Use when identifying service versions, banner grabbing, or fingerprinting running services.
---

# Service Version Fingerprinting

## Purpose

Service version fingerprinting determines the exact software and version running on open ports.
Accurate version identification is critical for vulnerability mapping -- knowing that a target
runs Apache 2.4.49 versus 2.4.51 determines whether path traversal (CVE-2021-41773) is exploitable.
This skill covers passive banner grabbing, active Nmap version probes, protocol-specific fingerprinting,
and techniques for identifying services on non-standard ports.

## Prerequisites

- **Nmap** (7.90+): `sudo apt install nmap`
- **Netcat/Ncat**: `sudo apt install ncat` or `sudo apt install netcat-openbsd`
- **amap**: `sudo apt install amap`
- **curl**: Pre-installed on most systems
- **openssl**: For SSL/TLS service probing
- **WhatWeb**: `sudo apt install whatweb`
- **Completed port scan results**: Open ports list from Phase 1 scanning
- **Root/sudo access**: Recommended for raw packet probing

## Core Workflow

### Phase 1: Nmap Version Detection

Nmap's version detection engine (`-sV`) sends protocol-specific probes and matches responses
against its `nmap-service-probes` database.

```bash
# Standard version detection
sudo nmap -sV <target-ip> -oA nmap-version-default

# Version detection on all ports
sudo nmap -sV -p- <target-ip> -oA nmap-version-allports

# Version detection on specific discovered ports
sudo nmap -sV -p 22,80,443,3306,8080 <target-ip> -oA nmap-version-specific

# Aggressive version detection (more probes, slower, more accurate)
sudo nmap -sV --version-intensity 9 <target-ip> -oA nmap-version-aggressive

# Light version detection (fewer probes, faster, may miss versions)
sudo nmap -sV --version-intensity 0 <target-ip> -oA nmap-version-light

# Version detection with all probes including rare ones
sudo nmap -sV --version-all <target-ip> -oA nmap-version-all

# Combined version + OS + script detection
sudo nmap -sV -O -sC <target-ip> -oA nmap-comprehensive

# Version detection with specific NSE scripts
sudo nmap -sV --script=banner,http-headers,ssl-cert <target-ip> -oA nmap-version-scripts

# Version trace for debugging detection issues
sudo nmap -sV --version-trace -p <port> <target-ip>
```

### Phase 2: Manual Banner Grabbing

Direct connection to services to capture banners without Nmap's overhead. Useful for
validating Nmap results or probing services that Nmap misidentifies.

```bash
# Netcat banner grab (TCP)
nc -nv <target-ip> <port>

# Netcat with timeout
nc -nv -w 3 <target-ip> <port>

# Ncat banner grab
ncat -nv <target-ip> <port>

# Banner grab multiple ports with netcat
for port in 21 22 25 80 110 143 443 993 995 3306 3389; do
  echo "--- Port $port ---"
  echo "" | nc -nv -w 3 <target-ip> $port 2>&1
done

# HTTP banner grab with curl
curl -sI http://<target-ip>/
curl -sI https://<target-ip>/

# HTTP banner with verbose connection info
curl -vvv http://<target-ip>/ 2>&1 | head -50

# SMTP banner grab
echo "EHLO test" | nc -nv -w 5 <target-ip> 25

# FTP banner grab
echo "QUIT" | nc -nv -w 5 <target-ip> 21

# SSH version identification
ssh -o BatchMode=yes -o ConnectTimeout=3 -v <target-ip> 2>&1 | grep "remote software version"

# MySQL banner grab
nc -nv -w 3 <target-ip> 3306 | strings

# IMAP banner
echo "a001 LOGOUT" | nc -nv -w 5 <target-ip> 143

# POP3 banner
echo "QUIT" | nc -nv -w 5 <target-ip> 110
```

### Phase 3: SSL/TLS Service Fingerprinting

Probe encrypted services to identify versions and certificate details.

```bash
# OpenSSL connection with certificate details
echo | openssl s_client -connect <target-ip>:443 2>/dev/null | openssl x509 -noout -text

# SSL/TLS service banner
echo | openssl s_client -connect <target-ip>:443 2>/dev/null | head -20

# HTTPS banner via curl
curl -sk https://<target-ip>/ -o /dev/null -D -

# Check supported TLS versions
for version in tls1 tls1_1 tls1_2 tls1_3; do
  echo "--- $version ---"
  echo | openssl s_client -connect <target-ip>:443 -$version 2>&1 | head -5
done

# SSL certificate fingerprint
echo | openssl s_client -connect <target-ip>:443 2>/dev/null | openssl x509 -noout -fingerprint -sha256

# STARTTLS on SMTP
echo | openssl s_client -connect <target-ip>:25 -starttls smtp 2>/dev/null | head -10

# STARTTLS on IMAP
echo | openssl s_client -connect <target-ip>:143 -starttls imap 2>/dev/null | head -10

# Enumerate SSL ciphers with Nmap
nmap --script ssl-enum-ciphers -p 443 <target-ip>
```

### Phase 4: Protocol-Specific Fingerprinting

Targeted techniques for common protocols that reveal version information.

```bash
# HTTP technology fingerprinting with WhatWeb
whatweb http://<target-ip>/ -v
whatweb https://<target-ip>/ -v --log-json=whatweb-output.json

# HTTP detailed fingerprinting
curl -s http://<target-ip>/ | grep -iE "generator|powered|version|server"

# DNS version detection
dig version.bind txt chaos @<target-ip>
dig version.server txt chaos @<target-ip>
nmap --script dns-nsid -p 53 <target-ip>

# SNMP system description
snmpwalk -v2c -c public <target-ip> 1.3.6.1.2.1.1.1.0
snmpwalk -v2c -c public <target-ip> system

# SMB version detection
nmap --script smb-os-discovery -p 445 <target-ip>
smbclient -L //<target-ip>/ -N 2>&1

# RDP fingerprinting
nmap --script rdp-ntlm-info -p 3389 <target-ip>

# NTP version
ntpq -c version <target-ip>
nmap --script ntp-info -p 123 -sU <target-ip>

# Redis version
redis-cli -h <target-ip> INFO server 2>/dev/null | grep redis_version

# MongoDB version
nmap --script mongodb-info -p 27017 <target-ip>

# PostgreSQL version
nmap --script pgsql-info -p 5432 <target-ip>

# Elasticsearch version
curl -s http://<target-ip>:9200/
```

### Phase 5: Amap Service Identification

Amap uses application protocol detection to identify services, especially useful
when services run on non-standard ports.

```bash
# Amap single port identification
amap -d <target-ip> <port>

# Amap scan multiple ports
amap -d <target-ip> 80 443 8080 8443 9090

# Amap with banner grab mode
amap -bq <target-ip> <port>

# Amap from Nmap results
amap -i nmap-scan.gnmap -o amap-results.txt

# Amap with all probes (thorough)
amap -A <target-ip> <port>

# Amap UDP service identification
amap -u <target-ip> 53 161 500
```

### Phase 6: Non-Standard Port Detection

Services frequently run on non-standard ports to avoid detection. These techniques
identify the actual service regardless of port number.

```bash
# Nmap version detection ignoring port assignment
sudo nmap -sV --allports <target-ip>

# Probe unknown port with multiple protocols
echo "GET / HTTP/1.0\r\n\r\n" | nc -nv -w 3 <target-ip> <port>
echo "EHLO test" | nc -nv -w 3 <target-ip> <port>
echo "" | nc -nv -w 3 <target-ip> <port>

# Force HTTP probe on arbitrary port
curl -s http://<target-ip>:<port>/
curl -sk https://<target-ip>:<port>/

# Nmap with specific service probes on non-standard port
nmap -sV --version-intensity 5 -p <port> <target-ip>

# NSE scripts for service identification
nmap --script=banner -p <port> <target-ip>
nmap --script=http-headers -p <port> <target-ip>

# Check if it speaks HTTP
nmap --script=http-title -p <port> <target-ip>
```

### Phase 7: Aggregating and Analyzing Results

```bash
# Extract all version strings from Nmap output
grep -E "open.*/" nmap-version-allports.nmap

# Create a service inventory from XML output
nmap -sV -p- <target-ip> -oX scan.xml
# Parse with nmap-parse-output or custom script

# Compare versions against known CVEs
searchsploit <service-name> <version>

# Generate version summary
grep -oP '\d+/tcp\s+open\s+\S+\s+.*' nmap-version-allports.nmap | sort

# Cross-reference with Nmap script results
grep -A 3 "script" nmap-comprehensive.nmap
```

## Quick Reference

| Task | Command |
|------|---------|
| Standard version scan | `sudo nmap -sV <target>` |
| Aggressive version scan | `sudo nmap -sV --version-all <target>` |
| Banner grab (netcat) | `nc -nv -w 3 <target> <port>` |
| HTTP headers | `curl -sI http://<target>/` |
| SSL certificate info | `echo \| openssl s_client -connect <target>:443` |
| DNS version query | `dig version.bind txt chaos @<target>` |
| SMB OS discovery | `nmap --script smb-os-discovery -p 445 <target>` |
| Web tech fingerprint | `whatweb http://<target>/ -v` |
| Non-standard port probe | `sudo nmap -sV --allports <target>` |
| Service on custom port | `amap -d <target> <port>` |

## Constraints

- **Version intensity tradeoff**: Higher `--version-intensity` values are more accurate but significantly slower
- **Banner manipulation**: Services can be configured to report false version strings; verify independently
- **Encrypted services**: Banner grabbing on TLS-wrapped services requires openssl or nmap SSL scripts
- **Rate limits**: Aggressive version scanning generates many connections; may trigger IDS/WAF
- **UDP services**: Version detection on UDP is less reliable; use protocol-specific probes
- **Non-responsive services**: Some services only send banners after receiving valid protocol input
- **Custom applications**: In-house applications will not match Nmap's fingerprint database
- **Proxy/load balancer interference**: Backends behind proxies may show proxy version, not actual service
- **Logging impact**: Version probes create application log entries on the target
- **Keep results current**: Re-scan if time passes between scanning and exploitation phases
