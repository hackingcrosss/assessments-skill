---
name: wireshark-tcpdump-guide
description: Wireshark display/capture filters, protocol analysis, following TCP streams, TLS decryption, credential extraction from captures, tcpdump capture filters and output, tshark for CLI analysis, pcap file analysis. Use when capturing or analyzing network traffic with Wireshark or tcpdump.
---

# Wireshark and tcpdump Guide

## Purpose

Provide comprehensive guidance for network traffic capture and analysis using Wireshark, tshark, and tcpdump during penetration testing engagements. Covers capture and display filter syntax, protocol analysis, TCP stream following, TLS decryption, credential extraction from packet captures, and CLI-based analysis for headless environments. Enables penetration testers to effectively capture, analyze, and extract useful information from network traffic.

## Prerequisites

- Wireshark installed (latest stable version)
- tshark installed (included with Wireshark)
- tcpdump installed (typically pre-installed on Linux)
- Root/sudo access for packet capture on network interfaces
- Network interface in appropriate mode (promiscuous or monitor for wireless)
- Sufficient disk space for packet capture files
- Written authorization for network traffic capture
- TLS private keys or SSLKEYLOGFILE for encrypted traffic analysis (if available)

## Core Workflow

### Phase 1 - tcpdump Capture

1. Select appropriate interface and capture filters
2. Configure output format and file rotation
3. Execute targeted captures for specific protocols
4. Manage capture file size and duration

```bash
# List available interfaces
tcpdump -D

# Basic capture (all traffic on interface)
sudo tcpdump -i eth0 -w capture.pcap

# Capture with BPF (Berkeley Packet Filter) filters:

# By host
sudo tcpdump -i eth0 host 192.168.1.100 -w host_capture.pcap
sudo tcpdump -i eth0 src host 192.168.1.100 -w src_capture.pcap
sudo tcpdump -i eth0 dst host 192.168.1.100 -w dst_capture.pcap

# By network
sudo tcpdump -i eth0 net 192.168.1.0/24 -w network_capture.pcap

# By port
sudo tcpdump -i eth0 port 80 -w http_capture.pcap
sudo tcpdump -i eth0 port 443 -w https_capture.pcap
sudo tcpdump -i eth0 portrange 8000-9000 -w port_range.pcap

# By protocol
sudo tcpdump -i eth0 tcp -w tcp_capture.pcap
sudo tcpdump -i eth0 udp -w udp_capture.pcap
sudo tcpdump -i eth0 icmp -w icmp_capture.pcap

# Complex filter expressions
# HTTP traffic to/from specific host
sudo tcpdump -i eth0 'host 192.168.1.100 and tcp port 80' -w http_target.pcap

# DNS traffic
sudo tcpdump -i eth0 'udp port 53 or tcp port 53' -w dns_capture.pcap

# SMB traffic
sudo tcpdump -i eth0 'tcp port 445 or tcp port 139' -w smb_capture.pcap

# All traffic except SSH (useful when connected via SSH)
sudo tcpdump -i eth0 'not port 22' -w no_ssh.pcap

# SYN packets only (connection attempts)
sudo tcpdump -i eth0 'tcp[tcpflags] & tcp-syn != 0' -w syn_capture.pcap

# Capture with packet count limit
sudo tcpdump -i eth0 -c 10000 -w limited_capture.pcap

# Capture with time-based rotation
sudo tcpdump -i eth0 -G 3600 -w 'capture_%Y%m%d_%H%M%S.pcap'

# Capture with size-based rotation
sudo tcpdump -i eth0 -C 100 -w capture.pcap  # Rotate at 100MB

# Verbose output (print while capturing)
sudo tcpdump -i eth0 -nn -v port 80        # No name resolution, verbose
sudo tcpdump -i eth0 -nn -X port 80        # Hex and ASCII dump
sudo tcpdump -i eth0 -nn -A port 80        # ASCII only (good for HTTP)

# Capture full packets (increase snaplen)
sudo tcpdump -i eth0 -s 0 -w full_capture.pcap  # Full packet capture
```

### Phase 2 - Wireshark Display Filters

1. Apply display filters to isolate relevant traffic
2. Use protocol-specific filters for targeted analysis
3. Combine filters with logical operators
4. Save and reuse filter profiles

```
# Wireshark display filter syntax (different from capture filters):

# IP address filters
ip.addr == 192.168.1.100
ip.src == 192.168.1.100
ip.dst == 10.0.0.1
ip.addr == 192.168.1.0/24

# Port filters
tcp.port == 80
tcp.dstport == 443
udp.port == 53
tcp.port in {80, 443, 8080, 8443}

# Protocol filters
http
dns
smb
smb2
tls
ssh
ftp
ldap
kerberos
ntlmssp

# HTTP specific filters
http.request
http.response
http.request.method == "POST"
http.request.method == "GET"
http.request.uri contains "/api"
http.host contains "target.com"
http.response.code == 200
http.response.code >= 400
http.content_type contains "json"
http.cookie contains "session"
http.authorization
http.set_cookie

# TLS/SSL filters
tls.handshake
tls.handshake.type == 1        # Client Hello
tls.handshake.type == 2        # Server Hello
tls.record.version == 0x0301   # TLS 1.0
tls.record.version == 0x0303   # TLS 1.2
ssl.alert_message

# DNS filters
dns.qry.name contains "target.com"
dns.qry.type == 1              # A record
dns.qry.type == 28             # AAAA record
dns.qry.type == 15             # MX record
dns.flags.response == 0        # Queries only
dns.flags.response == 1        # Responses only
dns.flags.rcode != 0           # DNS errors

# SMB/CIFS filters
smb2.cmd == 3                  # Tree Connect
smb2.filename contains ".doc"
smb.file contains "password"

# Authentication filters
ntlmssp.auth.username
kerberos.CNameString
http.authbasic

# TCP analysis filters
tcp.flags.syn == 1 && tcp.flags.ack == 0   # SYN only (new connections)
tcp.flags.rst == 1                          # Reset packets
tcp.analysis.retransmission                 # Retransmissions
tcp.analysis.zero_window                    # Zero window events
tcp.stream eq 5                             # Specific TCP stream

# Logical operators
http && ip.addr == 192.168.1.100
dns || mdns
!(arp || dns)
http.request && !(http.host contains "cdn")

# Frame and time filters
frame.time >= "2024-01-01 00:00:00"
frame.len > 1000
frame.number >= 100 && frame.number <= 200
```

### Phase 3 - Protocol Analysis and Stream Following

1. Follow TCP streams to reconstruct conversations
2. Analyze HTTP request/response pairs
3. Examine DNS query/response patterns
4. Reconstruct file transfers and data exchanges

```
# Wireshark stream following:
# Right-click packet > Follow > TCP Stream
# Right-click packet > Follow > HTTP Stream
# Right-click packet > Follow > TLS Stream (if keys available)

# Keyboard shortcut for TCP stream: Ctrl+Alt+Shift+T

# Stream index navigation:
tcp.stream eq 0          # First TCP stream
tcp.stream eq 1          # Second TCP stream

# HTTP object extraction:
# File > Export Objects > HTTP
# Lists all files transferred via HTTP
# Can save individual files or all files

# SMB object extraction:
# File > Export Objects > SMB
# Extracts files transferred via SMB

# TFTP object extraction:
# File > Export Objects > TFTP

# Protocol statistics:
# Statistics > Protocol Hierarchy
# Shows traffic breakdown by protocol

# Conversation statistics:
# Statistics > Conversations
# Shows all conversations between endpoints
# Sortable by bytes, packets, duration

# Endpoint statistics:
# Statistics > Endpoints
# Lists all communicating endpoints

# IO Graph:
# Statistics > IO Graphs
# Visual timeline of traffic patterns
# Can graph specific display filters

# Expert Information:
# Analyze > Expert Information
# Shows errors, warnings, and notable events
# Useful for identifying issues and anomalies
```

### Phase 4 - TLS Decryption

1. Configure SSLKEYLOGFILE for browser traffic decryption
2. Use server private keys for server-side decryption
3. Set up decryption in Wireshark preferences
4. Analyze decrypted HTTPS traffic

```bash
# Method 1: SSLKEYLOGFILE (pre-master secret log)
# Works with Chrome, Firefox, and curl

# Set environment variable before starting browser
export SSLKEYLOGFILE=/tmp/sslkeys.log
# Then start Chrome or Firefox
google-chrome &
# Or
firefox &

# Configure in Wireshark:
# Edit > Preferences > Protocols > TLS
# Set (Pre)-Master-Secret log filename: /tmp/sslkeys.log
# Apply and the TLS traffic will be decrypted

# Method 2: RSA private key (only for RSA key exchange, not ECDHE)
# Edit > Preferences > Protocols > TLS > RSA keys list
# Add: IP, Port, Protocol, Key file path
# Example: 192.168.1.100, 443, http, /path/to/server.key

# Method 3: Decryption via tshark
tshark -r capture.pcap \
  -o "tls.keylog_file:/tmp/sslkeys.log" \
  -Y http \
  -T fields -e http.host -e http.request.uri

# curl with SSLKEYLOGFILE
SSLKEYLOGFILE=/tmp/sslkeys.log curl https://target.com

# Verify decryption is working:
# After loading keys, apply display filter: http
# If you see HTTP requests/responses within TLS sessions, decryption works

# Extract decrypted data:
tshark -r capture.pcap \
  -o "tls.keylog_file:/tmp/sslkeys.log" \
  -Y "http.request.method == POST" \
  -T fields -e http.host -e http.request.uri -e http.file_data
```

### Phase 5 - Credential Extraction

1. Identify authentication protocols in captures
2. Extract cleartext credentials from HTTP, FTP, Telnet
3. Extract NTLM challenge/response for offline cracking
4. Identify session tokens and API keys

```bash
# tshark credential extraction:

# HTTP Basic Authentication
tshark -r capture.pcap -Y "http.authorization" \
  -T fields -e ip.src -e http.host -e http.authorization

# HTTP POST form data (login forms)
tshark -r capture.pcap \
  -Y "http.request.method == POST && urlencoded-form" \
  -T fields -e ip.src -e http.host -e http.request.uri \
  -e urlencoded-form.key -e urlencoded-form.value

# FTP credentials
tshark -r capture.pcap -Y "ftp.request.command == USER || ftp.request.command == PASS" \
  -T fields -e ip.src -e ip.dst -e ftp.request.command -e ftp.request.arg

# Telnet credentials (look for login/password prompts)
tshark -r capture.pcap -Y "telnet" \
  -T fields -e ip.src -e ip.dst -e telnet.data

# SMTP credentials
tshark -r capture.pcap -Y "smtp.auth.username || smtp.auth.password" \
  -T fields -e ip.src -e smtp.auth.username -e smtp.auth.password

# NTLM authentication (extract challenge/response for cracking)
tshark -r capture.pcap -Y "ntlmssp.auth.username" \
  -T fields -e ip.src -e ntlmssp.auth.domain \
  -e ntlmssp.auth.username -e ntlmssp.auth.ntresponse

# Kerberos tickets
tshark -r capture.pcap -Y "kerberos.CNameString" \
  -T fields -e ip.src -e kerberos.CNameString -e kerberos.realm

# LDAP bind credentials
tshark -r capture.pcap -Y "ldap.bindRequest" \
  -T fields -e ip.src -e ip.dst -e ldap.bindRequest_element

# SNMP community strings
tshark -r capture.pcap -Y "snmp.community" \
  -T fields -e ip.src -e ip.dst -e snmp.community

# HTTP cookies and session tokens
tshark -r capture.pcap -Y "http.cookie" \
  -T fields -e ip.src -e http.host -e http.cookie

# PCredz - automated credential extraction
python3 Pcredz -f capture.pcap

# NetworkMiner for automated extraction
# GUI tool: drag and drop pcap files for credential extraction
```

### Phase 6 - tshark CLI Analysis

1. Use tshark for headless/remote analysis
2. Write field extraction queries for specific data
3. Generate statistics from capture files
4. Automate analysis with scripting

```bash
# tshark basic usage:

# Read pcap file with display filter
tshark -r capture.pcap -Y "http.request"

# Field extraction
tshark -r capture.pcap -Y "http.request" \
  -T fields -e ip.src -e http.host -e http.request.method -e http.request.uri \
  -E separator=, -E header=y

# JSON output
tshark -r capture.pcap -Y "http.request" -T json > http_requests.json

# Packet summary
tshark -r capture.pcap -q -z conv,tcp         # TCP conversations
tshark -r capture.pcap -q -z conv,ip          # IP conversations
tshark -r capture.pcap -q -z endpoints,ip     # IP endpoints
tshark -r capture.pcap -q -z io,phs           # Protocol hierarchy
tshark -r capture.pcap -q -z http,tree        # HTTP statistics
tshark -r capture.pcap -q -z http_req,tree    # HTTP request tree
tshark -r capture.pcap -q -z dns,tree         # DNS statistics

# Expert info summary
tshark -r capture.pcap -q -z expert

# Follow TCP stream
tshark -r capture.pcap -q -z "follow,tcp,ascii,0"   # Stream 0
tshark -r capture.pcap -q -z "follow,tcp,hex,0"     # Hex format

# Extract specific protocol data
# DNS queries
tshark -r capture.pcap -Y "dns.flags.response == 0" \
  -T fields -e dns.qry.name | sort -u

# Unique destination IPs
tshark -r capture.pcap -T fields -e ip.dst | sort -u

# Unique user agents
tshark -r capture.pcap -Y "http.user_agent" \
  -T fields -e http.user_agent | sort -u

# TLS server names (SNI)
tshark -r capture.pcap -Y "tls.handshake.extensions_server_name" \
  -T fields -e tls.handshake.extensions_server_name | sort -u

# Live capture with tshark
sudo tshark -i eth0 -f "port 80" -Y "http.request" \
  -T fields -e ip.src -e http.host -e http.request.uri

# Split pcap by TCP stream
tshark -r capture.pcap -Y "tcp.stream eq 5" -w stream5.pcap

# Merge pcap files
mergecap -w merged.pcap capture1.pcap capture2.pcap

# Edit pcap (remove specific packets)
editcap -F pcap capture.pcap cleaned.pcap
```

### Phase 7 - Advanced Analysis Techniques

1. Detect network anomalies and suspicious patterns
2. Identify data exfiltration indicators
3. Analyze malware communication patterns
4. Perform forensic timeline analysis

```bash
# Anomaly detection filters:

# Large DNS queries (potential tunneling)
tshark -r capture.pcap -Y "dns.qry.name.len > 50 && dns.flags.response == 0" \
  -T fields -e ip.src -e dns.qry.name

# Unusual ports for common protocols
tshark -r capture.pcap -Y "http && !(tcp.port == 80 || tcp.port == 443 || tcp.port == 8080)" \
  -T fields -e ip.src -e ip.dst -e tcp.port

# Beaconing detection (regular interval connections)
tshark -r capture.pcap -Y "ip.dst == SUSPECT_IP" \
  -T fields -e frame.time_delta_displayed -e ip.src -e ip.dst

# Large data transfers
tshark -r capture.pcap -q -z conv,tcp \
  | sort -t, -k5 -rn | head -20

# ICMP tunneling detection
tshark -r capture.pcap -Y "icmp && data.len > 64" \
  -T fields -e ip.src -e ip.dst -e data.len

# ARP spoofing detection
tshark -r capture.pcap -Y "arp.duplicate-address-detected"

# Port scan detection
tshark -r capture.pcap \
  -Y "tcp.flags.syn == 1 && tcp.flags.ack == 0" \
  -T fields -e ip.src -e ip.dst -e tcp.dstport \
  | sort | uniq -c | sort -rn | head -20

# Protocol anomalies
tshark -r capture.pcap -q -z expert,error
tshark -r capture.pcap -q -z expert,warn

# Export specific bytes/payload
tshark -r capture.pcap -Y "tcp.stream eq 5" \
  -T fields -e data.data | xxd -r -p > extracted_data.bin
```

## Quick Reference

| Item | Detail |
|------|--------|
| tcpdump Basic | `sudo tcpdump -i eth0 -w capture.pcap` |
| tcpdump Filter | `sudo tcpdump -i eth0 'host IP and port 80' -w out.pcap` |
| tcpdump ASCII | `sudo tcpdump -i eth0 -A port 80` |
| Wireshark HTTP | Display filter: `http.request` |
| Wireshark DNS | Display filter: `dns` |
| Wireshark Creds | Display filter: `http.authorization \|\| ftp.request.command == PASS` |
| Follow Stream | Right-click > Follow > TCP/HTTP/TLS Stream |
| Export Objects | File > Export Objects > HTTP/SMB/TFTP |
| TLS Decrypt | Set SSLKEYLOGFILE env var or load RSA key |
| tshark Extract | `tshark -r file.pcap -Y filter -T fields -e field` |
| tshark Stats | `tshark -r file.pcap -q -z conv,tcp` |
| Merge PCAPs | `mergecap -w merged.pcap file1.pcap file2.pcap` |
| Full Capture | `sudo tcpdump -i eth0 -s 0 -w capture.pcap` |
| Rotate Files | `-G seconds` (time) or `-C megabytes` (size) |

## Constraints

- Only capture network traffic on authorized networks and systems
- Network captures may contain sensitive data from other users; handle with care
- Full packet captures can consume disk space rapidly; use filters and rotation
- Capturing on busy networks generates large files; scope captures narrowly
- TLS decryption requires access to private keys or SSLKEYLOGFILE; not always available
- Promiscuous mode capture may trigger network security alerts
- Never store captures containing credentials or sensitive data on unauthorized systems
- Delete all capture files after analysis and evidence extraction for the report
- Monitor available disk space during long-running captures
- Coordinate capture activities with network operations to avoid performance concerns
