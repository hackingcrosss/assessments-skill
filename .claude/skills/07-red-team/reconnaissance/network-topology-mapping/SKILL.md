---
name: network-topology-mapping
description: >
  Traceroute/tracepath, network path analysis, identifying hops/firewalls, TTL analysis,
  network segmentation mapping, detecting load balancers and proxies.
  Use when mapping network topology, identifying network paths, or detecting network segmentation.
---

# Network Topology Mapping

## Purpose

Network topology mapping reveals the structure of the target network including routers, firewalls,
load balancers, proxies, and network segmentation boundaries. Understanding topology helps identify
pivot points, trust boundaries, and lateral movement opportunities. This skill covers path tracing,
TTL analysis, firewall detection, and techniques for discovering hidden network segments and
infrastructure devices.

## Prerequisites

- **traceroute**: `sudo apt install traceroute`
- **tracepath**: Included in `iputils` package
- **mtr**: `sudo apt install mtr`
- **Nmap**: `sudo apt install nmap`
- **hping3**: `sudo apt install hping3`
- **lbd** (load balancer detector): `sudo apt install lbd`
- **wafw00f**: `pip install wafw00f`
- **Root/sudo access**: Required for ICMP and TCP traceroute variations
- **Scope documentation**: Ensure all intermediate hops and targets are authorized

## Core Workflow

### Phase 1: Basic Path Tracing

Identify the network path from your position to the target, revealing intermediate routers
and network boundaries.

```bash
# Standard ICMP traceroute
traceroute <target-ip>

# UDP traceroute (default on Linux)
traceroute -U <target-ip>

# TCP traceroute on port 80 (bypasses ICMP-blocking firewalls)
sudo traceroute -T -p 80 <target-ip>

# TCP traceroute on port 443
sudo traceroute -T -p 443 <target-ip>

# Tracepath (no root required, MTU discovery)
tracepath <target-ip>

# MTR - continuous traceroute with statistics
mtr <target-ip> --report --report-cycles 10

# MTR with TCP
mtr <target-ip> --tcp --port 80 --report --report-cycles 10

# MTR with UDP
mtr <target-ip> --udp --port 53 --report --report-cycles 10

# Increase max hops for distant targets
traceroute -m 40 <target-ip>

# Set specific packet size
traceroute -q 1 <target-ip> 60
```

### Phase 2: Advanced Traceroute Techniques

Use protocol-specific and evasion traceroute methods to map paths through restrictive firewalls.

```bash
# hping3 traceroute with SYN packets
sudo hping3 -S -p 80 -T --ttl 1 <target-ip>

# hping3 traceroute with custom TTL increment
sudo hping3 -S -p 443 -T --ttl 1 --tr-keep-ttl <target-ip>

# Nmap traceroute (combined with scan)
sudo nmap --traceroute -sS -p 80 <target-ip> -oA nmap-traceroute

# Nmap traceroute with reason codes
sudo nmap --traceroute --reason -sS -p 80,443 <target-ip>

# ICMP traceroute with different ICMP types
sudo traceroute -I <target-ip>

# Source-routed traceroute (if allowed)
traceroute -g <gateway-ip> <target-ip>

# Paris traceroute (consistent path, avoids load balancer issues)
# Install: sudo apt install paris-traceroute
paris-traceroute <target-ip>

# DNS resolution of hops
traceroute -T -p 80 <target-ip> | while read line; do
  ip=$(echo "$line" | grep -oP '\d+\.\d+\.\d+\.\d+' | head -1)
  [ -n "$ip" ] && echo "$line -> $(host $ip 2>/dev/null | grep 'domain name pointer' | awk '{print $NF}')"
done
```

### Phase 3: TTL Analysis and Firewall Detection

TTL values in responses reveal operating system types of intermediate devices and
help identify where firewalls exist in the path.

```bash
# Nmap TTL-based OS hints
sudo nmap -O --osscan-guess <target-ip>

# Check initial TTL values (common: 64=Linux, 128=Windows, 255=network device)
sudo hping3 -S -p 80 -c 3 <target-ip> | grep ttl

# Compare TTL from different source ports to detect stateful firewalls
sudo hping3 -S -p 80 -c 1 <target-ip>
sudo hping3 -S -p 443 -c 1 <target-ip>
sudo hping3 -S -p 22 -c 1 <target-ip>

# Detect firewall with Nmap ACK scan
sudo nmap -sA -p 80,443,22 <target-ip>

# Firewall detection with Nmap scripts
nmap --script=firewalk --traceroute -p 80,443 <target-ip>

# Detect packet filtering
sudo nmap -sS -p 80 --reason <target-ip>

# Check for TTL differences indicating filtering
for port in 21 22 23 25 53 80 110 139 443 445 3389 8080; do
  echo -n "Port $port: "
  sudo hping3 -S -p $port -c 1 <target-ip> 2>&1 | grep -oP 'ttl=\d+'
done
```

### Phase 4: Load Balancer and Proxy Detection

Load balancers and reverse proxies affect attack routing and must be identified.

```bash
# lbd - load balancer detector
lbd <target-domain>

# Detect load balancers via HTTP header differences
for i in $(seq 1 10); do
  curl -sI http://<target-domain>/ | grep -iE "server:|x-served|x-backend|x-cache|via:|set-cookie"
  echo "---"
done

# Compare Server headers across requests
for i in $(seq 1 20); do
  curl -sI http://<target-domain>/ | grep -i "server:" | head -1
done | sort | uniq -c | sort -rn

# DNS-based load balancer detection
for i in $(seq 1 10); do
  dig +short <target-domain>
  sleep 1
done | sort | uniq -c

# Detect reverse proxy via timing analysis
for i in $(seq 1 5); do
  curl -o /dev/null -s -w "Time: %{time_total}s, IP: %{remote_ip}\n" http://<target-domain>/
done

# WAF detection with wafw00f
wafw00f http://<target-domain>/
wafw00f http://<target-domain>/ -a

# Nmap HTTP WAF detection
nmap --script http-waf-detect -p 80,443 <target-domain>
nmap --script http-waf-fingerprint -p 80,443 <target-domain>

# Detect CDN via headers
curl -sI http://<target-domain>/ | grep -iE "cf-ray|x-amz|x-akamai|x-fastly|x-cdn|x-varnish"
```

### Phase 5: Network Segmentation Discovery

Identify network boundaries, VLANs, and access control boundaries.

```bash
# Scan for common gateway IPs across subnets
for subnet in $(seq 1 10); do
  sudo nmap -sn 10.0.$subnet.1 10.0.$subnet.254 -oG - 2>/dev/null | grep "Up"
done

# Identify accessible subnets from compromised host
ip route show
arp -a
cat /proc/net/arp

# Test cross-segment access
for subnet in 10.0.1 10.0.2 10.0.3 10.0.4 10.0.5; do
  echo "--- $subnet.0/24 ---"
  sudo nmap -sn -PA80 $subnet.0/24 --max-retries 1 -T4 2>/dev/null | grep "hosts up"
done

# Identify dual-homed hosts (hosts on multiple networks)
sudo nmap -sS -p 22,80,443 <target-range> -oG - | grep "open" | awk '{print $2}' | while read ip; do
  echo "Host: $ip"
  sudo nmap --traceroute -sS -p 80 $ip 2>/dev/null | grep -E "^\d+"
done

# VLAN hopping detection (from internal position)
yersinia -I

# ARP scan for local segment mapping
sudo arp-scan --localnet
sudo arp-scan -I eth0 10.0.0.0/24
```

### Phase 6: Internal Network Mapping

When on an internal network or after initial compromise, map the internal topology.

```bash
# Discover internal DNS servers
nslookup -type=NS <internal-domain> <dns-server>

# Map internal network via DNS zone transfer (if allowed)
dig axfr <internal-domain> @<dns-server>

# Identify network devices via SNMP
sudo nmap -sU -p 161 --script=snmp-interfaces <target-range>
snmpwalk -v2c -c public <router-ip> 1.3.6.1.2.1.4.20.1.1

# Discover routers via multicast
sudo nmap -sn --script=broadcast-eigrp-discovery
sudo nmap -sn --script=broadcast-ospf2-discover

# DHCP information gathering
sudo nmap -sU -p 67 --script=dhcp-discover <broadcast-ip>

# NetBIOS network mapping
sudo nbtscan <target-range>

# LLMNR/mDNS discovery
sudo responder -I eth0 --analyze

# Map network with ICMP timestamp for OS fingerprinting
sudo nmap -sn -PP <target-range> -oA icmp-timestamp
```

### Phase 7: Visualization and Documentation

```bash
# Generate topology diagram from Nmap XML
# Use zenmap or nmap2svg for graphical output
nmap -sS -sV --traceroute -oX topology.xml <target-range>

# Export MTR results for documentation
mtr <target-ip> --report --report-cycles 20 --csv > mtr-report.csv

# Create hop summary
traceroute -T -p 80 <target-ip> | awk '{print NR": "$2" ("$3")"}' > hop-summary.txt

# Aggregate all path data
echo "=== Topology Summary ===" > topology-report.txt
echo "Date: $(date)" >> topology-report.txt
echo "" >> topology-report.txt
echo "--- TCP Path (Port 80) ---" >> topology-report.txt
sudo traceroute -T -p 80 <target-ip> >> topology-report.txt
echo "" >> topology-report.txt
echo "--- TCP Path (Port 443) ---" >> topology-report.txt
sudo traceroute -T -p 443 <target-ip> >> topology-report.txt
echo "" >> topology-report.txt
echo "--- ICMP Path ---" >> topology-report.txt
sudo traceroute -I <target-ip> >> topology-report.txt
```

## Quick Reference

| Task | Command |
|------|---------|
| TCP traceroute | `sudo traceroute -T -p 80 <target>` |
| Continuous trace stats | `mtr <target> --report --report-cycles 10` |
| hping3 SYN trace | `sudo hping3 -S -p 80 -T --ttl 1 <target>` |
| Load balancer detect | `lbd <domain>` |
| WAF detection | `wafw00f http://<domain>/` |
| Firewall mapping | `sudo nmap -sA -p- <target>` |
| Local ARP mapping | `sudo arp-scan --localnet` |
| SNMP interface enum | `nmap -sU -p 161 --script=snmp-interfaces <target>` |
| Nmap with traceroute | `sudo nmap --traceroute -sS <target>` |
| Path MTU discovery | `tracepath <target>` |

## Constraints

- **Intermediate hops may be out of scope**: Ensure authorization covers network path analysis, not just end targets
- **ICMP filtering**: Many networks block ICMP; always try TCP and UDP traceroute alternatives
- **Asymmetric routing**: Return paths may differ from forward paths; traceroute only shows the forward path
- **Load balancer interference**: Standard traceroute may show inconsistent paths; use paris-traceroute
- **Rate limiting on routers**: Intermediate devices may rate-limit ICMP TTL-exceeded messages, causing timeouts
- **VPN/tunnel transparency**: VPN tunnels hide intermediate hops; consider this when interpreting results
- **Legal scope**: Probing intermediate infrastructure (ISP routers) may have legal implications
- **Internal network risk**: Active scanning from a compromised host increases detection risk
- **SNMP community strings**: Default "public" community may not work; enumerate or brute-force with caution
- **Time sensitivity**: Network topology may change; document timestamps with all observations
