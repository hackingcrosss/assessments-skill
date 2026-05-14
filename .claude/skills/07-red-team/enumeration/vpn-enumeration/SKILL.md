---
name: vpn-enumeration
description: >
  Discover and enumerate VPN endpoints including IKE scanning with ike-scan, identification
  of OpenVPN, WireGuard, and IPSec services, VPN gateway fingerprinting, testing for default
  credentials, and SSL VPN portal discovery. Use when discovering VPN endpoints or
  fingerprinting VPN technologies.
---

# VPN Enumeration

## Purpose

Discover, fingerprint, and enumerate VPN endpoints and their configurations to identify the
VPN technology in use, assess authentication mechanisms, detect misconfigurations, and find
weaknesses such as default credentials, outdated protocols, or exposed management interfaces
that could allow unauthorized network access.

## Prerequisites

- **Tools**: ike-scan, nmap, Nessus/OpenVAS, curl, openssl, strongSwan utils, openvpn, wg (WireGuard tools)
- **Access**: Network connectivity to target VPN endpoints (UDP 500, 4500, TCP 443, etc.)
- **Scope**: Written authorization to enumerate VPN infrastructure
- **Configuration**: ike-scan installed; root/sudo for raw socket operations

## Core Workflow

### Phase 1 - VPN Endpoint Discovery

1. Scan for common VPN ports:
   ```bash
   sudo nmap -sS -sU -p T:443,993,995,1194,1723,4443,8443,10443,U:500,1194,4500,51820 \
     TARGET_RANGE --open -oA vpn-port-scan
   ```

2. Targeted IKE/IPSec discovery:
   ```bash
   sudo nmap -sU -p 500,4500 TARGET_RANGE --open -oA ike-discovery
   ```

3. WireGuard endpoint detection:
   ```bash
   sudo nmap -sU -p 51820 TARGET_RANGE --open -oA wireguard-scan
   ```

4. PPTP VPN discovery:
   ```bash
   sudo nmap -sS -p 1723 TARGET_RANGE --open -oA pptp-scan
   sudo nmap -sS -p 1723 --script=pptp-version-info TARGET_IP
   ```

5. SSTP VPN detection:
   ```bash
   curl -skI "https://TARGET_IP/sra_{BA195980-CD49-458b-9E23-C84EE0ADCD75}/" 2>&1
   ```

6. SSL VPN portal discovery via common paths:
   ```bash
   for path in /remote/login /+CSCOE+/logon.html /dana-na/auth/url_default/welcome.cgi \
     /ssl-vpn/login.html /cgi-bin/login /vpn/index.html /global-protect/login.esp \
     /sslvpn/portal.html; do
     code=$(curl -sko /dev/null -w "%{http_code}" "https://TARGET_IP$path")
     [ "$code" != "000" ] && [ "$code" != "404" ] && echo "$path -> HTTP $code"
   done
   ```

### Phase 2 - IKE/IPSec Enumeration with ike-scan

1. Basic IKE Main Mode scan:
   ```bash
   sudo ike-scan TARGET_IP
   sudo ike-scan -M TARGET_IP
   ```

2. IKE Aggressive Mode scan:
   ```bash
   sudo ike-scan -A TARGET_IP
   sudo ike-scan -A --id=vpngroup TARGET_IP
   sudo ike-scan -A --id=test TARGET_IP
   ```

3. Enumerate IKE transforms:
   ```bash
   sudo ike-scan -M --trans=5,2,1,2 TARGET_IP   # 3DES, SHA1, PSK, DH2
   sudo ike-scan -M --trans=7,2,1,2 TARGET_IP   # AES-128, SHA1, PSK, DH2
   sudo ike-scan -M --trans=7/256,2,1,2 TARGET_IP   # AES-256, SHA1, PSK, DH2
   sudo ike-scan -M --trans=7,14,1,2 TARGET_IP  # AES, SHA256, PSK, DH2
   ```

4. Enumerate multiple transform combinations:
   ```bash
   sudo ike-scan -M --trans="(1=5,2=2,3=1,4=2)(1=7,2=2,3=1,4=2)(1=7/256,2=2,3=1,4=2)" TARGET_IP
   ```

5. Vendor ID fingerprinting:
   ```bash
   sudo ike-scan -M --showbackoff TARGET_IP
   sudo ike-scan -M -A --pike TARGET_IP
   ```

6. IKEv2 enumeration:
   ```bash
   sudo ike-scan --ikev2 TARGET_IP
   sudo ike-scan --ikev2 -M TARGET_IP
   ```

7. Attempt to capture Aggressive Mode hash:
   ```bash
   sudo ike-scan -A --id=vpngroup -P handshake.txt TARGET_IP
   # If captured, crack with psk-crack
   psk-crack -d /usr/share/wordlists/rockyou.txt handshake.txt
   ```

### Phase 3 - SSL VPN Gateway Fingerprinting

1. Cisco AnyConnect/ASA detection:
   ```bash
   curl -skI "https://TARGET_IP/+CSCOE+/logon.html"
   curl -sk "https://TARGET_IP/CSCOSSLC/tunnel"
   openssl s_client -connect TARGET_IP:443 2>/dev/null | grep -i cisco
   ```

2. Fortinet FortiGate SSL VPN detection:
   ```bash
   curl -skI "https://TARGET_IP/remote/login"
   curl -sk "https://TARGET_IP/remote/fgt_lang?lang=en"
   ```

3. Palo Alto GlobalProtect detection:
   ```bash
   curl -skI "https://TARGET_IP/global-protect/login.esp"
   curl -sk "https://TARGET_IP/global-protect/portal/css/login.css"
   curl -sk "https://TARGET_IP/ssl-vpn/hipreport.html"
   ```

4. Pulse Secure / Ivanti detection:
   ```bash
   curl -skI "https://TARGET_IP/dana-na/auth/url_default/welcome.cgi"
   curl -skI "https://TARGET_IP/dana-na/auth/url_7/welcome.cgi"
   ```

5. SonicWall SSL VPN detection:
   ```bash
   curl -skI "https://TARGET_IP/cgi-bin/welcome"
   curl -skI "https://TARGET_IP/cgi-bin/portal"
   ```

6. OpenVPN Access Server detection:
   ```bash
   curl -skI "https://TARGET_IP:943/"
   curl -skI "https://TARGET_IP/admin/"
   ```

7. Generic SSL certificate analysis for VPN identification:
   ```bash
   echo | openssl s_client -connect TARGET_IP:443 2>/dev/null | \
     openssl x509 -noout -subject -issuer -dates
   echo | openssl s_client -connect TARGET_IP:443 2>/dev/null | \
     openssl x509 -noout -text | grep -iE "vpn|firewall|gateway|fortinet|cisco|palo|pulse|sonicwall"
   ```

### Phase 4 - OpenVPN Enumeration

1. Test for OpenVPN on TCP and UDP:
   ```bash
   sudo nmap -sU -p 1194 --script=openvpn-info TARGET_IP
   sudo nmap -sS -p 1194,443 --script=openvpn-info TARGET_IP
   ```

2. Attempt OpenVPN handshake probe:
   ```bash
   echo -ne '\x38\x01\x00\x00\x00\x00\x00\x00\x00' | \
     nc -u -w 3 TARGET_IP 1194 | xxd | head -5
   ```

3. Check for configuration file exposure:
   ```bash
   curl -sk "https://TARGET_IP/client.ovpn"
   curl -sk "https://TARGET_IP/vpn/client.ovpn"
   curl -sk "https://TARGET_IP/openvpn/config.ovpn"
   ```

### Phase 5 - WireGuard Enumeration

1. Probe WireGuard endpoint:
   ```bash
   sudo nmap -sU -p 51820 --script=wireguard-info TARGET_IP 2>/dev/null
   # WireGuard is intentionally stealthy - no response to invalid packets
   echo -ne '\x01\x00\x00\x00' | nc -u -w 3 TARGET_IP 51820 | xxd
   ```

2. Check for WireGuard management interfaces:
   ```bash
   curl -sk "https://TARGET_IP:443/" | grep -i wireguard
   curl -sk "https://TARGET_IP:51821/" | grep -i wireguard
   ```

3. Check for wg-easy or wireguard-ui web interfaces:
   ```bash
   curl -sk "https://TARGET_IP:51821/api/session"
   curl -sk "http://TARGET_IP:5000/" | grep -i wireguard
   ```

### Phase 6 - VPN Credential Testing

1. Test for default credentials on SSL VPN portals:
   ```bash
   # Cisco ASA
   curl -sk -X POST "https://TARGET_IP/+CSCOE+/logon.html" \
     -d "username=admin&password=admin&tgroup=DefaultWEBVPNGroup"

   # FortiGate
   curl -sk -X POST "https://TARGET_IP/remote/logincheck" \
     -d "ajax=1&username=admin&credential="

   # PAN GlobalProtect
   curl -sk -X POST "https://TARGET_IP/ssl-vpn/login.esp" \
     -d "prot=https:&server=TARGET_IP&user=admin&passwd=admin"
   ```

2. Check for anonymous or guest VPN access:
   ```bash
   # Try common group names in IKE Aggressive Mode
   for group in vpn cisco groupvpn default test guest employee; do
     echo "=== Group: $group ==="
     sudo ike-scan -A --id="$group" TARGET_IP 2>&1 | head -5
   done
   ```

3. Enumerate VPN group names via Cisco IKE:
   ```bash
   # Cisco ASA group enumeration via IKE
   for group in $(cat vpn-groups.txt); do
     result=$(sudo ike-scan -A --id="$group" TARGET_IP 2>&1)
     echo "$result" | grep -q "SA=" && echo "VALID GROUP: $group"
   done
   ```

### Phase 7 - VPN Configuration Analysis

1. Check for split tunneling indicators:
   ```bash
   # If you have access to VPN config files
   grep -iE "redirect-gateway|push.*route|split-tunnel|split-include" vpn-config.* 2>/dev/null
   ```

2. Test for VPN MFA requirements:
   ```bash
   # Attempt authentication and note if MFA is required
   curl -svk -X POST "https://TARGET_IP/remote/logincheck" \
     -d "ajax=1&username=testuser&credential=testpass" 2>&1 | \
     grep -iE "token|otp|mfa|two-factor|second"
   ```

3. Check VPN endpoint SSL/TLS configuration:
   ```bash
   nmap -p 443 --script=ssl-enum-ciphers TARGET_IP
   sslscan TARGET_IP:443
   ```

4. Enumerate VPN client download pages:
   ```bash
   for path in /+CSCOE+/portal/AnyConnect-linux.pkg /global-protect/getmsi.esp \
     /dana-cached/setup/JuniperSetupDLL.dll /remote/FortiClientDownload; do
     code=$(curl -sko /dev/null -w "%{http_code}" "https://TARGET_IP$path")
     [ "$code" = "200" ] && echo "Client download available: $path"
   done
   ```

## Quick Reference

| Test                        | Command                                                      |
|-----------------------------|--------------------------------------------------------------|
| IKE Main Mode               | `sudo ike-scan TARGET_IP`                                    |
| IKE Aggressive Mode         | `sudo ike-scan -A --id=vpn TARGET_IP`                        |
| IKEv2 scan                  | `sudo ike-scan --ikev2 TARGET_IP`                            |
| VPN port scan               | `nmap -sS -sU -p T:443,1723,U:500,4500,51820 TARGET`        |
| SSL VPN portal              | `curl -skI https://TARGET/remote/login`                      |
| PPTP version                | `nmap -p 1723 --script=pptp-version-info TARGET`             |
| Vendor fingerprint          | `sudo ike-scan -M --showbackoff TARGET_IP`                   |
| PSK crack                   | `psk-crack -d wordlist.txt handshake.txt`                    |
| OpenVPN probe               | `nmap -sU -p 1194 --script=openvpn-info TARGET`             |
| SSL ciphers                 | `nmap -p 443 --script=ssl-enum-ciphers TARGET`              |

## Constraints

- Only test VPN endpoints explicitly within the engagement scope
- Do not brute-force VPN credentials without explicit authorization
- Do not attempt to establish actual VPN tunnels unless authorized for that phase
- Aggressive Mode IKE scanning may reveal group names; handle these as sensitive information
- Limit IKE transform enumeration to avoid triggering DoS protections
- Report any VPN endpoints accepting connections without authentication immediately
- Do not modify VPN gateway configurations or access management interfaces beyond enumeration
- PSK cracking attempts should be performed offline only
- Coordinate testing windows to avoid disrupting production VPN services
- Log all VPN enumeration activity with timestamps
