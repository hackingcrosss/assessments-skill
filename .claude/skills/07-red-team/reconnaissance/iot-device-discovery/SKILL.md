---
name: iot-device-discovery
description: >
  IoT search engines (Shodan, Censys, ZoomEye), default credential databases, firmware
  extraction, UPnP/SSDP discovery, MQTT broker enumeration, identifying IP cameras/routers/printers.
  Use when discovering IoT devices or assessing IoT attack surface.
---

# IoT Device Discovery

## Purpose

Discover and enumerate Internet of Things (IoT) devices across target networks and the
public Internet. IoT devices including IP cameras, routers, printers, industrial controllers,
smart appliances, and embedded systems frequently run with default credentials, outdated
firmware, and minimal security controls. This skill covers passive discovery via IoT search
engines, active network-level discovery using UPnP/SSDP and service fingerprinting, and
initial assessment of discovered devices.

## Prerequisites

- **Shodan CLI**: IoT search engine client
  - Install: `pip3 install shodan`
  - API key from https://shodan.io
- **Censys CLI**: Internet-wide scanning search
  - Install: `pip3 install censys`
  - API key from https://censys.io
- **Nmap**: With IoT-relevant NSE scripts
  - Install: `apt install nmap`
- **masscan**: Fast port scanner
  - Install: `apt install masscan`
- **mqtt-pwn** / **mosquitto-clients**: MQTT broker testing
  - Install: `apt install mosquitto-clients`
- **arp-scan**: Local network device discovery
  - Install: `apt install arp-scan`
- **gssdp-discover**: UPnP/SSDP discovery tool
  - Install: `apt install gupnp-tools`
- **binwalk**: Firmware analysis tool
  - Install: `apt install binwalk`
- **curl**: For web interface probing
- Authorization to test target IoT environments

## Core Workflow

### Phase 1 -- Passive IoT Discovery via Search Engines

Query IoT search engines to find exposed devices associated with the target.

1. Search Shodan for target organization:
   ```bash
   shodan search "org:\"Target Organization\"" --fields ip_str,port,product,os
   ```

2. Search Shodan by IP range:
   ```bash
   shodan search "net:203.0.113.0/24" --fields ip_str,port,product,hostnames
   ```

3. Search Shodan for specific IoT device types:
   ```bash
   # IP cameras
   shodan search "net:TARGET_RANGE webcam" --fields ip_str,port,product
   shodan search "net:TARGET_RANGE Server: GoAhead" --fields ip_str,port

   # Routers and firewalls
   shodan search "net:TARGET_RANGE cisco" --fields ip_str,port,product
   shodan search "net:TARGET_RANGE mikrotik" --fields ip_str,port

   # Printers
   shodan search "net:TARGET_RANGE printer" --fields ip_str,port,product
   shodan search "net:TARGET_RANGE port:9100" --fields ip_str,port,product

   # Industrial control systems
   shodan search "net:TARGET_RANGE port:502" --fields ip_str,port,product
   shodan search "net:TARGET_RANGE port:44818" --fields ip_str,port
   ```

4. Shodan host details for a specific IP:
   ```bash
   shodan host TARGET_IP
   ```

5. Search Censys for IoT devices:
   ```bash
   censys search "ip:203.0.113.0/24 AND services.service_name:UPnP"
   censys search "ip:203.0.113.0/24 AND services.port:554"
   ```

6. Search ZoomEye (via API):
   ```bash
   curl -s -H "API-KEY: $ZOOMEYE_KEY" \
     "https://api.zoomeye.org/host/search?query=ip:203.0.113.0/24+device:router" \
     | jq '.matches[] | {ip, portinfo}'
   ```

7. Search for exposed MQTT brokers:
   ```bash
   shodan search "port:1883" "net:TARGET_RANGE" --fields ip_str,port,product
   shodan search "port:8883" "net:TARGET_RANGE" --fields ip_str,port
   ```

8. Search for exposed RTSP streams:
   ```bash
   shodan search "port:554 RTSP" "net:TARGET_RANGE" --fields ip_str,port
   ```

### Phase 2 -- Active Network Discovery

Discover IoT devices on local or target networks through active scanning.

1. ARP scan for local network device discovery:
   ```bash
   arp-scan --interface=eth0 --localnet
   ```

2. Scan for common IoT ports:
   ```bash
   nmap -sV -p 80,443,554,1883,8883,8080,8443,8081,9100,23,161,502,47808 \
     --open -oA iot-discovery TARGET_RANGE
   ```

3. UPnP/SSDP device discovery:
   ```bash
   gssdp-discover --timeout=10
   ```

4. Manual SSDP discovery with raw socket:
   ```bash
   echo -e "M-SEARCH * HTTP/1.1\r\nHost: 239.255.255.250:1900\r\nST: ssdp:all\r\nMAN: \"ssdp:discover\"\r\nMX: 3\r\n\r\n" \
     | socat - UDP4-DATAGRAM:239.255.255.250:1900
   ```

5. Nmap UPnP enumeration:
   ```bash
   nmap -sU -p 1900 --script upnp-info TARGET_RANGE
   ```

6. SNMP-based device discovery:
   ```bash
   snmpwalk -v2c -c public TARGET 1.3.6.1.2.1.1.1.0
   # Many IoT devices respond to SNMP with default community strings
   onesixtyone -c /usr/share/seclists/Discovery/SNMP/common-snmp-community-strings.txt \
     -i target-ips.txt
   ```

7. mDNS/Bonjour service discovery:
   ```bash
   avahi-browse -a -t -r 2>/dev/null
   # Or with Nmap
   nmap -sU -p 5353 --script dns-service-discovery TARGET_RANGE
   ```

8. Identify devices by MAC address OUI:
   ```bash
   # After ARP scan, look up manufacturer from MAC prefix
   arp-scan --localnet | awk '{print $2}' | sort -u \
     | while read mac; do
       echo -n "$mac: "
       grep -i "$(echo $mac | cut -d: -f1-3 | tr -d ':')" /usr/share/arp-scan/ieee-oui.txt 2>/dev/null \
         | head -1
     done
   ```

### Phase 3 -- Device Fingerprinting and Enumeration

Identify specific device types, models, firmware versions, and capabilities.

1. HTTP fingerprinting of web interfaces:
   ```bash
   while read ip; do
     echo -n "$ip: "
     curl -s -o /dev/null -w "%{http_code}" -m 5 "http://$ip/" 2>/dev/null
     echo -n " | "
     curl -s -m 5 "http://$ip/" 2>/dev/null | grep -ioE "<title>[^<]+" | head -1
     echo ""
   done < iot-hosts.txt > iot-http-fingerprint.txt
   ```

2. Banner grab across common IoT services:
   ```bash
   nmap -sV -sC -p 21,22,23,80,443,554,1883,8080 --open \
     -oA iot-banners TARGET_RANGE
   ```

3. Telnet enumeration (common on IoT):
   ```bash
   nmap -p 23 --script telnet-ntlm-info,telnet-encryption TARGET_RANGE
   ```

4. RTSP stream enumeration:
   ```bash
   nmap -p 554 --script rtsp-methods,rtsp-url-brute TARGET
   ```

5. Printer enumeration (PJL/PCL):
   ```bash
   nmap -p 9100 --script pjl-ready-message TARGET
   # PRET (Printer Exploitation Toolkit) for deeper enum
   ```

6. MQTT broker enumeration:
   ```bash
   # Test anonymous access
   mosquitto_sub -h TARGET -t '#' -v -C 10

   # List all topics
   mosquitto_sub -h TARGET -t '$SYS/#' -v -C 20
   ```

7. MQTT with authentication testing:
   ```bash
   mosquitto_sub -h TARGET -t '#' -u admin -P admin -v -C 5
   mosquitto_sub -h TARGET -t '#' -u guest -P guest -v -C 5
   ```

8. Check for exposed Modbus (ICS/SCADA):
   ```bash
   nmap -p 502 --script modbus-discover TARGET
   ```

### Phase 4 -- Default Credential Testing

Test discovered IoT devices for default and well-known credentials.

1. Test common IoT default credentials via HTTP:
   ```bash
   # Common web interface defaults
   curl -s -u admin:admin http://TARGET/ -o /dev/null -w "%{http_code}"
   curl -s -u admin:password http://TARGET/ -o /dev/null -w "%{http_code}"
   curl -s -u admin:1234 http://TARGET/ -o /dev/null -w "%{http_code}"
   curl -s -u root:root http://TARGET/ -o /dev/null -w "%{http_code}"
   curl -s -u admin: http://TARGET/ -o /dev/null -w "%{http_code}"
   ```

2. Hydra brute-force against IoT web interfaces:
   ```bash
   hydra -L iot-users.txt -P iot-passwords.txt http-get://TARGET -t 4 -V
   ```

3. Test Telnet default credentials:
   ```bash
   hydra -L iot-users.txt -P iot-passwords.txt telnet://TARGET -t 4 -V
   ```
   Common Telnet defaults: admin/admin, root/root, root/(empty),
   admin/1234, user/user, support/support.

4. Test SSH default credentials on IoT:
   ```bash
   hydra -L iot-users.txt -P iot-passwords.txt ssh://TARGET -t 4 -V
   ```

5. Test RTSP camera defaults:
   ```bash
   # Common RTSP URLs and credentials
   curl -s -u admin:admin "rtsp://TARGET:554/Streaming/Channels/101"
   curl -s -u admin:12345 "rtsp://TARGET:554/live/ch0"
   ```

6. Nmap brute-force scripts for common IoT services:
   ```bash
   nmap -p 23 --script telnet-brute \
     --script-args "userdb=iot-users.txt,passdb=iot-passwords.txt" TARGET
   ```

7. Test SNMP community strings on IoT devices:
   ```bash
   onesixtyone TARGET -c /usr/share/seclists/Discovery/SNMP/common-snmp-community-strings.txt
   ```

### Phase 5 -- Firmware and Advanced Analysis

Extract and analyze firmware from discovered IoT devices.

1. Download firmware from device web interface:
   ```bash
   # Many devices expose firmware download or backup functions
   curl -s -u admin:admin "http://TARGET/backup.bin" -o device-firmware.bin
   curl -s -u admin:admin "http://TARGET/cgi-bin/export_config" -o device-config.bin
   ```

2. Analyze firmware with binwalk:
   ```bash
   binwalk device-firmware.bin
   binwalk -e device-firmware.bin  # Extract embedded files
   ```

3. Search extracted firmware for credentials:
   ```bash
   grep -rn "password\|passwd\|secret\|key\|credential" _device-firmware.bin.extracted/
   find _device-firmware.bin.extracted/ -name "*.conf" -o -name "*.cfg" \
     -o -name "shadow" -o -name "passwd" | xargs cat
   ```

4. Search for hardcoded SSH keys in firmware:
   ```bash
   find _device-firmware.bin.extracted/ -name "*.pem" -o -name "*.key" \
     -o -name "authorized_keys" -o -name "id_rsa"
   ```

5. Check for known vulnerable firmware versions:
   ```bash
   # Cross-reference device model and firmware version against CVE databases
   searchsploit "device-model firmware-version"
   ```

6. Consolidate IoT device inventory:
   ```bash
   echo "=== IoT Device Inventory ===" > iot-inventory.txt
   echo "Date: $(date)" >> iot-inventory.txt
   echo "" >> iot-inventory.txt
   echo "IP | Type | Model | Firmware | Default Creds | Notes" >> iot-inventory.txt
   echo "---|------|-------|----------|---------------|------" >> iot-inventory.txt
   # Populate from enumeration results
   ```

## Quick Reference

| Task                       | Command / Tool                                          |
|----------------------------|---------------------------------------------------------|
| Shodan search              | `shodan search "net:RANGE device:camera"`              |
| Censys search              | `censys search "ip:RANGE"`                              |
| UPnP discovery             | `gssdp-discover --timeout=10`                           |
| ARP scan                   | `arp-scan --localnet`                                   |
| IoT port scan              | `nmap -sV -p 23,80,554,1883,9100 TARGET_RANGE`        |
| MQTT anon access           | `mosquitto_sub -h TARGET -t '#' -v -C 10`             |
| RTSP enumeration           | `nmap --script rtsp-url-brute -p 554 TARGET`           |
| Default cred test (HTTP)   | `curl -u admin:admin http://TARGET/`                   |
| Printer enum               | `nmap -p 9100 --script pjl-ready-message TARGET`      |
| Firmware analysis          | `binwalk -e firmware.bin`                               |

## Constraints

- IoT device scanning may disrupt fragile embedded systems; scan conservatively.
- Shodan and Censys queries are passive and do not touch the target directly.
- Default credential testing generates authentication logs on target devices.
- MQTT topic subscription may capture sensitive data; handle responsibly.
- Firmware extraction and analysis may require specialized hardware (JTAG, UART).
- Many IoT devices have limited logging; successful access may go undetected.
- ICS/SCADA device scanning (Modbus, BACnet) requires extreme caution to avoid
  disrupting operational technology environments.
- IoT devices on consumer networks may be out of scope; verify authorization.
- Some IoT manufacturers use the same hardcoded credentials across all devices of a model.
- Report all devices with default credentials as critical findings.
- Do not modify IoT device configurations unless explicitly authorized.
- UPnP/SSDP discovery works best on the local network segment.
