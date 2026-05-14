---
name: iot-testing-methodology
description: >
  IoT security testing methodology, firmware extraction and analysis (binwalk,
  firmware-mod-kit), hardware interfaces (UART, JTAG, SPI), network protocol
  testing, default credentials, update mechanism analysis, OWASP IoT Top 10.
  Use when performing IoT device security testing.
---

# IoT Testing Methodology

## Purpose

Provide a structured methodology for security testing of IoT devices
covering firmware analysis, hardware interface exploitation, network
protocol assessment, and cloud backend testing. Maps testing activities
to the OWASP IoT Top 10 and includes practical guidance for common
IoT attack surfaces.

## Prerequisites

- Physical access to the target IoT device
- Hardware tools:
  - USB-to-UART adapter (FTDI, CP2102, or Bus Pirate)
  - JTAG/SWD debugger (J-Link, ST-Link, or Bus Pirate)
  - Logic analyzer (Saleae or compatible)
  - SPI flash programmer (CH341A or Flashrom-compatible)
  - Soldering equipment (for accessing test points)
  - Multimeter
- Software tools:
  - binwalk, firmware-mod-kit, jefferson (JFFS2)
  - Ghidra or IDA Pro for binary analysis
  - Wireshark, tcpdump for network analysis
  - nmap, masscan for network scanning
  - Burp Suite for web/API interface testing
- Written authorization from device manufacturer or asset owner
- Isolated test network (do not connect untrusted IoT devices to production)

## Core Workflow

### Phase 1 -- OWASP IoT Top 10 Reference

Map all testing activities to the OWASP IoT Top 10 (2018).

| ID  | Vulnerability                        | Testing Focus                    |
|-----|--------------------------------------|----------------------------------|
| I1  | Weak, Guessable, or Hardcoded Passwords | Default creds, password policy|
| I2  | Insecure Network Services            | Open ports, vulnerable services  |
| I3  | Insecure Ecosystem Interfaces        | Web, API, cloud, mobile app      |
| I4  | Lack of Secure Update Mechanism      | OTA updates, firmware signing    |
| I5  | Use of Insecure or Outdated Components| CVE scanning, library versions  |
| I6  | Insufficient Privacy Protection      | Data collection, PII handling    |
| I7  | Insecure Data Transfer and Storage   | Encryption in transit/at rest    |
| I8  | Lack of Device Management            | Asset tracking, decommissioning  |
| I9  | Insecure Default Settings            | Out-of-box security posture      |
| I10 | Lack of Physical Hardening           | Debug interfaces, tamper detect  |

### Phase 2 -- Reconnaissance and Profiling

Profile the device before invasive testing.

```bash
# Network reconnaissance
nmap -sV -sC -p- -oA iot-device DEVICE_IP
# Common IoT ports: 22 (SSH), 23 (Telnet), 80/443 (Web),
# 1883/8883 (MQTT), 5683 (CoAP), 8080 (Alt HTTP)

# Identify device type and firmware version
curl http://DEVICE_IP/ -v
# Check for model/version in HTTP headers or web interface

# Search for known vulnerabilities
searchsploit "device model"
# Check CVE databases for known firmware vulnerabilities

# Capture network traffic
tcpdump -i eth0 host DEVICE_IP -w iot-capture.pcap
# Analyze with Wireshark for protocols, plaintext data, destinations

# DNS analysis - where does the device communicate?
tcpdump -i eth0 host DEVICE_IP and port 53 -nn

# Check for UPnP/SSDP
nmap --script upnp-info -p 1900 DEVICE_IP
```

### Phase 3 -- Firmware Extraction and Analysis

Extract and analyze the device firmware.

**Firmware acquisition methods (in order of preference):**
1. Download from manufacturer website
2. Capture OTA update
3. Extract from flash chip (SPI/NAND)
4. Dump via debug interface (UART/JTAG)

```bash
# Download firmware from manufacturer
wget https://manufacturer.com/firmware/device-v2.1.bin

# Extract firmware with binwalk
binwalk -e firmware.bin
# Output: extracted filesystem in _firmware.bin.extracted/

# Analyze firmware contents
binwalk firmware.bin
# Look for: filesystem types, compression, crypto signatures

# Deep extraction
binwalk -Me firmware.bin  # Recursive extraction

# For JFFS2 filesystems
jefferson firmware.jffs2 -d output/

# For SquashFS
unsquashfs filesystem.squashfs

# Analyze extracted filesystem
# Search for credentials
grep -rn "password\|passwd\|secret\|api_key" extracted-fs/
find extracted-fs/ -name "*.conf" -o -name "*.cfg" -o -name "*.ini" | \
    xargs grep -l "pass\|key\|secret"

# Search for certificates and keys
find extracted-fs/ -name "*.pem" -o -name "*.key" -o -name "*.crt"

# Identify binaries and services
file extracted-fs/usr/bin/*
strings extracted-fs/usr/bin/custom_service | grep -i "http\|login\|pass"

# Check for hardcoded credentials
strings firmware.bin | grep -iE "admin|root|password|default"

# Analyze web application files
ls extracted-fs/www/ extracted-fs/var/www/
# Review CGI scripts, Lua files, PHP for vulnerabilities

# Check shadow/passwd files
cat extracted-fs/etc/shadow
cat extracted-fs/etc/passwd
# Use hashcat/john to crack any hashes found
```

**SPI flash extraction (hardware):**
```bash
# Connect SPI flash programmer (CH341A) to flash chip
# Identify chip: read markings or use flashrom detection
flashrom -p ch341a_spi --read firmware_dump.bin

# Verify dump integrity (read twice and compare)
flashrom -p ch341a_spi --read firmware_dump_2.bin
md5sum firmware_dump.bin firmware_dump_2.bin
# Hashes should match
```

### Phase 4 -- Hardware Interface Testing

Access debug interfaces on the PCB.

**UART (Universal Asynchronous Receiver-Transmitter):**
```bash
# Identify UART pins on PCB
# Look for 3-4 pin headers labeled TX, RX, GND, VCC
# Use multimeter to identify GND (ground) and VCC (3.3V or 5V)
# Use logic analyzer to identify TX (active during boot)

# Connect USB-to-UART adapter
# TX (device) -> RX (adapter)
# RX (device) -> TX (adapter)
# GND (device) -> GND (adapter)

# Open serial connection
screen /dev/ttyUSB0 115200
# Common baud rates: 9600, 19200, 38400, 57600, 115200

# If unknown baud rate, use baudrate detection
python3 baudrate.py -p /dev/ttyUSB0

# Look for:
# - Boot log with debug information
# - Login prompt (try default credentials)
# - U-Boot bootloader access (interrupt boot with key press)
# - Root shell without authentication
```

**JTAG/SWD (Joint Test Action Group / Serial Wire Debug):**
```bash
# Identify JTAG pins (TDI, TDO, TCK, TMS, GND)
# Use JTAGulator or manual probing

# Connect with OpenOCD
openocd -f interface/jlink.cfg -f target/stm32f1x.cfg

# Dump firmware via JTAG
openocd -f interface/jlink.cfg -f target/stm32f1x.cfg \
    -c "init; halt; flash read_image firmware.bin 0x08000000 0x100000; exit"

# Debug live firmware
# Set breakpoints, inspect memory, modify execution flow
```

### Phase 5 -- Network Protocol Testing

Test IoT-specific network protocols.

```bash
# MQTT testing (common IoT messaging protocol)
# Subscribe to all topics
mosquitto_sub -h DEVICE_IP -t '#' -v
# Publish test messages
mosquitto_pub -h DEVICE_IP -t 'device/control' -m '{"cmd":"reboot"}'
# Check for authentication bypass
mosquitto_sub -h DEVICE_IP -t '#' -v  # No credentials

# CoAP testing (Constrained Application Protocol)
coap-client -m get coap://DEVICE_IP/.well-known/core
coap-client -m get coap://DEVICE_IP/sensor/temperature

# BLE (Bluetooth Low Energy) testing
# Scan for BLE devices
hcitool lescan
# Enumerate GATT services and characteristics
gatttool -b DEVICE_MAC -I
# Within gatttool:
# connect
# primary  (list services)
# characteristics  (list characteristics)
# char-read-hnd 0x0025  (read characteristic value)

# Zigbee testing (requires compatible hardware)
# KillerBee framework with compatible adapter
zbstumbler  # Discover Zigbee networks
zbdump -c 15 -f capture.pcap  # Capture Zigbee traffic

# UPnP/SSDP abuse
miranda  # UPnP testing tool
# Discover and interact with UPnP services
```

### Phase 6 -- Update Mechanism Analysis

Test the firmware update process for security weaknesses.

```bash
# Capture OTA update traffic
mitmproxy --mode transparent
# Configure device to route through proxy
# Trigger firmware update and capture traffic

# Analyze update mechanism
# Check for:
# - HTTPS used for download? (or plain HTTP)
# - Firmware signature verification?
# - Certificate pinning on update server?
# - Rollback protection (can old firmware be installed)?

# Test firmware modification
# If no signing:
# 1. Extract firmware
binwalk -e firmware.bin
# 2. Modify (add backdoor, change config)
echo "attacker_key" >> extracted/etc/authorized_keys
# 3. Repack
firmware-mod-kit/build-firmware.sh extracted/
# 4. Attempt to flash modified firmware
# If accepted, update mechanism lacks integrity verification

# Check for update server hijacking
# Can DNS be spoofed to redirect update requests?
# Is the update URL configurable?
```

### Phase 7 -- Cloud and Mobile Companion Testing

Test the broader IoT ecosystem.

```bash
# Test cloud API endpoints
# Capture API traffic from mobile app or device
mitmproxy  # Intercept HTTPS traffic

# Test for:
# - IDOR on device management APIs
# - Insecure direct device control via API
# - Shared secrets across all devices of same model
# - Device claiming/unclaiming vulnerabilities

# Test mobile companion app
# Apply mobile-testing-methodology skill for full mobile assessment
# Focus on:
# - BLE communication security
# - API credential storage
# - Device pairing process security
```

## Quick Reference

| Attack Surface         | Tools                              | OWASP IoT Top 10    |
|------------------------|------------------------------------|----------------------|
| Firmware               | binwalk, Ghidra, strings           | I4, I5               |
| UART/Serial            | screen, minicom, Bus Pirate        | I10                  |
| JTAG/SWD               | OpenOCD, J-Link                    | I10                  |
| SPI Flash              | flashrom, CH341A programmer        | I10                  |
| Network Services       | nmap, Wireshark, Burp Suite        | I2, I7               |
| MQTT                   | mosquitto_sub/pub, mqtt-explorer   | I2, I7               |
| BLE                    | gatttool, hcitool, nRF Connect     | I2, I7               |
| Web Interface          | Burp Suite, nikto                  | I1, I3               |
| Default Credentials    | SecLists, manufacturer docs        | I1, I9               |
| Update Mechanism       | mitmproxy, firmware-mod-kit        | I4                   |
| Cloud Backend          | Burp Suite, Postman                | I3, I6               |

## Constraints

- Physical hardware testing may permanently damage the device; use spare units
- Always work on an isolated network; compromised IoT devices may attack other hosts
- Firmware modification for testing is acceptable; distributing modified firmware is not
- Some hardware interfaces may require soldering; ensure proper ESD precautions
- Radio frequency testing (Zigbee, Z-Wave, BLE) must comply with local RF regulations
- Do not test devices belonging to other users or connected to shared infrastructure
- IoT testing timelines are longer than software-only tests due to hardware analysis
- Document all physical modifications made to test devices
- Return devices to original state when possible after testing
