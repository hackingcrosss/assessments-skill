---
name: bluetooth-ble-recon
description: >
  Bluetooth device scanning (hcitool, btscanner), BLE enumeration (bettercap, nRF Connect),
  GATT service discovery, identifying Bluetooth-enabled targets.
  Use when discovering Bluetooth or BLE devices in scope.
---

# Bluetooth and BLE Reconnaissance

## Purpose

Bluetooth and Bluetooth Low Energy (BLE) reconnaissance identifies wireless-capable devices in the
target environment that may be vulnerable to pairing attacks, GATT exploitation, or information
disclosure. IoT devices, medical equipment, industrial controls, smart locks, and mobile devices
all present Bluetooth attack surfaces. This skill covers device discovery, service enumeration,
GATT profile analysis, and techniques for identifying exploitable Bluetooth configurations.

## Prerequisites

- **BlueZ stack**: `sudo apt install bluez bluez-tools`
- **hcitool/hciconfig**: Part of BlueZ (deprecated but still functional)
- **bluetoothctl**: Modern BlueZ interface
- **Bettercap** (2.0+): `sudo apt install bettercap`
- **gatttool**: Part of BlueZ package
- **Wireshark/tshark**: With Bluetooth capture support
- **btscanner**: `sudo apt install btscanner`
- **Ubertooth One** (optional): For advanced Bluetooth sniffing
- **nRF52840 dongle** (optional): For BLE sniffing and injection
- **spooftooph**: `sudo apt install spooftooph`
- **Bluetooth adapter**: USB Bluetooth 4.0+ adapter with HCI support
- **Physical proximity**: Bluetooth range is typically 10-100 meters

## Core Workflow

### Phase 1: Adapter Setup and Verification

Prepare the Bluetooth adapter for scanning operations.

```bash
# Check Bluetooth adapter status
hciconfig -a

# Bring up the adapter if down
sudo hciconfig hci0 up

# Verify adapter capabilities
sudo hciconfig hci0 features

# Check BLE support
sudo hciconfig hci0 lestates

# Reset adapter if issues
sudo hciconfig hci0 reset

# Set adapter as discoverable (for pairing tests)
sudo hciconfig hci0 piscan

# Modern interface - bluetoothctl
bluetoothctl
# In bluetoothctl:
# show                  (adapter info)
# power on
# agent on

# Check Bluetooth service status
sudo systemctl status bluetooth

# Start Bluetooth service if needed
sudo systemctl start bluetooth
```

### Phase 2: Classic Bluetooth Device Discovery

Scan for discoverable Bluetooth Classic (BR/EDR) devices.

```bash
# Standard inquiry scan (discovers nearby devices)
hcitool scan

# Extended inquiry with device names
hcitool scan --flush

# Inquiry with RSSI (signal strength)
hcitool inq

# Btscanner for interactive Bluetooth scanning
sudo btscanner

# Bluetoothctl scanning
bluetoothctl
# scan on
# (wait for devices to appear)
# devices
# info <MAC>
# scan off

# SDP service discovery on found device
sdptool browse <target-bt-mac>

# Search for specific services
sdptool search SP    # Serial Port
sdptool search FTP   # File Transfer
sdptool search NAP   # Network Access
sdptool search DUN   # Dialup Networking

# Get detailed device info
hcitool info <target-bt-mac>

# Check if device is reachable
l2ping -c 3 <target-bt-mac>

# Name resolution for known MAC
hcitool name <target-bt-mac>

# Continuous scanning with timestamps
while true; do
  echo "=== $(date) ==="
  hcitool scan --flush 2>/dev/null
  sleep 10
done
```

### Phase 3: BLE Device Discovery

Enumerate Bluetooth Low Energy devices and their advertising data.

```bash
# BLE scan with hcitool
sudo hcitool lescan

# BLE scan with duplicates (see all advertisements)
sudo hcitool lescan --duplicates

# BLE scan with passive mode (no scan requests)
sudo hcitool lescan --passive

# Bettercap BLE scanning
sudo bettercap -eval "ble.recon on"

# Bettercap with continuous display
sudo bettercap
# In bettercap:
# ble.recon on
# (wait for devices)
# ble.show
# ble.enum <target-ble-mac>

# Bluetoothctl LE scanning
bluetoothctl
# menu scan
# transport le
# back
# scan on

# Tshark BLE capture (with appropriate interface)
sudo tshark -i bluetooth0 -f "bluetooth.addr == <target-ble-mac>"

# Filter BLE by RSSI threshold (signal strength)
sudo bettercap -eval "set ble.recon.min_rssi -60; ble.recon on"

# Scan for specific BLE service UUIDs
sudo bettercap
# ble.recon on
# ble.show
# (look for devices advertising specific service UUIDs)
```

### Phase 4: GATT Service and Characteristic Enumeration

Discover GATT services, characteristics, and descriptors on BLE devices.

```bash
# Connect and discover all services with gatttool
gatttool -b <target-ble-mac> --primary

# Discover all characteristics
gatttool -b <target-ble-mac> --characteristics

# Read all characteristic values
gatttool -b <target-ble-mac> --char-read -a <handle>

# Interactive gatttool session
gatttool -b <target-ble-mac> -I
# connect
# primary
# characteristics
# char-read-hnd <handle>
# char-write-req <handle> <value>
# disconnect

# Bettercap GATT enumeration
sudo bettercap
# ble.recon on
# ble.enum <target-ble-mac>
# (lists all services, characteristics, and properties)

# Read specific GATT characteristic
gatttool -b <target-ble-mac> --char-read --uuid=0x2a00

# Common GATT UUIDs to check:
# 0x2a00 - Device Name
# 0x2a01 - Appearance
# 0x2a04 - Peripheral Preferred Connection Parameters
# 0x2a05 - Service Changed
# 0x2a19 - Battery Level
# 0x2a24 - Model Number
# 0x2a25 - Serial Number
# 0x2a26 - Firmware Revision
# 0x2a27 - Hardware Revision
# 0x2a28 - Software Revision
# 0x2a29 - Manufacturer Name

# Read device information service
for uuid in 0x2a24 0x2a25 0x2a26 0x2a27 0x2a28 0x2a29; do
  echo "UUID $uuid:"
  gatttool -b <target-ble-mac> --char-read --uuid=$uuid 2>/dev/null
done

# Write to a characteristic (test writable attributes)
gatttool -b <target-ble-mac> --char-write-req -a <handle> -n <hex-value>

# Subscribe to notifications
gatttool -b <target-ble-mac> --char-write-req -a <notify-handle> -n 0100 --listen
```

### Phase 5: Bluetooth Vulnerability Assessment

Test for common Bluetooth security weaknesses.

```bash
# Check pairing mode
hcitool info <target-bt-mac> | grep -i "mode"

# Attempt unauthenticated pairing
bluetoothctl
# pair <target-bt-mac>
# (observe if pairing requires PIN or is "Just Works")

# KNOB attack detection - check supported key lengths
sudo btmgmt info

# Check for BlueKeep-style vulnerabilities via SDP
sdptool browse <target-bt-mac> | grep -i "profile\|version\|channel"

# MAC address spoofing for re-pairing attacks
sudo spooftooph -i hci0 -a <spoofed-mac>

# Crackle - crack BLE Legacy pairing
sudo crackle -i ble-capture.pcap -o decrypted.pcap

# Redfang - find non-discoverable Bluetooth devices (brute-force)
sudo redfang -r <mac-range> -n

# Check OBEX push vulnerability
ussp-push <target-bt-mac>@<channel> test.txt test.txt

# Test for BlueBorne-related services
sdptool browse <target-bt-mac> | grep -iE "BNEP|L2CAP|SDP"

# BLE replay attack test
# Capture legitimate BLE interaction
sudo btlejack -d <target-ble-mac> -c -o capture.pcap
# Replay captured packets
sudo btlejack -r capture.pcap
```

### Phase 6: Advanced Sniffing with Ubertooth

For deeper analysis using the Ubertooth One hardware.

```bash
# Ubertooth spectrum analysis
ubertooth-specan

# Sniff Bluetooth Classic traffic (follow specific piconet)
ubertooth-btbb -l <target-bt-lap>

# BLE promiscuous sniffing
ubertooth-btle -p

# Follow specific BLE connection
ubertooth-btle -f -t <target-ble-mac>

# Capture BLE advertising packets
ubertooth-btle -A -p

# Save capture to PCAP
ubertooth-btle -p -c capture.pcap

# Pipe to Wireshark for real-time analysis
ubertooth-btle -f -t <target-ble-mac> -c /tmp/pipe &
wireshark -k -i /tmp/pipe

# nRF Sniffer (with nRF52840 dongle)
# Use with Wireshark nRF Sniffer plugin
# Configure in Wireshark: Capture > Options > nRF Sniffer
```

### Phase 7: Results Aggregation and Reporting

```bash
# Export discovered devices
bluetoothctl devices > bt-devices.txt

# Summarize GATT services
echo "=== BLE Device GATT Summary ===" > ble-report.txt
echo "Target: <target-ble-mac>" >> ble-report.txt
echo "Date: $(date)" >> ble-report.txt
echo "" >> ble-report.txt
echo "--- Services ---" >> ble-report.txt
gatttool -b <target-ble-mac> --primary >> ble-report.txt
echo "" >> ble-report.txt
echo "--- Characteristics ---" >> ble-report.txt
gatttool -b <target-ble-mac> --characteristics >> ble-report.txt

# Parse Bettercap BLE output
# Bettercap saves events to ~/bettercap-events.log

# Convert Ubertooth captures for analysis
ubertooth-btbb -r capture.bin -p -c output.pcap
```

## Quick Reference

| Task | Command |
|------|---------|
| Classic BT scan | `hcitool scan` |
| BLE scan | `sudo hcitool lescan` |
| BLE scan (bettercap) | `sudo bettercap -eval "ble.recon on"` |
| SDP service browse | `sdptool browse <mac>` |
| GATT services | `gatttool -b <mac> --primary` |
| GATT characteristics | `gatttool -b <mac> --characteristics` |
| Read characteristic | `gatttool -b <mac> --char-read -a <handle>` |
| Device reachability | `l2ping -c 3 <mac>` |
| Interactive GATT | `gatttool -b <mac> -I` |
| Ubertooth BLE sniff | `ubertooth-btle -p` |

## Constraints

- **Range limitations**: Bluetooth Classic ~10-100m, BLE ~50-200m; results depend on antenna quality
- **Discoverable mode**: Many devices are non-discoverable by default; brute-force MAC scanning is very slow
- **BLE pairing**: GATT reads may require bonding/pairing; some characteristics are protected
- **Frequency hopping**: Classic Bluetooth hops across 79 channels; passive sniffing requires Ubertooth
- **BLE 4.2+ security**: LE Secure Connections with ECDH resist passive eavesdropping
- **Adapter limitations**: Cheap USB adapters may have poor range and limited BLE support
- **Interference**: 2.4GHz band congestion from WiFi affects Bluetooth performance
- **Legal compliance**: Interacting with Bluetooth devices without authorization may violate laws
- **Device disruption**: Connection attempts may disconnect legitimate users from the target device
- **IoT diversity**: IoT devices implement Bluetooth profiles inconsistently; expect unexpected behavior
- **Physical security**: Bluetooth recon requires physical proximity; consider OPSEC implications
