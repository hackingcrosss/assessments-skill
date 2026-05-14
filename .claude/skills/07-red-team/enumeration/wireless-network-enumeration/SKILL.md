---
name: wireless-network-enumeration
description: >
  Perform detailed wireless network enumeration using airodump-ng for AP discovery, client
  station identification, hidden SSID revelation, WPS PIN detection with wash, WiFi security
  protocol analysis (WPA2/WPA3), and signal strength mapping. Use when performing detailed
  wireless network enumeration.
---

# Wireless Network Enumeration

## Purpose

Systematically discover and enumerate wireless access points, client stations, security
configurations, and network topology to identify weak encryption, misconfigured access
points, hidden networks, WPS vulnerabilities, and rogue APs that could allow unauthorized
wireless network access or client attacks.

## Prerequisites

- **Tools**: aircrack-ng suite (airmon-ng, airodump-ng, aireplay-ng), wash, Kismet, Wireshark, Reaver, Bully, wifite2, iw, iwlist
- **Access**: Wireless adapter capable of monitor mode and packet injection (e.g., Alfa AWUS036ACH)
- **Scope**: Written authorization for wireless testing at specified physical locations
- **Configuration**: Compatible wireless driver installed; tested with `airmon-ng check`

## Core Workflow

### Phase 1 - Interface Preparation and Initial Discovery

1. Identify available wireless interfaces:
   ```bash
   iw dev
   iwconfig
   ip link show | grep -i wlan
   ```

2. Check for interfering processes and kill them:
   ```bash
   sudo airmon-ng check
   sudo airmon-ng check kill
   ```

3. Enable monitor mode:
   ```bash
   sudo airmon-ng start wlan0
   # Verify monitor mode
   iwconfig wlan0mon
   ```

4. Alternatively enable monitor mode with iw:
   ```bash
   sudo ip link set wlan0 down
   sudo iw dev wlan0 set type monitor
   sudo ip link set wlan0 up
   ```

5. Quick scan to identify nearby networks:
   ```bash
   sudo airodump-ng wlan0mon
   ```

6. Verify packet injection capability:
   ```bash
   sudo aireplay-ng --test wlan0mon
   ```

### Phase 2 - Access Point Enumeration with Airodump-ng

1. Full spectrum scan (2.4 GHz and 5 GHz):
   ```bash
   sudo airodump-ng wlan0mon --band abg
   ```

2. Scan specific bands:
   ```bash
   # 2.4 GHz only
   sudo airodump-ng wlan0mon --band bg
   # 5 GHz only
   sudo airodump-ng wlan0mon --band a
   ```

3. Capture with output to files:
   ```bash
   sudo airodump-ng wlan0mon --band abg -w capture_output --output-format csv,pcap,kismet
   ```

4. Filter by specific channel:
   ```bash
   sudo airodump-ng wlan0mon --channel 6
   sudo airodump-ng wlan0mon --channel 36,40,44,48
   ```

5. Target specific BSSID:
   ```bash
   sudo airodump-ng wlan0mon --bssid TARGET_BSSID --channel TARGET_CHANNEL -w target_capture
   ```

6. Parse airodump-ng CSV output for analysis:
   ```bash
   # Extract AP information
   awk -F, '/^[0-9A-F]{2}:/{print $1","$4","$6","$7","$8","$14}' capture_output-01.csv | \
     column -t -s','
   ```

### Phase 3 - Client Station Discovery

1. Monitor associated client stations:
   ```bash
   sudo airodump-ng wlan0mon --bssid TARGET_BSSID --channel TARGET_CHANNEL -w clients
   ```

2. Extract client information from capture:
   ```bash
   # Client section starts after second header in CSV
   awk '/Station MAC/,0' clients-01.csv | tail -n +2 | \
     awk -F, '{print "Client: "$1" -> AP: "$6" Power: "$4" Probes: "$7}'
   ```

3. Identify probe requests to map client behavior:
   ```bash
   sudo airodump-ng wlan0mon --band abg 2>&1 | tee probe_data.txt
   # Extract probe requests from pcap
   tshark -r clients-01.cap -Y "wlan.fc.type_subtype == 0x04" \
     -T fields -e wlan.sa -e wlan_mgt.ssid 2>/dev/null | sort -u
   ```

4. Count unique clients per AP:
   ```bash
   tshark -r capture_output-01.cap -Y "wlan.fc.type_subtype == 0x00" \
     -T fields -e wlan.da -e wlan.sa 2>/dev/null | sort | uniq -c | sort -rn
   ```

### Phase 4 - Hidden SSID Revelation

1. Identify hidden SSIDs (shown as empty or length-only):
   ```bash
   sudo airodump-ng wlan0mon --band abg 2>&1 | grep "<length"
   ```

2. Wait for client association to reveal SSID passively:
   ```bash
   sudo airodump-ng wlan0mon --bssid HIDDEN_BSSID --channel CHANNEL -w hidden_reveal
   ```

3. Force client deauthentication to capture reassociation:
   ```bash
   sudo aireplay-ng --deauth 5 -a HIDDEN_BSSID wlan0mon
   # Monitor for SSID in reassociation frames
   sudo airodump-ng wlan0mon --bssid HIDDEN_BSSID --channel CHANNEL
   ```

4. Extract revealed SSID from capture:
   ```bash
   tshark -r hidden_reveal-01.cap -Y "wlan_mgt.ssid && wlan.bssid == HIDDEN_BSSID" \
     -T fields -e wlan_mgt.ssid 2>/dev/null | sort -u
   ```

5. Attempt SSID brute-force with mdk3/mdk4:
   ```bash
   sudo mdk4 wlan0mon p -t HIDDEN_BSSID -f /usr/share/wordlists/ssid-list.txt
   ```

### Phase 5 - WPS PIN Detection and Analysis

1. Scan for WPS-enabled access points:
   ```bash
   sudo wash -i wlan0mon
   sudo wash -i wlan0mon -5  # Include 5 GHz
   ```

2. Check WPS lock status:
   ```bash
   sudo wash -i wlan0mon | awk '{print $1" "$5" "$6" WPS:"$4}'
   ```

3. Detailed WPS information:
   ```bash
   sudo wash -i wlan0mon -j  # JSON output
   ```

4. Test WPS with Reaver (check mode only):
   ```bash
   sudo reaver -i wlan0mon -b TARGET_BSSID -c CHANNEL -vv -K  # Pixie dust check
   ```

5. Test WPS with Bully:
   ```bash
   sudo bully wlan0mon -b TARGET_BSSID -c CHANNEL -d --pixiewps
   ```

6. Check for known WPS PIN algorithms:
   ```bash
   # ComputePIN, easyboxPIN, etc.
   python3 -c "
   mac = 'AA:BB:CC:DD:EE:FF'  # Target BSSID
   mac_int = int(mac.replace(':',''), 16)
   pin = mac_int % 10000000
   # WPS checksum digit
   accum = 0
   t = pin
   while t:
       accum += 3 * (t % 10)
       t //= 10
       accum += t % 10
       t //= 10
   digit = (10 - accum % 10) % 10
   print(f'Possible PIN: {pin:07d}{digit}')
   "
   ```

### Phase 6 - Security Protocol Analysis

1. Identify encryption and authentication types per AP:
   ```bash
   # From airodump-ng CSV
   awk -F, '/^[0-9A-F]{2}:/{print "BSSID:"$1" ENC:"$6" CIPHER:"$7" AUTH:"$8" ESSID:"$14}' \
     capture_output-01.csv
   ```

2. Identify WPA2 vs WPA3 support:
   ```bash
   # Check for SAE (WPA3) in beacon frames
   tshark -r capture_output-01.cap \
     -Y "wlan.fc.type_subtype == 0x08" \
     -T fields -e wlan.bssid -e wlan_mgt.ssid -e wlan.rsn.akms.type 2>/dev/null | sort -u
   # AKM type 8 = SAE (WPA3-Personal)
   # AKM type 18 = OWE (Enhanced Open)
   ```

3. Check for WPA2-Enterprise (802.1X):
   ```bash
   tshark -r capture_output-01.cap \
     -Y "eapol" \
     -T fields -e wlan.sa -e eap.type 2>/dev/null | sort -u
   ```

4. Identify deprecated security (WEP, WPA-TKIP):
   ```bash
   awk -F, '/^[0-9A-F]{2}:/{if($6 ~ /WEP/ || $7 ~ /TKIP/) print "WEAK: "$1" "$6" "$7" "$14}' \
     capture_output-01.csv
   ```

5. Check for OWE (Opportunistic Wireless Encryption) / Enhanced Open:
   ```bash
   tshark -r capture_output-01.cap \
     -Y "wlan.fc.type_subtype == 0x08 && wlan.rsn.akms.type == 18" \
     -T fields -e wlan.bssid -e wlan_mgt.ssid 2>/dev/null
   ```

6. Identify PMF (Protected Management Frames) support:
   ```bash
   tshark -r capture_output-01.cap \
     -Y "wlan.fc.type_subtype == 0x08" \
     -T fields -e wlan.bssid -e wlan_mgt.ssid -e wlan.rsn.capabilities.mfpc -e wlan.rsn.capabilities.mfpr \
     2>/dev/null | sort -u
   ```

### Phase 7 - Signal Strength Mapping and Rogue AP Detection

1. Record signal strength data per AP:
   ```bash
   sudo airodump-ng wlan0mon --band abg -w signal_map --output-format csv
   # Extract power levels
   awk -F, '/^[0-9A-F]{2}:/{print "BSSID:"$1" Power:"$9"dBm Channel:"$4" ESSID:"$14}' \
     signal_map-01.csv | sort -t: -k3 -n
   ```

2. Detect potential rogue APs (same SSID, different BSSID or channel):
   ```bash
   awk -F, '/^[0-9A-F]{2}:/{gsub(/^ /,"",$14); ssids[$14]=ssids[$14]" "$1}' \
     capture_output-01.csv
   awk -F, '/^[0-9A-F]{2}:/{gsub(/^ /,"",$14); print $14"|"$1"|"$4"|"$6}' \
     capture_output-01.csv | sort -t'|' -k1,1 | \
     awk -F'|' '{if(last==$1 && NR>1) print "POSSIBLE ROGUE: "$0; last=$1}'
   ```

3. Compare discovered APs against authorized AP list:
   ```bash
   # authorized_aps.txt contains known BSSIDs
   awk -F, '/^[0-9A-F]{2}:/{gsub(/ /,"",$1); print $1}' capture_output-01.csv | \
     while read bssid; do
       grep -qi "$bssid" authorized_aps.txt || echo "UNAUTHORIZED AP: $bssid"
     done
   ```

4. Use Kismet for comprehensive wireless monitoring:
   ```bash
   kismet -c wlan0mon
   # Access Kismet web UI at http://localhost:2501
   # REST API access
   curl -s "http://localhost:2501/devices/last-time/60/devices.json" | \
     jq '.[] | {macaddr: .kismet_device_base_macaddr, type: .kismet_device_base_type, signal: .kismet_device_base_signal}'
   ```

5. Generate signal heatmap data:
   ```bash
   # Collect GPS-tagged data (requires GPS receiver)
   sudo airodump-ng wlan0mon --band abg --gpsd -w gps_scan
   # Convert to KML for mapping
   airodump-ng-oui-update
   ```

## Quick Reference

| Test                        | Command                                                       |
|-----------------------------|---------------------------------------------------------------|
| Enable monitor mode         | `sudo airmon-ng start wlan0`                                  |
| Full spectrum scan          | `sudo airodump-ng wlan0mon --band abg`                        |
| Target specific AP          | `sudo airodump-ng wlan0mon --bssid BSSID -c CH`               |
| WPS scan                    | `sudo wash -i wlan0mon`                                       |
| Hidden SSID deauth          | `sudo aireplay-ng --deauth 5 -a BSSID wlan0mon`               |
| Client stations             | Parse airodump CSV Station section                            |
| Security protocol check     | Check ENC/CIPHER/AUTH columns in airodump output              |
| Rogue AP detection          | Compare discovered BSSIDs against authorized list             |
| Kismet scan                 | `kismet -c wlan0mon`                                          |
| Injection test              | `sudo aireplay-ng --test wlan0mon`                            |

## Constraints

- Only perform wireless testing at physical locations authorized in the engagement scope
- Do not perform deauthentication attacks on networks outside scope
- Minimize deauth frames to reduce impact on legitimate users
- Do not connect to discovered networks without authorization
- Do not crack WPA/WPA2 handshakes unless explicitly authorized for that testing phase
- Disable monitor mode and restore interfaces when enumeration is complete
- Handle captured handshakes and probe data as sensitive material
- Comply with local radio frequency regulations (FCC, ETSI, etc.)
- Document physical testing location and time windows for all wireless activity
- Do not amplify transmit power beyond regulatory limits
- Report rogue access points immediately to the engagement lead
