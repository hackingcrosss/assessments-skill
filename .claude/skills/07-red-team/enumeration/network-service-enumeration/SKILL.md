---
name: network-service-enumeration
description: >
  Perform comprehensive network service enumeration across all discovered ports including
  Nmap service and version detection, protocol identification on non-standard ports, UDP
  service enumeration, and service-specific NSE scripts. Use when performing comprehensive
  network service identification across discovered hosts.
---

# Network Service Enumeration

## Purpose

Perform thorough service identification and version fingerprinting across discovered hosts
and ports. Map all running services, determine software versions, identify non-standard port
usage, enumerate UDP services, and execute targeted NSE scripts to extract actionable
intelligence for further penetration testing phases.

## Prerequisites

- **Tools**: Nmap, Masscan, Netcat (nc/ncat), Amap, banner-grab scripts, svwar (SIP)
- **Access**: Network connectivity to target hosts; root/sudo for SYN scans and UDP
- **Scope**: Written authorization with defined target IP ranges and port ranges
- **Configuration**: Nmap installed with NSE scripts updated (`nmap --script-updatedb`)

## Core Workflow

### Phase 1 - Initial Port Discovery and Service Detection

1. Run comprehensive TCP service version detection:
   ```bash
   sudo nmap -sV -sC -p- -T4 --open -oA full-tcp-scan TARGET_IP
   ```

2. Run targeted version detection on discovered ports:
   ```bash
   sudo nmap -sV --version-intensity 5 -p PORT_LIST TARGET_IP -oA version-scan
   ```

3. Fast initial scan with Masscan followed by Nmap fingerprinting:
   ```bash
   sudo masscan TARGET_RANGE -p0-65535 --rate=1000 -oG masscan-results.txt
   # Parse masscan results and feed to Nmap
   grep "open" masscan-results.txt | awk '{print $4}' | sort -u > live-hosts.txt
   sudo nmap -sV -sC -iL live-hosts.txt -p DISCOVERED_PORTS -oA nmap-version-scan
   ```

4. Aggressive service detection with OS fingerprinting:
   ```bash
   sudo nmap -A -T4 -p PORT_LIST TARGET_IP -oA aggressive-scan
   ```

5. Detect services on non-standard ports:
   ```bash
   sudo nmap -sV --version-all -p PORT TARGET_IP
   ncat -v TARGET_IP PORT </dev/null 2>&1 | head -5
   ```

### Phase 2 - UDP Service Enumeration

1. Top UDP port scan:
   ```bash
   sudo nmap -sU --top-ports 200 -T4 TARGET_IP -oA udp-top200
   ```

2. Targeted UDP version detection:
   ```bash
   sudo nmap -sU -sV -p 53,67,68,69,111,123,137,138,161,162,500,514,520,623,1434,1900,4500,5353,11211 \
     TARGET_IP -oA udp-targeted
   ```

3. Combined TCP/UDP scan:
   ```bash
   sudo nmap -sS -sU -sV -p T:80,443,8080,8443,U:53,161,500 TARGET_IP -oA combined-scan
   ```

4. SNMP-specific enumeration:
   ```bash
   sudo nmap -sU -p 161 --script=snmp-info,snmp-interfaces,snmp-netstat,snmp-processes,snmp-sysdescr \
     TARGET_IP -oA snmp-enum
   ```

5. DNS UDP enumeration:
   ```bash
   sudo nmap -sU -p 53 --script=dns-recursion,dns-service-discovery,dns-nsid TARGET_IP
   ```

### Phase 3 - Service-Specific NSE Script Enumeration

1. HTTP/HTTPS service enumeration:
   ```bash
   nmap -p 80,443,8080,8443 --script=http-title,http-headers,http-methods,http-server-header,\
   http-robots.txt,http-enum,http-auth,http-favicon-identify TARGET_IP -oA http-enum
   ```

2. SSH enumeration:
   ```bash
   nmap -p 22 --script=ssh2-enum-algos,ssh-hostkey,ssh-auth-methods TARGET_IP -oA ssh-enum
   ```

3. SMB enumeration:
   ```bash
   nmap -p 445,139 --script=smb-os-discovery,smb-enum-shares,smb-enum-users,smb-protocols,\
   smb-security-mode,smb-vuln-ms17-010 TARGET_IP -oA smb-enum
   ```

4. FTP enumeration:
   ```bash
   nmap -p 21 --script=ftp-anon,ftp-bounce,ftp-syst,ftp-vsftpd-backdoor TARGET_IP -oA ftp-enum
   ```

5. Database service enumeration:
   ```bash
   nmap -p 3306 --script=mysql-info,mysql-enum,mysql-databases TARGET_IP -oA mysql-enum
   nmap -p 5432 --script=pgsql-brute TARGET_IP -oA pgsql-enum
   nmap -p 1433 --script=ms-sql-info,ms-sql-config,ms-sql-ntlm-info TARGET_IP -oA mssql-enum
   nmap -p 27017 --script=mongodb-info,mongodb-databases TARGET_IP -oA mongo-enum
   nmap -p 6379 --script=redis-info TARGET_IP -oA redis-enum
   ```

6. LDAP enumeration:
   ```bash
   nmap -p 389,636 --script=ldap-rootdse,ldap-search TARGET_IP -oA ldap-enum
   ```

7. RDP enumeration:
   ```bash
   nmap -p 3389 --script=rdp-enum-encryption,rdp-ntlm-info TARGET_IP -oA rdp-enum
   ```

8. SMTP enumeration:
   ```bash
   nmap -p 25,465,587 --script=smtp-commands,smtp-enum-users,smtp-ntlm-info,smtp-open-relay \
     TARGET_IP -oA smtp-enum
   ```

### Phase 4 - Banner Grabbing and Protocol Identification

1. Manual banner grabbing with Netcat:
   ```bash
   echo "" | nc -v -w 3 TARGET_IP PORT 2>&1
   echo "HEAD / HTTP/1.0\r\n\r\n" | nc -v -w 3 TARGET_IP 80 2>&1
   ```

2. SSL/TLS banner grabbing:
   ```bash
   echo "" | openssl s_client -connect TARGET_IP:PORT 2>/dev/null | head -20
   echo "HEAD / HTTP/1.0\r\nHost: TARGET_IP\r\n\r\n" | openssl s_client -connect TARGET_IP:443 -quiet 2>/dev/null
   ```

3. Multi-port banner grab script:
   ```bash
   for port in $(cat open-ports.txt); do
     echo "=== Port $port ==="
     timeout 5 bash -c "echo '' | nc -v -w 3 TARGET_IP $port 2>&1" || echo "No banner"
   done
   ```

4. Protocol identification with Amap:
   ```bash
   amap -bqv TARGET_IP PORT_LIST
   amap -A TARGET_IP PORT_LIST
   ```

5. Nmap version detection with all probes:
   ```bash
   sudo nmap -sV --version-all --version-trace -p PORT TARGET_IP
   ```

### Phase 5 - Service Enumeration on Non-Standard Ports

1. Detect HTTP on non-standard ports:
   ```bash
   for port in $(cat open-ports.txt); do
     resp=$(curl -sI -m 3 "http://TARGET_IP:$port" 2>/dev/null | head -1)
     [ -n "$resp" ] && echo "HTTP on port $port: $resp"
   done
   ```

2. Detect HTTPS on non-standard ports:
   ```bash
   for port in $(cat open-ports.txt); do
     resp=$(curl -skI -m 3 "https://TARGET_IP:$port" 2>/dev/null | head -1)
     [ -n "$resp" ] && echo "HTTPS on port $port: $resp"
   done
   ```

3. Detect SSH on non-standard ports:
   ```bash
   for port in $(cat open-ports.txt); do
     banner=$(timeout 3 nc -v TARGET_IP "$port" </dev/null 2>&1 | head -1)
     echo "$banner" | grep -qi "ssh" && echo "SSH on port $port: $banner"
   done
   ```

4. Nmap service detection with all version probes:
   ```bash
   sudo nmap -sV --version-intensity 9 --allports -p PORT TARGET_IP
   ```

### Phase 6 - Specialized Protocol Enumeration

1. SIP service enumeration:
   ```bash
   sudo nmap -sU -p 5060 --script=sip-methods,sip-enum-users TARGET_IP
   svwar -e100-999 TARGET_IP
   ```

2. SNMP community string enumeration:
   ```bash
   onesixtyone -c /usr/share/seclists/Discovery/SNMP/common-snmp-community-strings.txt TARGET_IP
   snmpwalk -v2c -c public TARGET_IP
   snmpwalk -v2c -c public TARGET_IP 1.3.6.1.2.1.1 # System info
   ```

3. NFS share enumeration:
   ```bash
   showmount -e TARGET_IP
   nmap -p 111,2049 --script=nfs-ls,nfs-showmount,nfs-statfs TARGET_IP
   rpcinfo -p TARGET_IP
   ```

4. IPMI enumeration:
   ```bash
   nmap -sU -p 623 --script=ipmi-version TARGET_IP
   ipmitool -I lanplus -H TARGET_IP -U '' -P '' user list 2>/dev/null
   ```

5. VNC enumeration:
   ```bash
   nmap -p 5900-5910 --script=vnc-info,vnc-title TARGET_IP
   ```

6. Kerberos enumeration:
   ```bash
   nmap -p 88 --script=krb5-enum-users --script-args \
     krb5-enum-users.realm='DOMAIN.LOCAL',userdb=users.txt TARGET_IP
   ```

### Phase 7 - Results Consolidation and Analysis

1. Parse Nmap XML output for service inventory:
   ```bash
   xmlstarlet sel -t -m "//port[state/@state='open']" \
     -v "concat(@portid, '/', @protocol, ' ', service/@name, ' ', service/@product, ' ', service/@version)" \
     -n full-tcp-scan.xml
   ```

2. Generate service summary from greppable output:
   ```bash
   grep "open" full-tcp-scan.gnmap | \
     awk -F'/' '{for(i=1;i<=NF;i++) if($i ~ /open/) print $(i-1)"/"$i"/"$(i+1)}' | sort -u
   ```

3. Export results to CSV:
   ```bash
   nmap -sV -p PORT_LIST TARGET_IP -oX - | \
     python3 -c "
   import xml.etree.ElementTree as ET, sys
   tree = ET.parse(sys.stdin)
   print('IP,Port,Protocol,State,Service,Product,Version')
   for host in tree.findall('.//host'):
     ip = host.find('.//address').get('addr')
     for port in host.findall('.//port'):
       pid = port.get('portid')
       proto = port.get('protocol')
       state = port.find('state').get('state')
       svc = port.find('service')
       name = svc.get('name','') if svc is not None else ''
       prod = svc.get('product','') if svc is not None else ''
       ver = svc.get('version','') if svc is not None else ''
       print(f'{ip},{pid},{proto},{state},{name},{prod},{ver}')
   "
   ```

## Quick Reference

| Test                     | Command                                                              |
|--------------------------|----------------------------------------------------------------------|
| Full TCP version scan    | `sudo nmap -sV -sC -p- TARGET`                                      |
| Top UDP ports            | `sudo nmap -sU --top-ports 200 TARGET`                               |
| HTTP enum scripts        | `nmap -p 80 --script=http-enum TARGET`                               |
| SMB enum                 | `nmap -p 445 --script=smb-enum-shares TARGET`                        |
| Banner grab              | `echo "" \| nc -v -w 3 TARGET PORT`                                  |
| SSL banner               | `openssl s_client -connect TARGET:PORT`                              |
| SNMP walk                | `snmpwalk -v2c -c public TARGET`                                     |
| NFS shares               | `showmount -e TARGET`                                                |
| Aggressive scan          | `sudo nmap -A -T4 TARGET`                                            |
| Service version all      | `sudo nmap -sV --version-all TARGET`                                 |

## Constraints

- Only scan IP addresses and port ranges explicitly in scope
- Use appropriate scan rates to avoid disrupting production services (T3 or T4, not T5)
- Obtain authorization before running vulnerability-detection NSE scripts
- Do not attempt brute-force through NSE scripts without explicit approval
- Avoid running dangerous category NSE scripts (`--script=vuln`) on production systems without coordination
- Log all scan activities with timestamps for the engagement record
- Stop enumeration immediately if services become unresponsive
- Store scan results securely and do not leave them on shared or public systems
- Coordinate UDP scanning to avoid triggering IDS/IPS flood alerts
