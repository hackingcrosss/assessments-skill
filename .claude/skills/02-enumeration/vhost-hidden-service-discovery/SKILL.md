---
name: vhost-hidden-service-discovery
description: Virtual host enumeration and hidden service discovery techniques for identifying web applications hosted on shared infrastructure. Use when discovering virtual hosts, finding hidden web applications behind shared IPs, enumerating internal hostnames, or testing for SNI-based routing.
---

# Virtual Host & Hidden Service Discovery

Web servers commonly host multiple applications on a single IP, routing requests by HTTP Host header or TLS SNI. Hidden virtual hosts include admin panels, staging environments, internal tools, and forgotten applications.

## Phase 1: Virtual Host Brute-Forcing

Send HTTP requests with different Host header values and compare responses. Different response length, status code, or content indicates a valid virtual host.

### ffuf

```bash
# Basic vhost brute-force
ffuf -w /usr/share/wordlists/seclists/Discovery/DNS/subdomains-top1million-5000.txt \
  -u http://203.0.113.50 -H "Host: FUZZ.target.com" \
  -fs 0 -o ffuf_vhosts.json

# First check default response size, then filter it out
curl -s -o /dev/null -w "%{size_download}" -H "Host: nonexistent.target.com" http://203.0.113.50
ffuf -w /usr/share/wordlists/seclists/Discovery/DNS/subdomains-top1million-5000.txt \
  -u http://203.0.113.50 -H "Host: FUZZ.target.com" \
  -fs 4523 -o ffuf_vhosts.json

# Filter by word count or status code
ffuf -w /usr/share/wordlists/seclists/Discovery/DNS/subdomains-top1million-5000.txt \
  -u http://203.0.113.50 -H "Host: FUZZ.target.com" \
  -fw 42 -o ffuf_vhosts.json
ffuf -w /usr/share/wordlists/seclists/Discovery/DNS/subdomains-top1million-5000.txt \
  -u http://203.0.113.50 -H "Host: FUZZ.target.com" \
  -fc 302,301 -o ffuf_vhosts.json

# Auto-calibrate filtering (recommended)
ffuf -w /usr/share/wordlists/seclists/Discovery/DNS/subdomains-top1million-20000.txt \
  -u http://203.0.113.50 -H "Host: FUZZ.target.com" \
  -ac -t 100 -rate 500 -o ffuf_vhosts_full.json

# HTTPS vhost brute-force
ffuf -w /usr/share/wordlists/seclists/Discovery/DNS/subdomains-top1million-5000.txt \
  -u https://203.0.113.50 -H "Host: FUZZ.target.com" \
  -ac -o ffuf_vhosts_https.json

# Non-standard vhost patterns
ffuf -w /usr/share/wordlists/seclists/Discovery/DNS/subdomains-top1million-5000.txt \
  -u http://203.0.113.50 -H "Host: target-FUZZ.example.com" \
  -ac -o ffuf_vhosts_pattern.json
```

### gobuster vhost Mode

```bash
gobuster vhost -u http://target.com -w /usr/share/wordlists/seclists/Discovery/DNS/subdomains-top1million-5000.txt \
  -t 50 --append-domain -o gobuster_vhosts.txt

# HTTPS with TLS verification disabled
gobuster vhost -u https://target.com -w /usr/share/wordlists/seclists/Discovery/DNS/subdomains-top1million-5000.txt \
  -t 50 -k --append-domain -o gobuster_vhosts_https.txt
```

### wfuzz

```bash
wfuzz -w /usr/share/wordlists/seclists/Discovery/DNS/subdomains-top1million-5000.txt \
  -H "Host: FUZZ.target.com" --hc 400 --hw 0 http://203.0.113.50

# Filter by response size
wfuzz -w /usr/share/wordlists/seclists/Discovery/DNS/subdomains-top1million-5000.txt \
  -H "Host: FUZZ.target.com" --hh 4523 http://203.0.113.50
```

### Manual Verification

```bash
curl -s -o /dev/null -w "Status: %{http_code} Size: %{size_download}" \
  -H "Host: admin.target.com" http://203.0.113.50

# Compare known vs suspected vhost
diff <(curl -s -H "Host: www.target.com" http://203.0.113.50) \
     <(curl -s -H "Host: admin.target.com" http://203.0.113.50)

# Verify list of discovered vhosts
while read vhost; do
  status=$(curl -s -o /dev/null -w "%{http_code}" -H "Host: $vhost" http://203.0.113.50)
  size=$(curl -s -o /dev/null -w "%{size_download}" -H "Host: $vhost" http://203.0.113.50)
  title=$(curl -s -H "Host: $vhost" http://203.0.113.50 | grep -oP '(?<=<title>).*?(?=</title>)')
  echo "$vhost -> Status: $status, Size: $size, Title: $title"
done < discovered_vhosts.txt
```

## Phase 2: SSL/TLS Certificate Analysis

Certificates contain Subject Alternative Names (SANs) listing all valid domain names -- a reliable passive discovery method.

```bash
# Extract SANs from live certificate
echo | openssl s_client -connect 203.0.113.50:443 -servername target.com 2>/dev/null | \
  openssl x509 -noout -text | grep -A1 "Subject Alternative Name" | \
  tr ',' '\n' | sed 's/DNS://g' | sed 's/^ *//'

# Scan IP range for SANs
for ip in $(seq 1 254); do
  echo "=== 203.0.113.$ip ==="
  echo | openssl s_client -connect "203.0.113.$ip:443" 2>/dev/null | \
    openssl x509 -noout -ext subjectAltName 2>/dev/null
done

# Non-standard HTTPS ports
for port in 443 8443 4443 9443; do
  echo | openssl s_client -connect "203.0.113.50:$port" 2>/dev/null | \
    openssl x509 -noout -ext subjectAltName 2>/dev/null
done

# Nmap SSL certificate extraction
nmap -sV --script ssl-cert -p 443,8443,4443 203.0.113.0/24

# Certificate Transparency cross-reference
curl -s "https://crt.sh/?q=%.target.com&output=json" | \
  jq -r '.[].name_value' | sed 's/\*\.//g' | sort -u > ct_vhosts.txt

while read domain; do
  ip=$(dig +short "$domain" 2>/dev/null | head -1)
  if [ "$ip" = "203.0.113.50" ]; then
    echo "[SAME IP] $domain -> $ip"
  elif [ -n "$ip" ]; then
    echo "[DIFF IP] $domain -> $ip"
  fi
done < ct_vhosts.txt
```

## Phase 3: Reverse IP Lookup

Identify all domains resolving to a given IP to find co-hosted applications.

```bash
# API-based lookups
curl -s "https://api.hackertarget.com/reverseiplookup/?q=203.0.113.50"

curl -s "https://api.securitytrails.com/v1/ips/nearby/203.0.113.50" \
  -H "apikey: YOUR_API_KEY" | jq '.blocks[].hostnames[]'

curl -s "https://api.viewdns.info/reverseip/?host=203.0.113.50&apikey=YOUR_KEY&output=json" | \
  jq '.response.domains[].name'

curl -s "https://www.threatcrowd.org/searchApi/v2/ip/report/?ip=203.0.113.50" | \
  jq '.resolutions[].domain'

# Bing IP dork: ip:203.0.113.50

# Nmap HTTP title scan across range
nmap -sV -p 80,443 --script http-title 203.0.113.0/24
```

## Phase 4: Internal Hostname Leaks

Web applications frequently leak internal hostnames through headers, errors, and JavaScript.

### HTTP Response Headers

```bash
curl -sI http://target.com | grep -iE "(server|x-|via|location|host)"

# Headers that commonly leak internal names
# X-Forwarded-Host, X-Backend-Server, X-Served-By, Via, X-Host, X-Upstream

# CORS headers revealing internal origins
curl -sI -H "Origin: http://evil.com" http://target.com | grep -i "Access-Control-Allow-Origin"
curl -sI -L http://target.com | grep -i "Location"
```

### Error Messages

```bash
curl -s "http://target.com/%00" | grep -iE "(hostname|server|internal|backend)"
curl -s -H "Host: " http://203.0.113.50 | grep -iE "(hostname|server|virtual)"
curl -s -H "Host: localhost" http://203.0.113.50
curl -s -H "Host: 127.0.0.1" http://203.0.113.50
```

### JavaScript File Analysis

```bash
curl -s http://target.com/ | grep -oP 'src="[^"]*\.js"' | sed 's/src="//;s/"//'
curl -s http://target.com/app.js | grep -oP '[a-zA-Z0-9_-]+\.target\.com'
curl -s http://target.com/app.js | grep -oP 'https?://[a-zA-Z0-9._-]+'

python3 linkfinder.py -i http://target.com -d -o cli | grep -iE "\.target\.com"
```

### CORS Origin Probing

```bash
for origin in "http://admin.target.com" "http://api.target.com" \
  "http://staging.target.com" "http://dev.target.com" \
  "http://internal.target.com" "http://intranet.target.com"; do
  result=$(curl -sI -H "Origin: $origin" http://target.com | \
    grep -i "Access-Control-Allow-Origin" | awk '{print $2}')
  if [ -n "$result" ]; then
    echo "[ALLOWED] $origin -> $result"
  fi
done
```

## Phase 5: SNI-Based Discovery

TLS SNI routes to different certificates and applications. Testing different SNI values reveals hidden HTTPS vhosts.

```bash
# Test SNI values against the same IP
for hostname in "admin.target.com" "api.target.com" "staging.target.com" \
  "dev.target.com" "internal.target.com" "mail.target.com" \
  "portal.target.com" "vpn.target.com" "test.target.com"; do
  cert_cn=$(echo | openssl s_client -connect 203.0.113.50:443 \
    -servername "$hostname" 2>/dev/null | \
    openssl x509 -noout -subject 2>/dev/null | sed 's/.*CN = //')
  echo "$hostname -> Certificate CN: $cert_cn"
done

# Compare certificate fingerprints (different = different vhost)
echo | openssl s_client -connect 203.0.113.50:443 -servername www.target.com 2>/dev/null | \
  openssl x509 -noout -fingerprint
echo | openssl s_client -connect 203.0.113.50:443 -servername admin.target.com 2>/dev/null | \
  openssl x509 -noout -fingerprint

# SNI brute-force with curl --resolve (no DNS needed)
while read subdomain; do
  hostname="${subdomain}.target.com"
  status=$(curl -sk --resolve "${hostname}:443:203.0.113.50" \
    "https://${hostname}/" -o /dev/null -w "%{http_code}:%{size_download}" 2>/dev/null)
  code=$(echo "$status" | cut -d: -f1)
  size=$(echo "$status" | cut -d: -f2)
  if [ "$code" != "000" ] && [ "$code" != "502" ]; then
    echo "[FOUND] $hostname -> Status: $code, Size: $size"
  fi
done < /usr/share/wordlists/seclists/Discovery/DNS/subdomains-top1million-5000.txt

# Batch testing without DNS
for vhost in admin api staging dev internal portal; do
  curl -sk --resolve "${vhost}.target.com:443:203.0.113.50" \
    "https://${vhost}.target.com/" -o /dev/null \
    -w "${vhost}.target.com -> Status: %{http_code}, Size: %{size_download}\n"
done
```

## Phase 6: Server Status & Info Pages

### Apache mod_status / mod_info

```bash
curl -s http://target.com/server-status
curl -s http://target.com/server-status?auto
curl -s http://target.com/server-info
curl -s http://target.com/server-info | grep -oP 'ServerName [^\s<]+' | sort -u
curl -s http://target.com/server-info | grep -oP 'ServerAlias [^\s<]+' | sort -u
curl -s -H "Host: localhost" http://203.0.113.50/server-status
```

### Other Status Endpoints

```bash
# Nginx
curl -s http://target.com/nginx_status
curl -s http://target.com/stub_status

# PHP info
curl -s http://target.com/phpinfo.php | grep -iE "(SERVER_NAME|HTTP_HOST|DOCUMENT_ROOT)"

# Tomcat / HAProxy / Traefik
curl -s http://target.com:8080/manager/status
curl -s http://target.com/haproxy?stats
curl -s http://target.com:8080/api/http/routers | jq '.[].rule'

# Nmap vhost brute-force
nmap -sV -p 80 --script http-vhosts --script-args \
  'http-vhosts.filelist=/usr/share/wordlists/seclists/Discovery/DNS/subdomains-top1million-5000.txt' \
  203.0.113.50
```

## Recommended Tools

| Tool | Purpose | Install |
|------|---------|---------|
| ffuf | VHost brute-forcing with flexible filtering | `apt install ffuf` |
| gobuster | VHost mode for subdomain brute-forcing | `apt install gobuster` |
| wfuzz | VHost fuzzing with response filtering | `pip install wfuzz` |
| nmap http-vhosts | NSE-based vhost brute-force | `apt install nmap` |
| openssl | TLS SNI certificate analysis | System package |

See `/skills/00-tools-reference/SKILL.md` for the full tool index.

## Quick Reference

### ffuf VHost Commands

| Flag | Purpose |
|------|---------|
| `-fs SIZE` | Filter by response size |
| `-fc CODE` | Filter by status code |
| `-fw COUNT` | Filter by word count |
| `-fl LINES` | Filter by line count |
| `-ac` | Auto-calibrate filtering |
| `-t 100 -rate 500` | Thread and rate control |

### Common Virtual Host Naming Patterns

| Pattern | Examples |
|---------|----------|
| Environment | dev., staging., test., uat., qa., preprod. |
| Function | admin., api., mail., ftp., vpn., portal. |
| Internal | internal., intranet., corp., private., mgmt. |
| Service | git., jenkins., jira., wiki., confluence., grafana. |
| Versioned | api-v1., api-v2., v2., legacy. |
| Region | us., eu., ap., us-east., eu-west. |

### Recommended Wordlists

| Wordlist | Use Case |
|----------|----------|
| SecLists/Discovery/DNS/subdomains-top1million-5000.txt | Quick scan |
| SecLists/Discovery/DNS/subdomains-top1million-20000.txt | Standard |
| SecLists/Discovery/DNS/bitquark-subdomains-top100000.txt | Deep scan |
| Custom list from CT/reverse IP results | Targeted |
