---
name: proxy-load-balancer-enumeration
description: >
  Detect and enumerate reverse proxies (Nginx, HAProxy, Apache), load balancers (F5, Citrix,
  AWS ALB/NLB), WAFs, and CDNs in the network path. Test for backend server access behind
  proxies and identify misconfigurations. Use when identifying proxies, load balancers, or
  WAFs in the network path.
---

# Proxy and Load Balancer Enumeration

## Purpose

Identify and fingerprint intermediary network devices including reverse proxies, load
balancers, web application firewalls, and content delivery networks. Understanding the full
request path is critical for crafting effective attack payloads, identifying bypass
opportunities, and discovering backend servers that may be directly accessible.

## Prerequisites

- **Tools**: curl, Nmap, wafw00f, whatwaf, halberd, lbd, Burp Suite, httpx
- **Access**: Network connectivity to target web applications
- **Scope**: Written authorization to test the target infrastructure
- **Configuration**: Burp Suite or similar proxy configured for request inspection

## Core Workflow

### Phase 1 - Initial Proxy and Load Balancer Detection

1. Analyze HTTP response headers for proxy indicators:
   ```bash
   curl -sI "https://TARGET/" | grep -iE "server|via|x-powered-by|x-forwarded|x-cache|x-served|x-backend|x-proxy|x-balancer|x-real-ip"
   ```

2. Check for load balancer with lbd:
   ```bash
   lbd TARGET_DOMAIN
   ```

3. Detect load balancing via halberd:
   ```bash
   halberd TARGET_DOMAIN
   ```

4. Compare multiple requests for variance (LB indicator):
   ```bash
   for i in $(seq 1 10); do
     curl -sI "https://TARGET/" | grep -iE "^server:|^x-|^set-cookie:" | md5sum
   done | sort | uniq -c | sort -rn
   ```

5. Check for different server IPs (DNS round-robin):
   ```bash
   for i in $(seq 1 20); do
     dig +short TARGET_DOMAIN A
   done | sort | uniq -c | sort -rn
   ```

### Phase 2 - Reverse Proxy Fingerprinting

1. Nginx detection:
   ```bash
   curl -sI "https://TARGET/" | grep -i "^server:.*nginx"
   curl -s "https://TARGET/" | grep -i "nginx"
   # Trigger Nginx error pages
   curl -sI "https://TARGET/%00" 2>&1 | head -20
   curl -sI "https://TARGET/" -H "Host: " 2>&1 | head -20
   ```

2. Apache detection and mod_proxy identification:
   ```bash
   curl -sI "https://TARGET/" | grep -i "^server:.*apache"
   # Check for mod_proxy error pages
   curl -s "https://TARGET/proxy-status" 2>&1
   curl -s "https://TARGET/server-status" 2>&1
   curl -s "https://TARGET/balancer-manager" 2>&1
   ```

3. HAProxy detection:
   ```bash
   curl -sI "https://TARGET/" | grep -iE "x-haproxy|haproxy"
   # HAProxy stats page
   curl -s "https://TARGET/haproxy?stats" 2>&1
   curl -s "https://TARGET/haproxy-status" 2>&1
   # Check for HAProxy cookie
   curl -sI "https://TARGET/" | grep -i "set-cookie.*SERVERID"
   ```

4. Envoy proxy detection:
   ```bash
   curl -sI "https://TARGET/" | grep -iE "x-envoy|envoy|server:.*envoy"
   ```

5. Traefik detection:
   ```bash
   curl -sI "https://TARGET/" | grep -iE "traefik"
   curl -s "http://TARGET:8080/api/overview" 2>&1
   curl -s "http://TARGET:8080/dashboard/" 2>&1
   ```

6. IIS ARR (Application Request Routing) detection:
   ```bash
   curl -sI "https://TARGET/" | grep -iE "^server:.*IIS|arr|x-powered-by.*asp"
   ```

### Phase 3 - Load Balancer Identification

1. F5 BIG-IP detection:
   ```bash
   curl -sI "https://TARGET/" | grep -iE "bigip|f5|x-cnection|set-cookie.*BIGip"
   # Decode F5 cookie to find backend server IP
   curl -sI "https://TARGET/" | grep -i "set-cookie.*BIGip" | \
     awk -F= '{print $2}' | awk -F. '{printf "%d.%d.%d.%d:%d\n", and($1,0xff), and(rshift($1,8),0xff), and(rshift($1,16),0xff), and(rshift($1,24),0xff), or(and(rshift($2,8),0xff), lshift(and($2,0xff),8))}'
   ```

2. Citrix NetScaler detection:
   ```bash
   curl -sI "https://TARGET/" | grep -iE "netscaler|citrix|ns-|set-cookie.*NSC_"
   # NetScaler management interfaces
   curl -skI "https://TARGET/vpn/index.html" 2>&1
   curl -skI "https://TARGET/nitro/v1/config" 2>&1
   ```

3. AWS ALB/ELB/NLB detection:
   ```bash
   curl -sI "https://TARGET/" | grep -iE "^server:.*awselb|x-amz|x-amzn"
   dig +short TARGET_DOMAIN | head -1
   nslookup TARGET_DOMAIN | grep -i "elb.amazonaws.com"
   ```

4. Azure Application Gateway detection:
   ```bash
   curl -sI "https://TARGET/" | grep -iE "x-ms-|azure"
   ```

5. GCP Load Balancer detection:
   ```bash
   curl -sI "https://TARGET/" | grep -iE "x-goog|via.*google|x-cloud-trace"
   ```

6. Cookie-based backend identification:
   ```bash
   curl -sI "https://TARGET/" | grep -i "set-cookie" | \
     grep -iE "JSESSIONID|PHPSESSID|ASP\.NET|SERVERID|ROUTEID|backend|sticky|srv"
   ```

### Phase 4 - WAF Detection and Fingerprinting

1. Automated WAF detection with wafw00f:
   ```bash
   wafw00f "https://TARGET/"
   wafw00f "https://TARGET/" -a  # Test all WAF signatures
   ```

2. Manual WAF detection via malicious payloads:
   ```bash
   # XSS test payload
   curl -sk "https://TARGET/?test=<script>alert(1)</script>" -o /dev/null -w "%{http_code}"
   # SQLi test payload
   curl -sk "https://TARGET/?id=1' OR '1'='1" -o /dev/null -w "%{http_code}"
   # Path traversal test
   curl -sk "https://TARGET/../../../etc/passwd" -o /dev/null -w "%{http_code}"
   ```

3. Check WAF-specific response headers:
   ```bash
   curl -sI "https://TARGET/?test=<script>alert(1)</script>" | \
     grep -iE "x-sucuri|x-waf|x-firewall|x-blocked|cf-ray|x-mod-security|x-akamai|x-incapsula|x-imperva"
   ```

4. Cloudflare detection:
   ```bash
   curl -sI "https://TARGET/" | grep -iE "^server:.*cloudflare|cf-ray|cf-cache"
   dig +short TARGET_DOMAIN | xargs -I{} whois {} | grep -i cloudflare
   ```

5. Akamai detection:
   ```bash
   curl -sI "https://TARGET/" | grep -iE "x-akamai|akamai|x-check-cacheable"
   dig +short TARGET_DOMAIN CNAME | grep -i akamai
   ```

6. Incapsula/Imperva detection:
   ```bash
   curl -sI "https://TARGET/" | grep -iE "x-cdn.*incapsula|incap_ses|visid_incap|x-iinfo"
   ```

7. AWS WAF detection:
   ```bash
   curl -sI "https://TARGET/?test=<script>" | grep -iE "x-amzn-waf|awswaf|x-amzn-requestid"
   ```

### Phase 5 - CDN Detection and Origin Discovery

1. Identify CDN in use:
   ```bash
   dig +short TARGET_DOMAIN CNAME
   dig +short TARGET_DOMAIN A
   # Check CNAME for CDN indicators
   dig +short TARGET_DOMAIN CNAME | grep -iE "cloudflare|akamai|fastly|cloudfront|azureedge|cdn|edgekey|edgesuite"
   ```

2. Cloudflare origin discovery techniques:
   ```bash
   # Check historical DNS records (use external services)
   # Check email headers for origin IP
   # Check subdomains that may bypass CDN
   dig +short mail.TARGET_DOMAIN
   dig +short direct.TARGET_DOMAIN
   dig +short origin.TARGET_DOMAIN
   dig +short ftp.TARGET_DOMAIN
   ```

3. Test direct origin access:
   ```bash
   # If origin IP is discovered
   curl -sk -H "Host: TARGET_DOMAIN" "https://ORIGIN_IP/" | head -20
   curl -sk -H "Host: TARGET_DOMAIN" "http://ORIGIN_IP/" | head -20
   ```

4. CloudFront distribution identification:
   ```bash
   dig +short TARGET_DOMAIN | grep cloudfront.net
   curl -sI "https://TARGET/" | grep -i "x-amz-cf-id\|x-amz-cf-pop\|x-cache.*cloudfront"
   ```

### Phase 6 - Backend Server Discovery

1. Test for direct backend access via headers:
   ```bash
   curl -sk "https://TARGET/" -H "X-Forwarded-For: 127.0.0.1"
   curl -sk "https://TARGET/" -H "X-Real-IP: 127.0.0.1"
   curl -sk "https://TARGET/" -H "X-Originating-IP: 127.0.0.1"
   curl -sk "https://TARGET/" -H "X-Custom-IP-Authorization: 127.0.0.1"
   ```

2. Test for proxy SSRF via Host header manipulation:
   ```bash
   curl -sk "https://TARGET/" -H "Host: internal-service"
   curl -sk "https://TARGET/" -H "Host: 169.254.169.254"
   curl -sk "https://TARGET/" -H "Host: localhost"
   ```

3. Detect backend servers from error pages:
   ```bash
   # Trigger 502/503 errors to reveal backend info
   curl -sk "https://TARGET/" -H "Transfer-Encoding: chunked" -d "0" 2>&1 | head -30
   curl -sk "https://TARGET/" -H "Content-Length: 999999999" 2>&1 | head -30
   ```

4. Check for server header differences across paths:
   ```bash
   for path in / /api/ /admin/ /static/ /images/ /wp-admin/ /phpmyadmin/; do
     echo "=== $path ==="
     curl -skI "https://TARGET$path" 2>/dev/null | grep -iE "^server:|^x-powered|^x-backend"
   done
   ```

5. HTTP/2 and HTTP/1.1 response comparison:
   ```bash
   curl -skI --http2 "https://TARGET/" | grep -iE "^server:|^via:|^x-"
   curl -skI --http1.1 "https://TARGET/" | grep -iE "^server:|^via:|^x-"
   ```

### Phase 7 - Proxy Misconfiguration Testing

1. Test for open proxy:
   ```bash
   curl -x "http://TARGET:80" "http://example.com" -o /dev/null -w "%{http_code}"
   curl -x "http://TARGET:8080" "http://example.com" -o /dev/null -w "%{http_code}"
   curl -x "http://TARGET:3128" "http://example.com" -o /dev/null -w "%{http_code}"
   ```

2. Test CONNECT method for proxy tunneling:
   ```bash
   curl -x "http://TARGET:80" --proxytunnel "https://example.com" -o /dev/null -w "%{http_code}"
   ```

3. Check for exposed management interfaces:
   ```bash
   # HAProxy stats
   curl -s "http://TARGET/haproxy?stats;csv" 2>&1 | head -5
   # Apache balancer-manager
   curl -s "http://TARGET/balancer-manager" 2>&1 | head -20
   # Nginx status
   curl -s "http://TARGET/nginx_status" 2>&1
   curl -s "http://TARGET/stub_status" 2>&1
   ```

4. Test for proxy path traversal:
   ```bash
   curl -sk "https://TARGET/..;/admin/"
   curl -sk "https://TARGET/./admin/../admin/"
   curl -sk "https://TARGET/%2e%2e/admin/"
   ```

## Quick Reference

| Test                       | Command                                                      |
|----------------------------|--------------------------------------------------------------|
| Load balancer detect       | `lbd TARGET_DOMAIN`                                          |
| WAF detection              | `wafw00f https://TARGET/`                                    |
| Response headers           | `curl -sI https://TARGET/`                                   |
| Cloudflare check           | `dig +short TARGET CNAME \| grep cloudflare`                 |
| F5 cookie decode           | Check BIGipServer cookie value                               |
| Backend via headers        | `curl -sk https://TARGET/ -H "X-Forwarded-For: 127.0.0.1"`  |
| Open proxy test            | `curl -x http://TARGET:8080 http://example.com`              |
| Proxy stats                | `curl -s http://TARGET/haproxy?stats`                        |
| Multi-request variance     | Compare 10+ responses for header differences                 |
| CDN origin                 | `dig +short mail.TARGET`                                     |

## Recommended Tools

| Tool | Purpose | Install |
|------|---------|---------|
| **wafw00f** | WAF detection and fingerprinting | `pip install wafw00f` |
| **lbd** | Load balancer detection | `apt install lbd` |
| **halberd** | HTTP load balancer detection | `pip install halberd` |
| **cdncheck** | CDN/WAF identification | `go install github.com/projectdiscovery/cdncheck/cmd/cdncheck@latest` |
| **httpx** | HTTP probing with tech detect | `go install github.com/projectdiscovery/httpx/cmd/httpx@latest` |
| **nmap** | Service and version fingerprinting | `apt install nmap` |

> See `/skills/00-tools-reference/SKILL.md` for full tool documentation.

## Constraints

- Only test proxy and load balancer infrastructure within engagement scope
- Do not attempt to exploit open proxies for unauthorized access to third parties
- WAF bypass testing should be documented and within authorized test parameters
- Do not overload load balancers with excessive requests that could cause DoS
- Report exposed management interfaces (balancer-manager, haproxy stats) immediately
- Do not modify proxy or load balancer configurations
- Origin IP discovery should be documented but not used for out-of-scope testing
- Handle F5 cookie decoded IPs as sensitive backend infrastructure information
- Coordinate proxy testing to avoid triggering rate limiting that affects production
- Backend server IPs discovered through CDN bypass require separate scope authorization
