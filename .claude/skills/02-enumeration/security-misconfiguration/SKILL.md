---
name: security-misconfiguration
description: Comprehensive testing methodology for security misconfigurations including HTTP security headers, HTTP methods, default credentials, directory listing, backup files, exposed version control, debug endpoints, CORS, and server information leakage. Use when testing for HTTP security header misconfigurations, default credentials, directory listing, backup files, or exposed debug endpoints.
---

# Security Misconfiguration Testing - WSTG-CONF-02 through WSTG-CONF-11

## Purpose

Security misconfigurations are among the most prevalent vulnerability classes in web applications. They arise from default settings, incomplete configurations, open cloud storage, verbose error messages, unnecessary features, and missing security headers. Unlike code-level vulnerabilities, misconfigurations can often be detected through non-invasive testing and provide immediate, actionable findings. This skill covers systematic testing of web server and application configurations against OWASP WSTG guidelines.

## Prerequisites

- **Authorization**: Written scope approval covering configuration testing
- **Tools**: curl, Nmap with http-* scripts, Nikto, nuclei, browser developer tools, Burp Suite
- **Knowledge**: HTTP protocol headers, web server configuration (Apache, Nginx, IIS), common frameworks and their default paths
- **Scope clarity**: Confirm all domains and subdomains in scope, especially for CORS and header testing

## Core Workflow

### Phase 1: HTTP Security Headers Audit (WSTG-CONF-07)

**Step 1.1 - Retrieve and analyze all security headers**

```bash
# Fetch all response headers
curl -sI "https://target.com/" | sort

# Comprehensive security header check
curl -sI "https://target.com/" 2>/dev/null | grep -iE "^(strict-transport|content-security|x-content-type|x-frame|x-xss|referrer-policy|permissions-policy|cross-origin|feature-policy|expect-ct|cache-control|pragma|set-cookie)" | sort

# Check multiple pages (headers may vary)
for path in / /login /api/ /admin /dashboard; do
  echo "=== $path ==="
  curl -sI "https://target.com$path" 2>/dev/null | grep -iE "^(strict-transport|content-security|x-content-type|x-frame|x-xss|referrer-policy|permissions-policy)"
done
```

**Step 1.2 - Content-Security-Policy (CSP) analysis**

```bash
# Extract CSP header
curl -sI "https://target.com/" | grep -i "content-security-policy"

# Check for common CSP weaknesses:
# - unsafe-inline in script-src (allows inline JS -> XSS)
# - unsafe-eval in script-src (allows eval() -> XSS)
# - * or overly broad domains in script-src
# - Missing default-src
# - data: in script-src (allows data: URI execution)
# - CSP in report-only mode (not enforced)

# Check if CSP is report-only (not blocking)
curl -sI "https://target.com/" | grep -i "content-security-policy-report-only"

# Google CSP Evaluator (manual - paste CSP string)
# https://csp-evaluator.withgoogle.com/
```

**Step 1.3 - HSTS (HTTP Strict Transport Security)**

```bash
# Check HSTS header
curl -sI "https://target.com/" | grep -i "strict-transport-security"

# Expected: Strict-Transport-Security: max-age=31536000; includeSubDomains; preload
# Red flags: missing header, low max-age, missing includeSubDomains

# Check HTTP -> HTTPS redirect
curl -sI "http://target.com/" | grep -i "location"
# Should redirect to HTTPS

# Check HSTS preload status
curl -s "https://hstspreload.org/api/v2/status?domain=target.com" | python3 -m json.tool
```

**Step 1.4 - Other critical headers**

```bash
# X-Content-Type-Options (prevents MIME sniffing)
# Expected: X-Content-Type-Options: nosniff
curl -sI "https://target.com/" | grep -i "x-content-type-options"

# X-Frame-Options (clickjacking protection)
# Expected: X-Frame-Options: DENY or SAMEORIGIN
curl -sI "https://target.com/" | grep -i "x-frame-options"

# Referrer-Policy (controls referrer leakage)
# Expected: Referrer-Policy: strict-origin-when-cross-origin (or stricter)
curl -sI "https://target.com/" | grep -i "referrer-policy"

# Permissions-Policy (formerly Feature-Policy)
# Controls access to browser features (camera, mic, geolocation)
curl -sI "https://target.com/" | grep -i "permissions-policy"

# Cookie security flags
curl -sI "https://target.com/login" | grep -i "set-cookie"
# Check for: Secure, HttpOnly, SameSite=Strict/Lax, __Secure- or __Host- prefix
```

### Phase 2: HTTP Methods Testing (WSTG-CONF-06)

**Step 2.1 - Discover allowed methods**

```bash
# OPTIONS request to discover allowed methods
curl -sI -X OPTIONS "https://target.com/" | grep -i "allow"
curl -sI -X OPTIONS "https://target.com/api/" | grep -i "allow"

# Test dangerous methods
for method in TRACE PUT DELETE PATCH CONNECT PROPFIND MOVE COPY LOCK UNLOCK MKCOL; do
  status=$(curl -s -o /dev/null -w "%{http_code}" -X "$method" "https://target.com/")
  if [ "$status" != "405" ] && [ "$status" != "501" ]; then
    echo "[!] $method: $status (potentially allowed)"
  else
    echo "    $method: $status (blocked)"
  fi
done

# TRACE method test (Cross-Site Tracing)
curl -s -X TRACE "https://target.com/" -H "X-Custom: test-trace"
# If response reflects the request headers, TRACE is enabled

# PUT method test (file upload via WebDAV)
curl -s -X PUT "https://target.com/test_put.txt" \
  -d "PUT method test" -o /dev/null -w "%{http_code}"
```

### Phase 3: Default Credentials and Admin Interfaces (WSTG-CONF-04, WSTG-CONF-05)

**Step 3.1 - Discover admin interfaces**

```bash
# Common admin panel paths
for path in \
  admin administrator admin.php admin.html wp-admin wp-login.php \
  manager console dashboard cpanel phpmyadmin pma adminer \
  _admin admin/login panel control administration \
  admin/dashboard jenkins grafana kibana solr zabbix \
  nagios cacti webmail squirrelmail roundcube \
  elmah/detail trace.axd debug healthcheck; do
  status=$(curl -s -o /dev/null -w "%{http_code}" "https://target.com/$path")
  if [ "$status" != "404" ] && [ "$status" != "403" ]; then
    echo "[!] /$path: $status"
  fi
done

# Use Nmap for web service discovery
nmap -sV --script=http-enum -p 80,443,8080,8443 target.com
```

**Step 3.2 - Default credential testing**

```bash
# Common default credentials for web interfaces
# Test only on confirmed admin panels

# Generic defaults
declare -A defaults=(
  ["admin"]="admin password admin123 changeme default 1234 P@ssw0rd"
  ["administrator"]="administrator password admin"
  ["root"]="root toor password admin"
  ["user"]="user password user123"
  ["test"]="test test123"
  ["guest"]="guest guest"
)

for user in "${!defaults[@]}"; do
  for pass in ${defaults[$user]}; do
    status=$(curl -s -o /dev/null -w "%{http_code}" \
      -X POST "https://target.com/admin/login" \
      -d "username=$user&password=$pass")
    if [ "$status" = "302" ] || [ "$status" = "200" ]; then
      echo "[!] POSSIBLE LOGIN: $user:$pass (HTTP $status)"
    fi
  done
done

# Technology-specific defaults:
# Tomcat Manager: tomcat/tomcat, admin/admin, tomcat/s3cret
# Jenkins: admin/admin (no auth in older versions)
# Grafana: admin/admin
# phpMyAdmin: root/(empty), root/root
# MongoDB Express: admin/pass
# Elasticsearch: elastic/changeme
# RabbitMQ: guest/guest
# Redis: (no auth by default)
```

### Phase 4: Directory Listing and File Discovery (WSTG-CONF-03, WSTG-CONF-04)

**Step 4.1 - Test for directory listing**

```bash
# Check common directories for listing enabled
for dir in / /images/ /css/ /js/ /uploads/ /files/ /media/ /assets/ \
  /backup/ /data/ /temp/ /tmp/ /logs/ /static/ /public/ /docs/; do
  resp=$(curl -s "https://target.com$dir" | head -5)
  if echo "$resp" | grep -qiE "(index of|directory listing|parent directory|\<title\>.*listing)"; then
    echo "[!] Directory listing enabled: $dir"
  fi
done
```

**Step 4.2 - Backup and temporary file discovery**

```bash
# Check for backup/temp files of known files
for base in index config database settings application web; do
  for ext in bak old orig save swp swo tmp temp backup copy \
    "~" ".1" ".2" ".bak.php" ".old.php" ".php.bak" ".php~"; do
    for fext in php html asp aspx jsp py rb; do
      url="https://target.com/${base}.${fext}${ext}"
      status=$(curl -s -o /dev/null -w "%{http_code}" "$url")
      if [ "$status" = "200" ]; then
        echo "[!] Found: $url"
      fi
    done
  done
done

# Common backup/sensitive files
for file in \
  ".env" ".env.local" ".env.production" ".env.backup" \
  "web.config" "web.config.bak" "web.config.old" \
  ".htaccess" ".htpasswd" \
  "wp-config.php.bak" "wp-config.php~" "wp-config.php.save" \
  "config.php.bak" "database.yml" "settings.py" \
  ".DS_Store" "Thumbs.db" \
  "robots.txt" "sitemap.xml" "crossdomain.xml" "clientaccesspolicy.xml" \
  "package.json" "package-lock.json" "composer.json" "Gemfile" \
  "Dockerfile" "docker-compose.yml" ".dockerignore" \
  "Makefile" "Gruntfile.js" "gulpfile.js" "webpack.config.js" \
  "phpinfo.php" "info.php" "test.php" "debug.php"; do
  status=$(curl -s -o /dev/null -w "%{http_code}" "https://target.com/$file")
  if [ "$status" = "200" ]; then
    echo "[!] Accessible: /$file ($status)"
  fi
done
```

### Phase 5: Exposed Version Control and Source Code (WSTG-CONF-05)

**Step 5.1 - Version control exposure**

```bash
# Git repository exposure
curl -s -o /dev/null -w "%{http_code}" "https://target.com/.git/HEAD"
curl -s "https://target.com/.git/HEAD"
# If returns: ref: refs/heads/main -> Git repo exposed

# If .git is accessible, dump the repository
# Tool: git-dumper (pip3 install git-dumper)
git-dumper https://target.com/.git/ ./dumped_repo/

# SVN exposure
curl -s -o /dev/null -w "%{http_code}" "https://target.com/.svn/entries"
curl -s -o /dev/null -w "%{http_code}" "https://target.com/.svn/wc.db"

# Mercurial exposure
curl -s -o /dev/null -w "%{http_code}" "https://target.com/.hg/store/00manifest.i"

# Bazaar exposure
curl -s -o /dev/null -w "%{http_code}" "https://target.com/.bzr/README"
```

**Step 5.2 - Environment and configuration files**

```bash
# .env file (common in Node.js, PHP, Python apps)
curl -s "https://target.com/.env" | head -20
# May contain: DB_PASSWORD, API_KEY, SECRET_KEY, AWS credentials

# Other config files
for file in \
  ".env" ".env.local" ".env.development" ".env.staging" ".env.production" \
  "config/database.yml" "config/secrets.yml" "config/application.yml" \
  "appsettings.json" "appsettings.Development.json" \
  "application.properties" "application.yml" \
  "wp-config.php" "configuration.php" "LocalSettings.php" \
  "settings.py" "local_settings.py" \
  ".npmrc" ".pypirc" ".aws/credentials" ".netrc"; do
  status=$(curl -s -o /dev/null -w "%{http_code}" "https://target.com/$file")
  if [ "$status" = "200" ]; then
    echo "[!] CONFIG EXPOSED: /$file"
    curl -s "https://target.com/$file" | head -5
    echo "---"
  fi
done
```

### Phase 6: Debug Endpoints and Unnecessary Features (WSTG-CONF-08)

**Step 6.1 - Debug and actuator endpoints**

```bash
# Spring Boot Actuator endpoints
for endpoint in \
  actuator actuator/env actuator/health actuator/info \
  actuator/beans actuator/configprops actuator/mappings \
  actuator/metrics actuator/trace actuator/heapdump \
  actuator/threaddump actuator/loggers actuator/auditevents \
  actuator/scheduledtasks actuator/httptrace; do
  status=$(curl -s -o /dev/null -w "%{http_code}" "https://target.com/$endpoint")
  if [ "$status" = "200" ]; then
    echo "[!] Actuator exposed: /$endpoint"
  fi
done

# ASP.NET debug endpoints
for endpoint in \
  trace.axd elmah.axd elmah \
  "elmah/detail" "elmah/stylesheet" "elmah/rss" "elmah/digest-rss"; do
  status=$(curl -s -o /dev/null -w "%{http_code}" "https://target.com/$endpoint")
  if [ "$status" = "200" ]; then
    echo "[!] Debug endpoint: /$endpoint"
  fi
done

# PHP debug/info
for endpoint in phpinfo.php info.php test.php debug.php \
  server-info server-status; do
  status=$(curl -s -o /dev/null -w "%{http_code}" "https://target.com/$endpoint")
  if [ "$status" = "200" ]; then
    echo "[!] PHP debug: /$endpoint"
  fi
done

# Django debug
curl -s "https://target.com/doesnotexist" | grep -i "django\|debug\|traceback"

# Node.js debug
for endpoint in debug _debug __debug console _profiler; do
  status=$(curl -s -o /dev/null -w "%{http_code}" "https://target.com/$endpoint")
  if [ "$status" != "404" ]; then
    echo "[?] Debug path: /$endpoint ($status)"
  fi
done
```

### Phase 7: CORS Configuration Review (WSTG-CONF-07)

**Step 7.1 - Test CORS headers**

```bash
# Test with arbitrary origin
curl -sI "https://target.com/api/data" \
  -H "Origin: https://evil.com" | grep -i "access-control"

# Test with null origin (can be sent from sandboxed iframes, data: URIs)
curl -sI "https://target.com/api/data" \
  -H "Origin: null" | grep -i "access-control"

# Test origin reflection (server reflects any origin)
curl -sI "https://target.com/api/data" \
  -H "Origin: https://attacker-site.com" | grep -i "access-control-allow-origin"
# If response contains: Access-Control-Allow-Origin: https://attacker-site.com
# -> Origin is reflected (vulnerable)

# Test subdomain matching bypass
curl -sI "https://target.com/api/data" \
  -H "Origin: https://evil.target.com" | grep -i "access-control"
curl -sI "https://target.com/api/data" \
  -H "Origin: https://target.com.evil.com" | grep -i "access-control"

# Check for credentials allowed with wildcard
curl -sI "https://target.com/api/data" \
  -H "Origin: https://evil.com" | grep -iE "(access-control-allow-credentials|access-control-allow-origin)"
# CRITICAL: If both Allow-Origin: * and Allow-Credentials: true -> vulnerable

# Preflight request
curl -sI -X OPTIONS "https://target.com/api/data" \
  -H "Origin: https://evil.com" \
  -H "Access-Control-Request-Method: POST" \
  -H "Access-Control-Request-Headers: X-Custom-Header" | grep -i "access-control"
```

### Phase 8: Server Information Leakage (WSTG-CONF-02)

**Step 8.1 - Server header analysis**

```bash
# Check server version disclosure
curl -sI "https://target.com/" | grep -iE "^(server|x-powered-by|x-aspnet|x-generator|x-drupal|x-runtime|x-version|x-backend)"

# Trigger error pages for version info
curl -s "https://target.com/nonexistent_path_12345" | grep -iE "(version|powered|server|framework|apache|nginx|iis|tomcat|express)"

# Check response for technology fingerprints
curl -sI "https://target.com/" | grep -iE "(etag|x-request-id|x-trace|x-amzn|x-cache|via|x-served-by)"
```

## Quick Reference

| Check | Command | Expected Secure Value |
|-------|---------|----------------------|
| CSP | `curl -sI URL \| grep content-security-policy` | Restrictive policy, no unsafe-inline |
| HSTS | `curl -sI URL \| grep strict-transport` | max-age=31536000; includeSubDomains |
| X-Content-Type | `curl -sI URL \| grep x-content-type` | nosniff |
| X-Frame-Options | `curl -sI URL \| grep x-frame-options` | DENY or SAMEORIGIN |
| Referrer-Policy | `curl -sI URL \| grep referrer-policy` | strict-origin-when-cross-origin |
| CORS | `curl -sI URL -H "Origin: evil.com"` | No reflection, no wildcard+credentials |
| Server header | `curl -sI URL \| grep server` | Minimal/no version info |
| TRACE method | `curl -X TRACE URL` | 405 Method Not Allowed |
| .git exposure | `curl URL/.git/HEAD` | 403 or 404 |
| .env exposure | `curl URL/.env` | 403 or 404 |
| Directory listing | `curl URL/images/` | No "Index of" page |

## Constraints and Limitations

- **Non-invasive**: Most misconfiguration tests are passive/observational. Avoid modifying server state (no PUT/DELETE of actual files).
- **Scope boundaries**: CORS tests involving third-party origins should not interact with third-party systems.
- **Default credentials**: Only test credentials against explicitly in-scope interfaces. Document every attempt.
- **Rate limiting**: Backup file enumeration generates many requests. Use reasonable request rates (2-5/second).
- **False positives**: Some 200 responses to backup files may be generic/custom 404 pages. Verify content.
- **WAF interference**: WAFs may block enumeration patterns. Results may not reflect actual server configuration.
- **CDN/proxy**: Headers may be modified by CDNs (Cloudflare, Akamai). Identify the actual origin server when possible.

## Examples

### Example 1: Exposed .git Repository Leading to Source Code Disclosure

```
Target: https://app.example.com

1. curl https://app.example.com/.git/HEAD -> "ref: refs/heads/main"
2. Used git-dumper to clone entire repository
3. Found database credentials in config/database.yml
4. Found API keys in .env committed to history
5. Source code revealed additional SQL injection vulnerabilities

Impact: Full source code disclosure, credential exposure
```

### Example 2: Spring Boot Actuator Exposing Environment Variables

```
Target: https://api.example.com (Spring Boot application)

1. GET /actuator/env -> 200 OK
2. Response contains:
   - spring.datasource.url: jdbc:mysql://internal-db:3306/prod
   - spring.datasource.password: Pr0dP@ss!
   - AWS_ACCESS_KEY_ID: AKIA...
   - AWS_SECRET_ACCESS_KEY: (masked but /actuator/heapdump reveals it)
3. GET /actuator/heapdump -> full JVM heap dump downloaded
4. Searched heap dump for credentials -> found unmasked secrets

Impact: Database credentials, AWS keys, internal infrastructure exposure
```

### Example 3: CORS Misconfiguration Allowing Data Theft

```
Target: https://banking.example.com

1. curl -H "Origin: https://evil.com" -> Access-Control-Allow-Origin: https://evil.com
2. Access-Control-Allow-Credentials: true (also present)
3. Any origin is reflected AND credentials are allowed
4. Attacker hosts page with: fetch('https://banking.example.com/api/accounts',
   {credentials: 'include'}).then(r => r.json()).then(sendToAttacker)
5. Victim visits attacker page -> bank account data exfiltrated

Impact: Cross-origin data theft of authenticated user data
```

### Example 4: Missing Security Headers Enabling Attacks

```
Target: https://portal.example.com

Findings:
1. No CSP header -> enables XSS payload execution
2. No X-Frame-Options -> enables clickjacking attacks
3. No HSTS -> enables SSL stripping on HTTP connections
4. X-Powered-By: Express 4.17.1 -> version disclosure
5. Server: nginx/1.18.0 -> known vulnerable version
6. Cookies without Secure/HttpOnly flags -> session hijacking risk

Combined impact: Significantly increased attack surface
```

## Troubleshooting

| Issue | Diagnosis | Solution |
|-------|-----------|----------|
| All paths return 200 | Custom 404 page returns 200 status | Check response body size/content to differentiate real vs custom 404 |
| Headers differ between pages | Different handlers/configurations per route | Test headers on all major endpoints, not just root |
| CDN modifies headers | Response headers from CDN, not origin | Try direct IP access, check CDN-specific headers (cf-ray, x-cache) |
| WAF blocks enumeration | Pattern-based blocking | Slow request rate, randomize user-agents, use different IP |
| .git HEAD returns 200 but git-dumper fails | Partial exposure or WAF filtering | Try manual file access (.git/config, .git/refs/heads/main) |
| CORS appears safe but app has issues | CORS may be in application code, not server config | Test with authenticated requests and various Origin values |
| Actuator endpoints return 401 | Secured but may have weak auth | Try default credentials, check /actuator/health (often unprotected) |
| Backup files all 404 | Good security or different naming | Try framework-specific backup patterns, check with/without trailing extensions |
