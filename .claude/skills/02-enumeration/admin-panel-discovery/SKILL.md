---
name: admin-panel-discovery
description: >
  Discover administrative interfaces, management panels, and backend dashboards through
  directory brute-forcing, CMS-specific paths, default credentials, and fingerprinting.
  Use when discovering administrative interfaces or management panels.
---

# Admin Panel Discovery

## Purpose

Locate administrative interfaces and management panels that provide elevated access to
web application configuration, user management, content administration, and system settings.
Admin panels are high-value targets because they often have weaker access controls than
expected, may use default credentials, expose sensitive functionality, and can serve as
pivot points for deeper compromise. Discovery covers common paths, CMS-specific routes,
technology-specific endpoints, and indirect indicators of admin interface location.

## Prerequisites

- Target domain and IP addresses identified from reconnaissance
- Directory brute-forcing tools installed: gobuster, feroxbuster, ffuf, dirsearch
- Wordlists available: SecLists admin-panels, custom CMS-specific lists
- Proxy configured (Burp Suite) for manual verification
- CMS or framework identification completed (or will be done in Phase 1)
- Valid network path to the target (VPN if needed)

## Core Workflow

### Phase 1: Technology Identification

1. Fingerprint the underlying technology to prioritize admin path testing:
   ```
   whatweb https://target.com
   curl -s -I https://target.com | grep -iE "server|x-powered-by|x-generator"
   ```
2. Check for CMS indicators:
   ```
   # WordPress
   curl -s https://target.com/wp-login.php -o /dev/null -w "%{http_code}"
   curl -s https://target.com/wp-admin/ -o /dev/null -w "%{http_code}"

   # Joomla
   curl -s https://target.com/administrator/ -o /dev/null -w "%{http_code}"

   # Drupal
   curl -s https://target.com/user/login -o /dev/null -w "%{http_code}"
   curl -s https://target.com/admin/ -o /dev/null -w "%{http_code}"

   # Magento
   curl -s https://target.com/admin/ -o /dev/null -w "%{http_code}"
   curl -s https://target.com/index.php/admin/ -o /dev/null -w "%{http_code}"
   ```
3. Note any technology-specific headers, cookies, or HTML meta tags.

### Phase 2: Common Admin Path Testing

1. Test universally common admin paths:
   ```
   for path in admin administrator admin.php admin.html adminpanel \
     login manage management backend dashboard cpanel \
     controlpanel admin/login admin/dashboard siteadmin \
     webadmin system portal console wp-admin; do
     code=$(curl -s -o /dev/null -w "%{http_code}" "https://target.com/$path")
     if [ "$code" != "404" ]; then
       echo "[*] /$path -> $code"
     fi
   done
   ```
2. Test admin paths on alternative ports:
   ```
   for port in 8080 8443 8888 9090 9443 3000 4443 10000; do
     code=$(curl -s -o /dev/null -w "%{http_code}" --connect-timeout 3 \
       "https://target.com:$port/admin")
     if [ "$code" != "000" ]; then
       echo "[*] Port $port /admin -> $code"
     fi
   done
   ```
3. Test admin paths on subdomain variations:
   ```
   for sub in admin manage portal backend dashboard internal staff; do
     code=$(curl -s -o /dev/null -w "%{http_code}" --connect-timeout 3 \
       "https://${sub}.target.com/")
     if [ "$code" != "000" ]; then
       echo "[*] ${sub}.target.com -> $code"
     fi
   done
   ```

### Phase 3: Automated Directory Brute-Forcing

1. Use gobuster with admin-focused wordlists:
   ```
   gobuster dir -u https://target.com \
     -w /usr/share/seclists/Discovery/Web-Content/LinuxFileList-admin.txt \
     -t 20 \
     -o gobuster-admin-results.txt \
     --status-codes-blacklist 404,429 \
     -k
   ```
2. Use feroxbuster for recursive discovery:
   ```
   feroxbuster -u https://target.com \
     -w /usr/share/seclists/Discovery/Web-Content/raft-medium-directories.txt \
     -t 20 \
     --filter-status 404 \
     -o feroxbuster-results.txt \
     -k \
     --depth 3
   ```
3. Use ffuf with admin-specific wordlists:
   ```
   ffuf -w /usr/share/seclists/Discovery/Web-Content/LinuxFileList-admin.txt \
     -u "https://target.com/FUZZ" \
     -fc 404 \
     -o ffuf-admin-results.json \
     -rate 20
   ```
4. Use dirsearch for comprehensive scanning:
   ```
   dirsearch -u https://target.com \
     -e php,asp,aspx,jsp,html \
     -w /usr/share/seclists/Discovery/Web-Content/raft-small-directories.txt \
     --exclude-status 404,429 \
     -o dirsearch-results.txt
   ```

### Phase 4: CMS-Specific Admin Discovery

1. WordPress admin discovery:
   ```
   # Standard paths
   curl -s https://target.com/wp-admin/ -o /dev/null -w "%{http_code}\n"
   curl -s https://target.com/wp-login.php -o /dev/null -w "%{http_code}\n"
   curl -s https://target.com/wp-admin/install.php -o /dev/null -w "%{http_code}\n"
   curl -s https://target.com/wp-json/wp/v2/users -i

   # Hidden login via xmlrpc
   curl -s https://target.com/xmlrpc.php -o /dev/null -w "%{http_code}\n"

   # Check if login page is relocated
   curl -s https://target.com/ | grep -i "wp-login\|login_url"
   ```
2. Joomla admin discovery:
   ```
   curl -s https://target.com/administrator/ -o /dev/null -w "%{http_code}\n"
   curl -s https://target.com/administrator/index.php -o /dev/null -w "%{http_code}\n"
   curl -s https://target.com/administrator/manifests/files/joomla.xml -i
   ```
3. Drupal admin discovery:
   ```
   curl -s https://target.com/user/login -o /dev/null -w "%{http_code}\n"
   curl -s https://target.com/admin/ -o /dev/null -w "%{http_code}\n"
   curl -s https://target.com/admin/config -o /dev/null -w "%{http_code}\n"
   curl -s https://target.com/admin/content -o /dev/null -w "%{http_code}\n"
   ```
4. Django admin discovery:
   ```
   curl -s https://target.com/admin/ -o /dev/null -w "%{http_code}\n"
   curl -s https://target.com/admin/login/ -o /dev/null -w "%{http_code}\n"
   curl -s https://target.com/djadmin/ -o /dev/null -w "%{http_code}\n"
   curl -s https://target.com/__admin__/ -o /dev/null -w "%{http_code}\n"
   ```
5. Laravel admin discovery:
   ```
   curl -s https://target.com/admin -o /dev/null -w "%{http_code}\n"
   curl -s https://target.com/nova -o /dev/null -w "%{http_code}\n"
   curl -s https://target.com/telescope -o /dev/null -w "%{http_code}\n"
   curl -s https://target.com/horizon -o /dev/null -w "%{http_code}\n"
   curl -s https://target.com/log-viewer -o /dev/null -w "%{http_code}\n"
   ```
6. Infrastructure panels:
   ```
   # cPanel / WHM
   curl -s https://target.com:2082/ -o /dev/null -w "%{http_code}\n"
   curl -s https://target.com:2083/ -o /dev/null -w "%{http_code}\n"
   curl -s https://target.com:2086/ -o /dev/null -w "%{http_code}\n"
   curl -s https://target.com:2087/ -o /dev/null -w "%{http_code}\n"

   # Plesk
   curl -s https://target.com:8443/ -o /dev/null -w "%{http_code}\n"

   # phpMyAdmin
   curl -s https://target.com/phpmyadmin/ -o /dev/null -w "%{http_code}\n"
   curl -s https://target.com/pma/ -o /dev/null -w "%{http_code}\n"

   # Adminer
   curl -s https://target.com/adminer.php -o /dev/null -w "%{http_code}\n"
   ```

### Phase 5: Admin Panel Fingerprinting

1. Analyze login page characteristics for technology identification:
   ```
   # Download the admin login page and examine
   curl -s https://target.com/admin/ > admin-page.html

   # Check for framework-specific markers
   grep -i "django\|laravel\|spring\|express\|rails" admin-page.html
   grep -i "csrf\|_token\|authenticity_token" admin-page.html
   grep -i "powered by\|built with\|version" admin-page.html
   ```
2. Check for version disclosure in admin panel assets:
   ```
   # JavaScript or CSS files with version numbers
   grep -oP 'src="[^"]*"' admin-page.html
   grep -oP 'href="[^"]*\.css[^"]*"' admin-page.html
   ```
3. Note the authentication mechanism (form-based, HTTP Basic, OAuth, SSO).
4. Check for multi-factor authentication on the admin login.

### Phase 6: Default Credential Testing

1. Test common default credentials against discovered admin panels:
   ```
   # Common default credential pairs
   admin:admin
   admin:password
   admin:admin123
   administrator:administrator
   root:root
   root:toor
   admin:changeme
   test:test
   demo:demo
   ```
2. Test CMS-specific defaults:
   ```
   # WordPress: no default creds, but test common weak ones
   # Joomla:    admin:admin (older versions)
   # Drupal:    admin:admin (installation-dependent)
   # Tomcat:    tomcat:tomcat, admin:admin, manager:manager
   # Jenkins:   admin:admin (no auth by default in old versions)
   ```
3. Use Hydra for automated testing against discovered login forms:
   ```
   hydra -l admin -P /usr/share/seclists/Passwords/Common-Credentials/top-20-common-SSH-passwords.txt \
     target.com https-post-form \
     "/admin/login:username=^USER^&password=^PASS^:Invalid credentials" \
     -t 4 -w 5
   ```
4. Check for authentication bypass via direct URL access:
   ```
   # Try accessing admin pages directly without authentication
   curl -s https://target.com/admin/dashboard -i
   curl -s https://target.com/admin/users -i
   curl -s https://target.com/admin/settings -i
   ```

### Phase 7: Indirect Discovery Techniques

1. Search robots.txt and sitemap.xml for admin references:
   ```
   curl -s https://target.com/robots.txt | grep -i admin
   curl -s https://target.com/sitemap.xml | grep -i admin
   ```
2. Check JavaScript files for admin URLs:
   ```
   # Download main JS bundles and search for admin paths
   curl -s https://target.com/js/app.js | grep -oP '"/[^"]*admin[^"]*"'
   ```
3. Check HTML comments for admin references:
   ```
   curl -s https://target.com/ | grep -oP '<!--.*?-->' | grep -i admin
   ```
4. Search for admin paths in Wayback Machine:
   ```
   waybackurls target.com | grep -i "admin\|manage\|dashboard\|backend"
   ```
5. Google dorking for admin panels:
   ```
   site:target.com intitle:"admin" OR intitle:"login" OR intitle:"dashboard"
   site:target.com inurl:admin OR inurl:manage OR inurl:dashboard
   ```

## Quick Reference

| Target Technology | Common Admin Paths                                   |
|-------------------|------------------------------------------------------|
| WordPress         | /wp-admin/, /wp-login.php                            |
| Joomla            | /administrator/                                      |
| Drupal            | /user/login, /admin/                                 |
| Django            | /admin/, /admin/login/                               |
| Laravel           | /admin, /nova, /telescope, /horizon                  |
| Magento           | /admin/, /index.php/admin/                           |
| Tomcat            | /manager/html, /host-manager/html                    |
| Jenkins           | /login, /manage                                      |
| phpMyAdmin        | /phpmyadmin/, /pma/                                  |
| cPanel            | :2082, :2083, :2086, :2087                           |
| Plesk             | :8443                                                |
| Webmin            | :10000                                               |

## Recommended Tools

| Tool | Purpose | Install |
|------|---------|---------|
| **gobuster** | Directory/file brute-forcing | `apt install gobuster` |
| **feroxbuster** | Recursive directory discovery | `apt install feroxbuster` |
| **ffuf** | Flexible directory fuzzing | `apt install ffuf` |
| **dirsearch** | Web path scanner | `pip install dirsearch` |
| **nomore403** | Bypass 403 restrictions | `go install github.com/devploit/nomore403@latest` |

> See `/skills/00-tools-reference/SKILL.md` for full tool documentation.

## Constraints

- Rate limit all brute-forcing to avoid triggering lockout or WAF blocks
- Never attempt default credentials on systems without explicit authorization
- Some admin panels may be IP-restricted; note 403 responses for further investigation
- VPN or internal network access may be required for some management interfaces
- Admin panel discovery is noisy; coordinate timing with the engagement team
- Do not attempt to bypass authentication without authorization for that specific test
- Document all discovered admin panels regardless of whether access was achieved
- Report any default or weak credentials immediately per the rules of engagement
- Clean up any test accounts created during default credential testing
