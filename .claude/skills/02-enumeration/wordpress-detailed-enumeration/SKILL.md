---
name: wordpress-detailed-enumeration
description: >
  Perform comprehensive WordPress enumeration using WPScan for users, plugins, themes,
  and timthumbs, XML-RPC testing, REST API user enumeration, wp-config.php exposure
  checking, plugin and theme vulnerability matching, and version detection. Use when
  performing detailed WordPress enumeration or vulnerability assessment.
---

# WordPress Detailed Enumeration

## Purpose

Conduct thorough WordPress-specific enumeration to identify the WordPress version, installed
plugins and themes with their versions, user accounts, exposed configuration files, and known
vulnerabilities. WordPress powers a significant portion of the web and its plugin ecosystem
presents a large attack surface for exploitation.

## Prerequisites

- **Tools**: WPScan (with API token), curl, Nmap, Nikto, Burp Suite, wpscan-reporting
- **Access**: Network connectivity to the target WordPress site
- **Scope**: Written authorization to test the target WordPress installation
- **Configuration**: WPScan API token set (`export WPSCAN_API_TOKEN=your_token`)

## Core Workflow

### Phase 1 - WordPress Detection and Version Fingerprinting

1. Confirm WordPress installation:
   ```bash
   curl -sI "https://TARGET/" | grep -iE "x-powered-by|link.*wp-json|x-redirect-by.*wordpress"
   curl -s "https://TARGET/" | grep -iE "wp-content|wp-includes|wordpress"
   curl -s "https://TARGET/wp-login.php" -o /dev/null -w "%{http_code}"
   ```

2. Detect WordPress version:
   ```bash
   curl -s "https://TARGET/" | grep -oP 'content="WordPress \K[0-9.]+'
   curl -s "https://TARGET/feed/" | grep -oP '<generator>.*WordPress/\K[0-9.]+'
   curl -s "https://TARGET/wp-links-opml.php" | grep -oP 'generator="WordPress/\K[0-9.]+'
   ```

3. Version detection via static files:
   ```bash
   curl -s "https://TARGET/readme.html" | grep -i "version"
   curl -s "https://TARGET/wp-includes/js/wp-emoji-release.min.js" -o /dev/null -w "%{http_code}"
   # Check version in CSS/JS query strings
   curl -s "https://TARGET/" | grep -oP 'ver=\K[0-9.]+' | sort -u
   ```

4. WPScan version detection:
   ```bash
   wpscan --url "https://TARGET/" --enumerate vp,vt,u --api-token "$WPSCAN_API_TOKEN"
   ```

5. Check for version disclosure in error pages:
   ```bash
   curl -s "https://TARGET/wp-admin/install.php" | head -30
   curl -s "https://TARGET/wp-admin/upgrade.php" | head -30
   ```

### Phase 2 - Plugin Enumeration

1. WPScan aggressive plugin enumeration:
   ```bash
   wpscan --url "https://TARGET/" --enumerate ap --plugins-detection aggressive \
     --api-token "$WPSCAN_API_TOKEN"

   # Full aggressive enumeration with all plugin detection modes
   wpscan --url "https://TARGET/" --enumerate p,t,u,m \
     --plugins-detection aggressive \
     --api-token "$WPSCAN_API_TOKEN"
   ```

2. Enumerate plugins via source code analysis:
   ```bash
   curl -s "https://TARGET/" | grep -oP 'wp-content/plugins/\K[^/]+' | sort -u
   ```

3. Check for common vulnerable plugins:
   ```bash
   for plugin in contact-form-7 akismet yoast-seo jetpack wordfence elementor \
     woocommerce wp-file-manager revslider duplicator all-in-one-wp-migration \
     easy-wp-smtp updraftplus wp-statistics ninja-forms advanced-custom-fields; do
     code=$(curl -so /dev/null -w "%{http_code}" "https://TARGET/wp-content/plugins/$plugin/readme.txt")
     [ "$code" = "200" ] && echo "FOUND: $plugin" && \
       curl -s "https://TARGET/wp-content/plugins/$plugin/readme.txt" | grep -i "stable tag"
   done
   ```

4. Extract plugin versions from readme.txt:
   ```bash
   curl -s "https://TARGET/wp-content/plugins/PLUGIN_NAME/readme.txt" | \
     grep -iE "^stable tag:|^requires|^tested up to"
   ```

5. Check for plugin directory listing:
   ```bash
   curl -s "https://TARGET/wp-content/plugins/" -o /dev/null -w "%{http_code}"
   curl -s "https://TARGET/wp-content/plugins/" | grep -oP 'href="\K[^"]+/' 2>/dev/null | sort -u
   ```

6. Enumerate plugins via REST API:
   ```bash
   curl -s "https://TARGET/wp-json/" | jq 'keys' 2>/dev/null
   curl -s "https://TARGET/wp-json/" | jq '.namespaces' 2>/dev/null
   ```

### Phase 3 - Theme Enumeration

1. WPScan theme enumeration:
   ```bash
   wpscan --url "https://TARGET/" --enumerate at --api-token "$WPSCAN_API_TOKEN"
   ```

2. Identify active theme:
   ```bash
   curl -s "https://TARGET/" | grep -oP 'wp-content/themes/\K[^/]+' | sort -u | head -1
   ```

3. Enumerate all themes:
   ```bash
   curl -s "https://TARGET/" | grep -oP 'wp-content/themes/\K[^/]+' | sort -u
   ```

4. Check theme version:
   ```bash
   curl -s "https://TARGET/wp-content/themes/THEME_NAME/style.css" | head -20
   curl -s "https://TARGET/wp-content/themes/THEME_NAME/readme.txt" | grep -i "stable tag"
   ```

5. Check for theme directory listing:
   ```bash
   curl -s "https://TARGET/wp-content/themes/" -o /dev/null -w "%{http_code}"
   ```

6. Enumerate child themes and parent relationships:
   ```bash
   curl -s "https://TARGET/wp-content/themes/THEME_NAME/style.css" | grep -i "template:"
   ```

### Phase 4 - User Enumeration

1. WPScan user enumeration:
   ```bash
   wpscan --url "https://TARGET/" --enumerate u1-100 --api-token "$WPSCAN_API_TOKEN"
   ```

2. Author ID enumeration:
   ```bash
   for i in $(seq 1 20); do
     resp=$(curl -s -o /dev/null -w "%{redirect_url}" "https://TARGET/?author=$i")
     [ -n "$resp" ] && echo "Author $i: $resp"
   done
   ```

3. REST API user enumeration:
   ```bash
   curl -s "https://TARGET/wp-json/wp/v2/users" | jq '.[].slug' 2>/dev/null
   curl -s "https://TARGET/wp-json/wp/v2/users?per_page=100" | \
     jq '.[] | {id:.id, name:.name, slug:.slug, description:.description}' 2>/dev/null
   ```

4. REST API user enumeration with pagination:
   ```bash
   page=1
   while true; do
     result=$(curl -s "https://TARGET/wp-json/wp/v2/users?per_page=10&page=$page")
     echo "$result" | jq -e '.[0]' >/dev/null 2>&1 || break
     echo "$result" | jq '.[].slug'
     page=$((page + 1))
   done
   ```

5. Oembed user enumeration:
   ```bash
   curl -s "https://TARGET/wp-json/oembed/1.0/embed?url=https://TARGET/" | jq '.author_name'
   ```

6. Login error message analysis:
   ```bash
   curl -s -X POST "https://TARGET/wp-login.php" \
     -d "log=admin&pwd=wrongpassword&wp-submit=Log+In" | \
     grep -oP '<div id="login_error">.*?</div>'
   ```

### Phase 5 - XML-RPC Testing

1. Check if XML-RPC is enabled:
   ```bash
   curl -s "https://TARGET/xmlrpc.php" -o /dev/null -w "%{http_code}"
   curl -s -X POST "https://TARGET/xmlrpc.php" \
     -H "Content-Type: text/xml" \
     -d '<?xml version="1.0"?><methodCall><methodName>system.listMethods</methodName></methodCall>'
   ```

2. List available XML-RPC methods:
   ```bash
   curl -s -X POST "https://TARGET/xmlrpc.php" \
     -H "Content-Type: text/xml" \
     -d '<?xml version="1.0"?><methodCall><methodName>system.listMethods</methodName></methodCall>' | \
     xmllint --format - 2>/dev/null
   ```

3. Test XML-RPC pingback (SSRF potential):
   ```bash
   curl -s -X POST "https://TARGET/xmlrpc.php" \
     -H "Content-Type: text/xml" \
     -d '<?xml version="1.0"?><methodCall><methodName>pingback.ping</methodName><params><param><value><string>http://CALLBACK_URL</string></value></param><param><value><string>https://TARGET/?p=1</string></value></param></params></methodCall>'
   ```

4. Test XML-RPC multicall for amplification:
   ```bash
   curl -s -X POST "https://TARGET/xmlrpc.php" \
     -H "Content-Type: text/xml" \
     -d '<?xml version="1.0"?><methodCall><methodName>system.multicall</methodName><params><param><value><array><data><value><struct><member><name>methodName</name><value><string>wp.getUsersBlogs</string></value></member><member><name>params</name><value><array><data><value><string>admin</string></value><value><string>test</string></value></data></array></value></member></struct></value></data></array></value></param></params></methodCall>'
   ```

5. Check for XML-RPC authentication:
   ```bash
   curl -s -X POST "https://TARGET/xmlrpc.php" \
     -H "Content-Type: text/xml" \
     -d '<?xml version="1.0"?><methodCall><methodName>wp.getUsersBlogs</methodName><params><param><value><string>admin</string></value></param><param><value><string>test</string></value></param></params></methodCall>'
   ```

### Phase 6 - Configuration and Sensitive File Exposure

1. Check for wp-config.php exposure:
   ```bash
   curl -s "https://TARGET/wp-config.php" -o /dev/null -w "%{http_code}"
   curl -s "https://TARGET/wp-config.php.bak" -o /dev/null -w "%{http_code}"
   curl -s "https://TARGET/wp-config.php~" -o /dev/null -w "%{http_code}"
   curl -s "https://TARGET/wp-config.php.old" -o /dev/null -w "%{http_code}"
   curl -s "https://TARGET/wp-config.php.save" -o /dev/null -w "%{http_code}"
   curl -s "https://TARGET/wp-config.php.swp" -o /dev/null -w "%{http_code}"
   curl -s "https://TARGET/wp-config.txt" -o /dev/null -w "%{http_code}"
   curl -s "https://TARGET/.wp-config.php.swp" -o /dev/null -w "%{http_code}"
   ```

2. Check for debug log exposure:
   ```bash
   curl -s "https://TARGET/wp-content/debug.log" | head -50
   curl -s "https://TARGET/wp-content/debug.log" -o /dev/null -w "%{http_code}"
   ```

3. Check for database exports:
   ```bash
   for ext in sql sql.gz sql.zip db bak backup; do
     code=$(curl -so /dev/null -w "%{http_code}" "https://TARGET/wp-content/backup.$ext")
     [ "$code" = "200" ] && echo "FOUND: backup.$ext"
   done
   ```

4. Check for uploads directory listing:
   ```bash
   curl -s "https://TARGET/wp-content/uploads/" -o /dev/null -w "%{http_code}"
   curl -s "https://TARGET/wp-content/uploads/$(date +%Y)/$(date +%m)/" -o /dev/null -w "%{http_code}"
   ```

5. Check for exposed .htaccess and other config files:
   ```bash
   curl -s "https://TARGET/.htaccess" -o /dev/null -w "%{http_code}"
   curl -s "https://TARGET/wp-content/.htaccess" -o /dev/null -w "%{http_code}"
   curl -s "https://TARGET/.user.ini" -o /dev/null -w "%{http_code}"
   curl -s "https://TARGET/php.ini" -o /dev/null -w "%{http_code}"
   ```

### Phase 6b - WPScan Password Brute-Forcing

Test for weak credentials on discovered user accounts:

```bash
# Basic password attack against discovered users
wpscan --url "https://TARGET/" -U discovered-users.txt \
  --passwords /usr/share/wordlists/rockyou.txt \
  --api-token "$WPSCAN_API_TOKEN"

# XML-RPC multicall brute-force (faster, may bypass rate limiting)
wpscan --url "https://TARGET/" -U admin \
  --passwords /usr/share/wordlists/rockyou.txt \
  --password-attack xmlrpc-multicall

# Throttled attack to avoid lockout
wpscan --url "https://TARGET/" -U admin \
  --passwords wordlist.txt --throttle 500
```

### Phase 6c - Nuclei WordPress Templates

Use nuclei for automated WordPress vulnerability detection:

```bash
# Run all WordPress-related nuclei templates
nuclei -u "https://TARGET/" -tags wordpress -o nuclei-wp-results.txt

# WordPress-specific CVE templates
nuclei -u "https://TARGET/" -tags wordpress,cve -o nuclei-wp-cves.txt

# WordPress plugin vulnerability templates
nuclei -u "https://TARGET/" -t http/vulnerabilities/wordpress/ -o nuclei-wp-vulns.txt
```

### Phase 7 - Vulnerability Assessment and Reporting

1. Full WPScan vulnerability assessment:
   ```bash
   wpscan --url "https://TARGET/" --enumerate vp,vt,tt,cb,dbe,u,m \
     --api-token "$WPSCAN_API_TOKEN" --output wpscan-report.txt
   ```

2. Check plugin vulnerabilities against WPVulnDB:
   ```bash
   wpscan --url "https://TARGET/" --enumerate vp --plugins-detection aggressive \
     --api-token "$WPSCAN_API_TOKEN" --format json --output wpscan-plugins.json
   ```

3. Check for TimThumb vulnerabilities:
   ```bash
   wpscan --url "https://TARGET/" --enumerate tt --api-token "$WPSCAN_API_TOKEN"
   # Manual TimThumb check
   curl -s "https://TARGET/wp-content/themes/THEME/timthumb.php" -o /dev/null -w "%{http_code}"
   curl -s "https://TARGET/wp-content/plugins/PLUGIN/timthumb.php" -o /dev/null -w "%{http_code}"
   ```

4. Check for config backup discovery:
   ```bash
   wpscan --url "https://TARGET/" --enumerate cb --api-token "$WPSCAN_API_TOKEN"
   ```

5. Enumerate media attachments:
   ```bash
   curl -s "https://TARGET/wp-json/wp/v2/media?per_page=100" | \
     jq '.[].source_url' 2>/dev/null
   ```

6. Check for registration enabled:
   ```bash
   curl -s "https://TARGET/wp-login.php?action=register" -o /dev/null -w "%{http_code}"
   ```

7. Check WordPress cron jobs:
   ```bash
   curl -s "https://TARGET/wp-cron.php" -o /dev/null -w "%{http_code}"
   ```

## Quick Reference

| Test                        | Command                                                          |
|-----------------------------|------------------------------------------------------------------|
| Full WPScan                 | `wpscan --url URL --enumerate vp,vt,u --api-token TOKEN`        |
| Aggressive all enum         | `wpscan --url URL --enumerate p,t,u,m --plugins-detection aggressive` |
| WPScan password attack      | `wpscan --url URL -U admin --passwords wordlist.txt`             |
| Nuclei WP templates         | `nuclei -u URL -tags wordpress`                                  |
| Plugin detection            | `wpscan --url URL --enumerate ap --plugins-detection aggressive` |
| User enumeration            | `curl -s URL/wp-json/wp/v2/users`                                |
| Author ID enum              | `curl -s URL/?author=1`                                          |
| XML-RPC check               | `curl -s -X POST URL/xmlrpc.php -d '<methodCall>...'`           |
| wp-config exposure          | `curl -s URL/wp-config.php.bak`                                  |
| Debug log                   | `curl -s URL/wp-content/debug.log`                               |
| Version detection           | `curl -s URL/feed/ \| grep generator`                            |
| Theme detection             | `curl -s URL/ \| grep wp-content/themes`                         |
| REST API explore            | `curl -s URL/wp-json/`                                           |

## Recommended Tools

| Tool | Purpose | Install |
|------|---------|---------|
| **wpscan** | WordPress vulnerability scanner | `gem install wpscan` |
| **CMSmap** | Multi-CMS scanner | `git clone https://github.com/Dionach/CMSmap` |
| **nuclei** | Template-based WordPress vuln detection | `go install github.com/projectdiscovery/nuclei/v3/cmd/nuclei@latest` |

> See `/skills/00-tools-reference/SKILL.md` for full tool documentation.

## Constraints

- Only test WordPress installations within the engagement scope
- Do not brute-force credentials without explicit authorization
- WPScan API token has rate limits; use judiciously
- Do not exploit discovered vulnerabilities without authorization for that phase
- Report exposed wp-config.php and debug.log files immediately as critical findings
- Do not download or store actual database backups; confirm the finding only
- Do not modify WordPress content, plugins, themes, or configuration
- Treat discovered usernames as sensitive enumeration data
- XML-RPC pingback testing requires a controlled callback server
- Follow responsible disclosure for any zero-day plugin vulnerabilities discovered
