---
name: file-extension-enumeration
description: >
  Test for various file extensions including server-side technologies, configuration files,
  and IIS short filename (tilde) vulnerabilities to discover hidden content and bypass restrictions.
  Use when testing for various file extensions or IIS short filename vulnerabilities.
---

# File Extension Enumeration

## Purpose

Systematically test web servers for files with various extensions to discover hidden content,
identify server-side technologies, find configuration files served as plaintext, and exploit
IIS short filename (8.3 / tilde) vulnerabilities. Different file extensions reveal technology
stacks, expose source code when served without processing, bypass upload restrictions, and
uncover files that directory brute-forcing with standard wordlists may miss.

## Prerequisites

- Target web server URL and technology identified (Apache, Nginx, IIS, Tomcat)
- Known directory structure from prior content discovery
- Fuzzing tools installed: ffuf, gobuster, feroxbuster, dirsearch
- IIS short filename scanner if IIS is detected: shortscan, IIS-ShortName-Scanner
- Proxy configured for manual testing
- Extension wordlists prepared (SecLists or custom)

## Core Workflow

### Phase 1: Technology-Specific Extension Testing

1. Test for common server-side technology extensions:
   ```
   # PHP ecosystem
   for ext in php php3 php4 php5 php7 phtml pht phps inc; do
     code=$(curl -s -o /dev/null -w "%{http_code}" "https://target.com/index.${ext}")
     if [ "$code" != "404" ]; then echo "[*] index.${ext} -> $code"; fi
   done

   # ASP/.NET ecosystem
   for ext in asp aspx asmx ashx axd cshtml vbhtml svc ascx; do
     code=$(curl -s -o /dev/null -w "%{http_code}" "https://target.com/index.${ext}")
     if [ "$code" != "404" ]; then echo "[*] index.${ext} -> $code"; fi
   done

   # Java ecosystem
   for ext in jsp jspx do action jsf xhtml faces; do
     code=$(curl -s -o /dev/null -w "%{http_code}" "https://target.com/index.${ext}")
     if [ "$code" != "404" ]; then echo "[*] index.${ext} -> $code"; fi
   done

   # Python ecosystem
   for ext in py wsgi; do
     code=$(curl -s -o /dev/null -w "%{http_code}" "https://target.com/index.${ext}")
     if [ "$code" != "404" ]; then echo "[*] index.${ext} -> $code"; fi
   done

   # Ruby ecosystem
   for ext in rb erb; do
     code=$(curl -s -o /dev/null -w "%{http_code}" "https://target.com/index.${ext}")
     if [ "$code" != "404" ]; then echo "[*] index.${ext} -> $code"; fi
   done
   ```
2. Document which extensions return 200 (served), 403 (blocked but exists), or 500 (error).

### Phase 2: Configuration and Data File Extensions

1. Test for configuration files that may be served as plaintext:
   ```
   for file in web.config Web.config WEB.CONFIG \
     .htaccess .htpasswd \
     config.xml config.json config.yml config.yaml config.ini config.cfg \
     settings.xml settings.json settings.yml \
     app.config application.config machine.config \
     applicationContext.xml beans.xml spring.xml \
     composer.json package.json bower.json \
     Gemfile Gemfile.lock requirements.txt Pipfile \
     Makefile Rakefile Gruntfile.js gulpfile.js webpack.config.js \
     docker-compose.yml Dockerfile .dockerignore \
     Vagrantfile ansible.cfg playbook.yml \
     .travis.yml .gitlab-ci.yml Jenkinsfile .circleci/config.yml; do
     code=$(curl -s -o /dev/null -w "%{http_code}" "https://target.com/${file}")
     if [ "$code" != "404" ] && [ "$code" != "403" ]; then
       echo "[*] ${file} -> $code"
     fi
   done
   ```
2. Test for data interchange file extensions:
   ```
   for ext in xml json yml yaml csv tsv xls xlsx; do
     code=$(curl -s -o /dev/null -w "%{http_code}" "https://target.com/data.${ext}")
     if [ "$code" != "404" ]; then echo "[*] data.${ext} -> $code"; fi
   done
   ```

### Phase 3: Automated Extension Fuzzing

1. Use ffuf with a comprehensive extension list:
   ```
   ffuf -w /usr/share/seclists/Discovery/Web-Content/raft-medium-words.txt:FILE \
     -w /usr/share/seclists/Discovery/Web-Content/web-extensions.txt:EXT \
     -u "https://target.com/FILEEXT" \
     -fc 404 \
     -o ffuf-extension-results.json \
     -rate 30
   ```
2. Use gobuster with multiple extensions:
   ```
   gobuster dir -u https://target.com \
     -w /usr/share/seclists/Discovery/Web-Content/common.txt \
     -x php,asp,aspx,jsp,do,action,html,js,json,xml,yml,config,conf,txt,sql,log,bak,old,inc \
     -t 20 \
     -o gobuster-extension-results.txt \
     -k \
     --status-codes-blacklist 404,429
   ```
3. Use dirsearch with extension lists:
   ```
   dirsearch -u https://target.com \
     -e php,asp,aspx,jsp,do,action,html,txt,xml,json,config,sql,log,bak \
     -w /usr/share/seclists/Discovery/Web-Content/common.txt \
     --exclude-status 404,429 \
     -o dirsearch-ext-results.txt
   ```
4. Test for extension-less routes (common in modern frameworks):
   ```
   ffuf -w /usr/share/seclists/Discovery/Web-Content/raft-medium-words.txt \
     -u "https://target.com/api/FUZZ" \
     -fc 404 \
     -o ffuf-extensionless-results.json
   ```

### Phase 4: Source Code Disclosure via Extension Manipulation

1. Test if appending certain extensions reveals source code:
   ```
   # Some servers serve source code for these patterns
   curl -s "https://target.com/index.php.txt" -i
   curl -s "https://target.com/index.php.html" -i
   curl -s "https://target.com/index.php::$DATA" -i   # IIS only
   curl -s "https://target.com/index.php." -i          # Trailing dot
   curl -s "https://target.com/index.php%00.html" -i   # Null byte (legacy)
   curl -s "https://target.com/index.php%20" -i        # Trailing space
   curl -s "https://target.com/index.php%0a" -i        # Newline
   curl -s "https://target.com/index.phps" -i          # PHP source handler
   ```
2. Test for backup/debug extensions that serve source:
   ```
   # .phps extension shows highlighted PHP source (if enabled)
   curl -s "https://target.com/index.phps"

   # .inc files often contain PHP code served as plaintext
   curl -s "https://target.com/config.inc"
   curl -s "https://target.com/db.inc"
   curl -s "https://target.com/includes/functions.inc"
   ```
3. Test for ASP.NET source disclosure:
   ```
   # IIS NTFS alternate data streams
   curl -s "https://target.com/default.aspx::$DATA"
   curl -s "https://target.com/web.config::$DATA"

   # Case sensitivity tricks on Windows
   curl -s "https://target.com/default.ASPX"
   curl -s "https://target.com/WEB.CONFIG"
   ```

### Phase 5: IIS Short Filename (Tilde) Enumeration

1. Detect if the target IIS server is vulnerable to tilde enumeration:
   ```
   # Test for differential responses
   # Existing 8.3 name should return different status than non-existing
   curl -s -o /dev/null -w "%{http_code}" "https://target.com/~1"
   curl -s -o /dev/null -w "%{http_code}" "https://target.com/*~1*/"
   curl -s -o /dev/null -w "%{http_code}" "https://target.com/a*~1*/"
   curl -s -o /dev/null -w "%{http_code}" "https://target.com/z*~1*/"
   ```
2. Use IIS-ShortName-Scanner for automated enumeration:
   ```
   java -jar IIS_shortname_scanner.jar 2 20 https://target.com/
   ```
3. Use shortscan for fast tilde enumeration:
   ```
   shortscan https://target.com/
   ```
4. Manual character-by-character enumeration technique:
   ```
   # The tilde attack works by guessing the first 6 characters of a filename
   # and checking if the server responds differently for valid vs invalid names.
   # Pattern: /~1 tests if any 8.3 name exists
   # Pattern: /a~1 tests if any 8.3 name starting with 'a' exists
   # Pattern: /ab~1 tests if any 8.3 name starting with 'ab' exists
   # Continue until the 6-character short name is discovered

   # Example: discovering "backup" (8.3: BACKUP~1)
   # /B*~1*   -> 404 (different from /Z*~1* -> 400/different error)
   # /BA*~1*  -> 404
   # /BAC*~1* -> 404
   # /BACK*~1* -> 404
   # /BACKU*~1* -> 404
   # /BACKUP~1* -> 404 (confirmed)
   ```
5. After discovering short names, reconstruct full filenames:
   ```
   # Short name: BACKUP~1 with extension .ZIP
   # Fuzz the full name:
   ffuf -w /usr/share/seclists/Discovery/Web-Content/raft-medium-words.txt \
     -u "https://target.com/FUZZ.zip" \
     -fc 404 \
     -mr "backup"
   ```

### Phase 6: Extension Bypass Testing

1. Test if file type restrictions can be bypassed with alternative extensions:
   ```
   # If .php is blocked, try:
   .php3, .php4, .php5, .php7, .phtml, .pht, .phar
   .Php, .PHP, .pHp   # Case variations
   .php.jpg            # Double extension
   .php%00.jpg         # Null byte (legacy)
   .php;.jpg           # Semicolon (IIS)
   .php/.               # Path confusion
   ```
2. Test MIME type vs extension mismatches:
   ```
   # Upload or request with manipulated Content-Type
   curl -s "https://target.com/upload" \
     -F "file=@shell.php;type=image/jpeg"
   ```
3. Test for extension handling differences between web server and application:
   ```
   # Apache may process .php.bak as PHP in some configurations
   # Nginx may pass .php.anything to PHP-FPM with certain configs
   # IIS may execute .asp;.jpg as ASP
   ```

### Phase 7: Log and Temporary File Discovery

1. Test for exposed log files:
   ```
   for file in error.log access.log debug.log app.log \
     logs/error.log logs/access.log logs/app.log \
     log/error.log log/development.log log/production.log \
     tmp/logs/error.log var/log/app.log \
     laravel.log storage/logs/laravel.log; do
     code=$(curl -s -o /dev/null -w "%{http_code}" "https://target.com/${file}")
     if [ "$code" != "404" ] && [ "$code" != "403" ]; then
       echo "[*] ${file} -> $code"
     fi
   done
   ```
2. Test for temporary and cache files:
   ```
   for file in tmp/ temp/ cache/ .cache/ \
     tmp/sessions/ tmp/cache/ \
     var/cache/ storage/framework/cache/; do
     code=$(curl -s -o /dev/null -w "%{http_code}" "https://target.com/${file}")
     if [ "$code" != "404" ] && [ "$code" != "403" ]; then
       echo "[*] ${file} -> $code"
     fi
   done
   ```

### Phase 8: Comprehensive Extension Wordlist Scan

1. Build a comprehensive extension wordlist if not using SecLists:
   ```
   # extensions.txt (one per line):
   php, php3, php4, php5, php7, phtml, pht, phar, phps, inc
   asp, aspx, asmx, ashx, axd, cshtml, vbhtml, ascx, svc, asax
   jsp, jspx, do, action, jsf, faces, xhtml
   cgi, pl, py, rb, erb
   config, conf, cfg, ini, yml, yaml, xml, json
   html, htm, shtml, xhtml
   txt, log, md, rst
   sql, db, sqlite, mdb
   bak, old, orig, save, swp, tmp, temp, backup
   zip, gz, tar, tar.gz, rar, 7z
   ```
2. Run the comprehensive scan:
   ```
   gobuster dir -u https://target.com \
     -w /usr/share/seclists/Discovery/Web-Content/raft-large-files.txt \
     -x php,asp,aspx,jsp,do,txt,xml,json,config,bak,sql,log,zip,gz \
     -t 20 \
     -o comprehensive-extension-scan.txt \
     -k --status-codes-blacklist 404,429
   ```

## Quick Reference

| Extension Category | Extensions                              | Significance                      |
|--------------------|-----------------------------------------|-----------------------------------|
| PHP                | .php, .phtml, .pht, .phps, .inc        | Server-side code, source exposure |
| ASP.NET            | .aspx, .ashx, .asmx, .config, .axd     | .NET technology, config exposure  |
| Java               | .jsp, .do, .action, .jsf               | Java web technology               |
| Config             | .config, .xml, .json, .yml, .ini       | Credentials, internal settings    |
| Data               | .sql, .db, .sqlite, .csv               | Database content exposure         |
| IIS Tilde          | ~1, *~1*/                               | Short filename enumeration        |
| Source disclosure   | .phps, ::$DATA, .inc                   | Source code readable as plaintext |
| Bypass             | .php5, .phtml, .php;.jpg               | Upload/execution filter bypass    |

## Constraints

- Extension fuzzing generates high request volumes; rate limit appropriately
- IIS tilde enumeration is only applicable to IIS servers with 8.3 name generation enabled
- Source code disclosure via ::$DATA only works on IIS/NTFS
- Null byte injection is patched in modern languages and servers
- Some WAFs may block requests with unusual extensions or tilde patterns
- Always verify that discovered files contain actual content (not custom 404 pages)
- Do not download files larger than necessary; check headers first with HEAD requests
- Document the server technology and version to contextualize extension findings
- Extension bypass testing should be correlated with file upload vulnerability testing
