---
name: backup-file-discovery
description: >
  Discover backup files, old versions, database dumps, configuration backups, IDE artifacts,
  and temporary files left on web servers that may expose source code or sensitive data.
  Use when searching for backup files, old files, or configuration backups.
---

# Backup File Discovery

## Purpose

Identify backup files, old versions, database dumps, configuration copies, editor swap files,
and IDE artifacts inadvertently left accessible on web servers. These files frequently contain
source code, database credentials, API keys, internal paths, and configuration details that
are not meant to be publicly accessible. Backup files bypass application-layer protections
because they are served as static content, often without authentication or access controls.

## Prerequisites

- Target URLs and web root paths identified from prior reconnaissance
- Known filenames and directory structure from content discovery phase
- Brute-forcing tools installed: ffuf, gobuster, feroxbuster, dirsearch
- Wordlists with backup file extensions prepared
- Proxy configured for manual verification of discovered files
- Understanding of server technology (Apache, Nginx, IIS) for platform-specific patterns

## Core Workflow

### Phase 1: Extension-Based Backup Discovery

1. For each known file, test common backup extensions:
   ```
   # Given a known file like /config.php, test these variations:
   KNOWN_FILE="config.php"
   BASE_URL="https://target.com"

   for ext in .bak .old .orig .save .swp .swo .tmp .temp \
     .backup .copy .1 .2 ~ .dist .sample .example \
     .prev .previous .deprecated .disabled .removed; do
     code=$(curl -s -o /dev/null -w "%{http_code}" "${BASE_URL}/${KNOWN_FILE}${ext}")
     if [ "$code" != "404" ] && [ "$code" != "403" ]; then
       echo "[*] ${KNOWN_FILE}${ext} -> $code"
     fi
   done
   ```
2. Test with extension prepended and appended:
   ```
   # index.php.bak (extension appended)
   # index.bak.php (extension prepended - less common)
   # index.php~ (tilde appended)
   # .index.php (dot prepended - hidden file)
   # #index.php# (Emacs auto-save)
   # index.php.swp (Vim swap)
   # .index.php.swp (Vim swap with dot prefix)

   for pattern in "${KNOWN_FILE}.bak" "${KNOWN_FILE}.old" "${KNOWN_FILE}~" \
     ".${KNOWN_FILE}" "#${KNOWN_FILE}#" "${KNOWN_FILE}.swp" ".${KNOWN_FILE}.swp" \
     "${KNOWN_FILE}.orig" "${KNOWN_FILE}.save" "${KNOWN_FILE}.tmp"; do
     code=$(curl -s -o /dev/null -w "%{http_code}" "${BASE_URL}/${pattern}")
     if [ "$code" != "404" ] && [ "$code" != "403" ]; then
       echo "[*] ${pattern} -> $code"
     fi
   done
   ```
3. Automate across all known files with ffuf:
   ```
   # Create a list of known filenames from prior discovery
   # known-files.txt: config.php, index.php, login.php, etc.

   ffuf -w known-files.txt:FILE \
     -w backup-extensions.txt:EXT \
     -u "https://target.com/FILEEXT" \
     -fc 404,403 \
     -o backup-extension-results.json
   ```

### Phase 2: Database Dump Discovery

1. Test for database dump files at common locations:
   ```
   for file in database.sql db.sql dump.sql backup.sql data.sql \
     mysql.sql site.sql app.sql export.sql schema.sql \
     database.sql.gz db.sql.gz dump.sql.gz backup.sql.gz \
     database.sql.bz2 dump.sql.bz2 \
     database.sql.zip db.zip dump.zip backup.zip \
     db.sqlite db.sqlite3 database.db app.db data.db; do
     code=$(curl -s -o /dev/null -w "%{http_code}" "https://target.com/${file}")
     if [ "$code" != "404" ] && [ "$code" != "403" ]; then
       echo "[*] ${file} -> $code"
     fi
   done
   ```
2. Test database dumps in common subdirectories:
   ```
   for dir in backup backups db database dump dumps data sql export; do
     for file in dump.sql backup.sql database.sql export.sql; do
       code=$(curl -s -o /dev/null -w "%{http_code}" "https://target.com/${dir}/${file}")
       if [ "$code" != "404" ] && [ "$code" != "403" ]; then
         echo "[*] /${dir}/${file} -> $code"
       fi
     done
   done
   ```
3. Test for timestamped database dumps:
   ```
   # Common timestamp patterns
   YEAR=$(date +%Y)
   PREV_YEAR=$((YEAR - 1))
   for y in $YEAR $PREV_YEAR; do
     for m in 01 02 03 04 05 06 07 08 09 10 11 12; do
       code=$(curl -s -o /dev/null -w "%{http_code}" \
         "https://target.com/backup-${y}${m}01.sql")
       if [ "$code" != "404" ] && [ "$code" != "403" ]; then
         echo "[*] backup-${y}${m}01.sql -> $code"
       fi
     done
   done
   ```

### Phase 3: Configuration File Backups

1. Test for backed-up configuration files:
   ```
   for file in web.config.bak web.config.old web.config.orig web.config~ \
     .htaccess.bak .htaccess.old .htaccess.orig .htaccess~ \
     .env.bak .env.old .env.backup .env.local .env.dev .env.prod .env.staging \
     .env.example .env.sample \
     config.php.bak config.ini.bak settings.php.bak \
     wp-config.php.bak wp-config.php.old wp-config.php.save \
     configuration.php.bak local.xml.bak \
     appsettings.json.bak application.properties.bak \
     application.yml.bak config.yml.bak; do
     code=$(curl -s -o /dev/null -w "%{http_code}" "https://target.com/${file}")
     if [ "$code" != "404" ] && [ "$code" != "403" ]; then
       echo "[*] ${file} -> $code"
     fi
   done
   ```
2. Test for version control configuration exposure:
   ```
   for file in .env .env.local .env.production .env.development \
     config/database.yml config/secrets.yml config/credentials.yml.enc \
     config/master.key config/application.yml \
     .aws/credentials .docker/config.json \
     composer.json package.json Gemfile requirements.txt; do
     code=$(curl -s -o /dev/null -w "%{http_code}" "https://target.com/${file}")
     if [ "$code" != "404" ] && [ "$code" != "403" ]; then
       echo "[*] ${file} -> $code"
     fi
   done
   ```

### Phase 4: Version Control Artifacts

1. Test for exposed version control directories:
   ```
   for path in .git/HEAD .git/config .git/index \
     .svn/entries .svn/wc.db \
     .hg/store/00manifest.i .hg/requires \
     .bzr/README CVS/Root CVS/Entries; do
     code=$(curl -s -o /dev/null -w "%{http_code}" "https://target.com/${path}")
     if [ "$code" != "404" ] && [ "$code" != "403" ]; then
       echo "[*] ${path} -> $code"
     fi
   done
   ```
2. If .git is exposed, attempt to download the repository:
   ```
   # Use git-dumper or manually fetch objects
   git-dumper https://target.com/.git/ ./git-dump/
   ```
3. If .svn is exposed:
   ```
   svn-extractor https://target.com/.svn/ ./svn-dump/
   ```

### Phase 5: IDE and Editor Artifacts

1. Test for IDE project files:
   ```
   for path in .idea/workspace.xml .idea/modules.xml .idea/misc.xml \
     .vscode/settings.json .vscode/launch.json .vscode/tasks.json \
     .project .classpath .settings/org.eclipse.core.resources.prefs \
     nbproject/project.xml nbproject/project.properties \
     .sublime-project .sublime-workspace \
     *.code-workspace; do
     code=$(curl -s -o /dev/null -w "%{http_code}" "https://target.com/${path}")
     if [ "$code" != "404" ] && [ "$code" != "403" ]; then
       echo "[*] ${path} -> $code"
     fi
   done
   ```
2. Test for editor temporary and swap files:
   ```
   # Vim creates .filename.swp, .filename.swo, .filename.swn
   # Emacs creates #filename# and filename~
   # TextMate creates .filename.tm_properties

   # Test against known files
   for known in index.php config.php login.php app.py settings.py; do
     for pattern in ".${known}.swp" ".${known}.swo" "#${known}#" "${known}~"; do
       code=$(curl -s -o /dev/null -w "%{http_code}" "https://target.com/${pattern}")
       if [ "$code" != "404" ] && [ "$code" != "403" ]; then
         echo "[*] ${pattern} -> $code"
       fi
     done
   done
   ```

### Phase 5b: ffuf Backup Extension Scanning

Use ffuf for high-speed backup file discovery with multiple extensions:

```
# ffuf with backup extensions against known filenames
ffuf -u "https://target.com/FUZZ" \
  -w /usr/share/seclists/Discovery/Web-Content/raft-medium-files.txt \
  -e .bak,.old,.swp,.save,.orig,.~,.bkp,.tmp,.backup,.copy,.dist \
  -fc 404,403 \
  -o ffuf-backup-results.json

# ffuf with specific known filenames and backup suffixes
ffuf -w known-files.txt:FILE -w backup-extensions.txt:EXT \
  -u "https://target.com/FILEEXT" \
  -fc 404,403 \
  -o ffuf-combined-backup.json

# Nuclei backup file detection templates
nuclei -u https://target.com -t http/exposures/backups/ -o nuclei-backup-results.txt

# Nuclei config backup detection
nuclei -u https://target.com -tags backup,exposure -o nuclei-backup-tags.txt
```

### Phase 6: Archive File Discovery

1. Test for compressed archive files:
   ```
   DOMAIN="target"
   for file in ${DOMAIN}.zip ${DOMAIN}.tar.gz ${DOMAIN}.tar.bz2 ${DOMAIN}.rar \
     ${DOMAIN}.7z www.zip www.tar.gz html.zip html.tar.gz \
     site.zip site.tar.gz web.zip web.tar.gz \
     backup.zip backup.tar.gz backup.rar \
     source.zip source.tar.gz src.zip src.tar.gz \
     public_html.zip public_html.tar.gz \
     httpdocs.zip httpdocs.tar.gz \
     htdocs.zip htdocs.tar.gz; do
     code=$(curl -s -o /dev/null -w "%{http_code}" "https://target.com/${file}")
     if [ "$code" != "404" ] && [ "$code" != "403" ]; then
       echo "[*] ${file} -> $code"
     fi
   done
   ```
2. Use ffuf with archive-focused wordlist:
   ```
   ffuf -w /usr/share/seclists/Discovery/Web-Content/raft-medium-files.txt \
     -u "https://target.com/FUZZ" \
     -fc 404,403 \
     -e .zip,.tar.gz,.tar.bz2,.rar,.7z,.bak,.sql,.gz \
     -o archive-discovery-results.json
   ```
3. Test for archives in backup directories:
   ```
   for dir in backup backups old archive archives dump dumps; do
     code=$(curl -s -o /dev/null -w "%{http_code}" "https://target.com/${dir}/")
     if [ "$code" != "404" ] && [ "$code" != "403" ]; then
       echo "[*] /${dir}/ -> $code (directory exists)"
     fi
   done
   ```

### Phase 7: Comprehensive Automated Scanning

1. Use feroxbuster with backup-specific extensions:
   ```
   feroxbuster -u https://target.com \
     -w /usr/share/seclists/Discovery/Web-Content/raft-medium-files.txt \
     -e bak,old,orig,save,swp,tmp,backup,sql,zip,gz,tar,tar.gz \
     -t 20 \
     --filter-status 404 \
     -o feroxbuster-backup-results.txt \
     -k
   ```
2. Use gobuster for targeted backup scanning:
   ```
   gobuster dir -u https://target.com \
     -w /usr/share/seclists/Discovery/Web-Content/common.txt \
     -x bak,old,orig,save,tmp,swp,sql,zip,gz,tar.gz,config,conf \
     -t 20 \
     -o gobuster-backup-results.txt \
     -k \
     --status-codes-blacklist 404,429
   ```
3. Use dirsearch with backup extensions:
   ```
   dirsearch -u https://target.com \
     -e bak,old,orig,save,tmp,sql,zip,gz,tar.gz \
     -w /usr/share/seclists/Discovery/Web-Content/common.txt \
     --exclude-status 404,429 \
     -o dirsearch-backup-results.txt
   ```

### Phase 8: Validation and Content Analysis

1. For each discovered backup file, verify it contains meaningful content:
   ```
   # Download and inspect the first bytes
   curl -s -r 0-512 https://target.com/discovered-backup.bak | xxd | head -20
   ```
2. Check file signatures (magic bytes) to confirm file type:
   ```
   # ZIP: PK (50 4B 03 04)
   # GZIP: 1f 8b
   # SQL: starts with -- or CREATE/INSERT
   # PHP source: starts with <?php
   ```
3. Verify the backup is not a false positive (empty file, error page, etc.).
4. For configuration backups, search for credentials:
   ```
   # Download and search for sensitive strings
   curl -s https://target.com/config.php.bak | \
     grep -iE "password|passwd|secret|key|token|credential|api_key|db_"
   ```
5. Catalog all discovered files with their type, size, and potential sensitivity.

## Quick Reference

## Recommended Tools

| Tool | Purpose | Install |
|------|---------|---------|
| ffuf | High-speed file fuzzing with extension support | `apt install ffuf` |
| feroxbuster | Recursive directory/file discovery | `apt install feroxbuster` |
| gobuster | Directory/file brute-forcing | `apt install gobuster` |
| dirsearch | Web path scanner | `pip install dirsearch` |
| nuclei | Template-based backup file detection | `go install github.com/projectdiscovery/nuclei/v3/cmd/nuclei@latest` |

See `/skills/00-tools-reference/SKILL.md` for the full tool index.

| Category         | Extensions/Patterns                                  | Risk Level |
|------------------|------------------------------------------------------|------------|
| Editor backups   | .bak, .old, .orig, ~, .save                         | High       |
| Vim swap files   | .swp, .swo, .swn (dot-prefixed)                     | High       |
| Emacs auto-save  | #filename#                                           | High       |
| Database dumps   | .sql, .dump, .sqlite, .db                            | Critical   |
| Archives         | .zip, .tar.gz, .rar, .7z                            | Critical   |
| Config backups   | .env.bak, web.config.bak, .htaccess.bak             | Critical   |
| VCS artifacts    | .git/, .svn/, .hg/                                  | Critical   |
| IDE files        | .idea/, .vscode/, .project                           | Medium     |
| Temp files       | .tmp, .temp, .log                                    | Medium     |

## Constraints

- Do not download large archive files without authorization; note their existence and size
- Rate limit all brute-forcing to avoid triggering WAF or DoS conditions
- Some backup files may contain personally identifiable information; handle appropriately
- Discovered credentials must be reported immediately per rules of engagement
- Never access or download files that are clearly outside the engagement scope
- Timestamped backup testing can generate high request volumes; use targeted date ranges
- False positives are common; always verify content before reporting
- Document the exact URL, response code, file size, and content type for each finding
- Some servers return 200 with custom 404 pages; verify response body is not an error page
