---
name: search-engine-dorking
description: >
  Google Hacking Database (GHDB), advanced Google operators (site:, inurl:,
  intitle:, filetype:, ext:, cache:), Bing/DuckDuckGo dorking, Yandex, finding
  exposed files/admin panels/error messages/login pages, DorkSearch. Use when
  performing search engine reconnaissance or finding exposed information via
  search engines.
---

# Search Engine Dorking

## Purpose

Leverage advanced search engine operators to discover exposed sensitive information,
misconfigured services, leaked documents, login portals, error messages, and other
security-relevant data indexed by search engines. Dorking is a passive reconnaissance
technique that requires no direct interaction with target infrastructure, making it
an ideal early-stage activity for building a comprehensive target profile.

## Prerequisites

- **Tools**: Web browser, curl, googler (CLI), DorkSearch.com, Google Hacking
  Database (GHDB), SearchDiggity, pagodo, Dorkbot
- **Access**: Internet connectivity, search engine access
- **Knowledge**: Search engine operator syntax for Google, Bing, DuckDuckGo, Yandex
- **Scope**: Written authorization covering passive reconnaissance activities

## Core Workflow

### Phase 1 - Google Dork Fundamentals

Master core Google search operators for targeted information retrieval.

```
# Basic operators
site:target.com                          # Limit results to target domain
inurl:admin                              # URL contains "admin"
intitle:"index of"                       # Page title contains exact phrase
filetype:pdf                             # Specific file type
ext:sql                                  # File extension
cache:target.com                         # Google's cached version
intext:"password"                        # Page body contains term
allinurl:admin login                     # All terms appear in URL
allintitle:dashboard login               # All terms appear in title
allintext:username password              # All terms appear in body

# Operator combinations (AND is implicit, OR is explicit)
site:target.com filetype:pdf             # PDFs on target domain
site:target.com inurl:admin              # Admin pages on target
site:target.com -www                     # Subdomains excluding www
site:target.com intitle:"index of"       # Directory listings
"target.com" -site:target.com            # References on other sites

# Wildcard and range operators
site:*.target.com                        # All subdomains
"admin" site:target.com 2024..2026       # Date range
inurl:"id=" site:target.com              # URL parameter patterns
```

### Phase 2 - Sensitive File Discovery

Find exposed documents, configuration files, backups, and data dumps.

```
# Configuration files
site:target.com ext:xml | ext:conf | ext:cfg | ext:ini | ext:env
site:target.com filetype:env "DB_PASSWORD"
site:target.com filetype:yml "password"
site:target.com filetype:json "api_key"
site:target.com filetype:properties "jdbc"
site:target.com ext:bak | ext:old | ext:backup
site:target.com ext:sql "INSERT INTO"
site:target.com ext:log "error" | "exception"

# Database dumps and exports
site:target.com filetype:sql "CREATE TABLE"
site:target.com filetype:csv "email" "password"
site:target.com filetype:xlsx "username"
site:target.com filetype:mdb | filetype:accdb

# Source code and development files
site:target.com ext:php | ext:asp | ext:jsp
site:target.com filetype:git "index"
site:target.com intitle:"index of" ".git"
site:target.com intitle:"index of" ".svn"
site:target.com intitle:"index of" ".env"
site:target.com filetype:swp | filetype:swo        # Vim swap files
site:target.com filetype:bkf | filetype:bkp

# Office documents with metadata
site:target.com filetype:doc | filetype:docx | filetype:xls | filetype:xlsx
site:target.com filetype:ppt | filetype:pptx
site:target.com filetype:pdf "confidential" | "internal" | "restricted"
site:target.com filetype:odt | filetype:ods
```

### Phase 3 - Admin Panels and Login Pages

Discover administrative interfaces, control panels, and authentication endpoints.

```
# Web admin panels
site:target.com inurl:admin | inurl:administrator | inurl:manage
site:target.com inurl:cpanel | inurl:webmail | inurl:portal
site:target.com intitle:"admin" intitle:"login" | intitle:"panel"
site:target.com inurl:wp-admin | inurl:wp-login
site:target.com inurl:phpmyadmin | inurl:adminer
site:target.com intitle:"dashboard" inurl:login
site:target.com inurl:grafana | inurl:kibana | inurl:jenkins

# CMS-specific admin pages
site:target.com inurl:/administrator/             # Joomla
site:target.com inurl:/user/login                 # Drupal
site:target.com inurl:/admin/login                # Django
site:target.com inurl:wp-login.php                # WordPress
site:target.com inurl:/manager/html               # Tomcat

# Remote access and management
site:target.com intitle:"remote desktop" | intitle:"RDP"
site:target.com inurl:vpn | inurl:remote | inurl:sslvpn
site:target.com intitle:"Citrix" | intitle:"VMware Horizon"

# Network device management interfaces
site:target.com intitle:"router" intitle:"login"
site:target.com intitle:"switch" intitle:"management"
site:target.com inurl:cgi-bin intitle:"management"
```

### Phase 4 - Error Messages and Information Disclosure

Find pages leaking technical information through error messages and debug output.

```
# Application errors
site:target.com "fatal error" | "warning:" | "parse error"
site:target.com "mysql_connect" | "mysql_query" | "mysqli"
site:target.com "ORA-" | "Oracle error"                     # Oracle errors
site:target.com "PostgreSQL" "ERROR"                         # PostgreSQL errors
site:target.com "ODBC" "error"                               # ODBC errors
site:target.com "Microsoft OLE DB" "error"                   # MSSQL errors
site:target.com "stack trace" | "traceback"
site:target.com "syntax error" "unexpected"

# Debug and development information
site:target.com "phpinfo()" | intitle:"phpinfo()"
site:target.com intitle:"environment" "DEBUG" "True"
site:target.com "server at" "port" "Apache"
site:target.com "index of" "server-status"
site:target.com intitle:"Apache Status" "Server Version"
site:target.com "X-Powered-By" | "Server:" ext:html

# Framework-specific information disclosure
site:target.com "Django" "DEBUG" "True" "Traceback"
site:target.com "Ruby on Rails" "Application Trace"
site:target.com "Laravel" "Whoops"
site:target.com "ASP.NET" "Server Error"
site:target.com "Spring Boot" "Whitelabel Error Page"

# API documentation exposure
site:target.com inurl:swagger | inurl:api-docs
site:target.com intitle:"Swagger UI"
site:target.com inurl:graphql intitle:"GraphiQL"
site:target.com intitle:"API Documentation" | intitle:"API Reference"
```

### Phase 5 - Credential and Sensitive Data Exposure

Search for exposed credentials, tokens, and sensitive personal data.

```
# Hardcoded credentials in indexed files
site:target.com "password" filetype:txt | filetype:log | filetype:cfg
site:target.com "username" "password" ext:xml
site:target.com "BEGIN RSA PRIVATE KEY" | "BEGIN PRIVATE KEY"
site:target.com "API_KEY" | "api_secret" | "access_token"

# Git and version control exposure
site:target.com "/.git/config"
site:target.com "/.git/HEAD"
site:target.com intitle:"index of" "/.git"
site:target.com "/.svn/entries"
site:target.com "/.hg/" "dirstate"

# Cloud credentials and configurations
site:target.com "AKIA" | "aws_access_key_id"
site:target.com "storage.googleapis.com"
site:target.com "blob.core.windows.net"
site:target.com "s3.amazonaws.com" "target"

# Pastebin and code sharing sites
site:pastebin.com "target.com"
site:gist.github.com "target.com"
site:github.com "target.com" "password" | "secret" | "token"
site:gitlab.com "target.com" "password" | "secret"
site:trello.com "target.com"

# Exposed personal data
site:target.com filetype:csv "email" "phone"
site:target.com filetype:xlsx "SSN" | "social security"
site:target.com "employee" "directory" filetype:pdf | filetype:xlsx
```

### Phase 6 - Bing, DuckDuckGo, and Yandex Dorking

Extend dorking beyond Google to other search engines with unique indexes.

```
# Bing search operators
# Bing supports: site:, inurl:, intitle:, filetype:, instreamset:, feed:
site:target.com filetype:pdf                       # Bing file search
site:target.com instreamset:(url):admin             # Stream set matching
ip:${TARGET_IP}                                     # Bing reverse IP lookup
site:target.com feed:rss | feed:atom                # RSS/Atom feeds
site:target.com prefer:content                      # Content-focused results

# DuckDuckGo operators
# DuckDuckGo supports: site:, intitle:, inurl:, filetype:
site:target.com filetype:env
site:target.com intitle:"index of"
site:target.com -site:www.target.com                # Subdomains only

# Yandex search operators (good for .ru/.su domains, different index)
site:target.com mime:pdf
site:target.com inurl:admin
host:target.com                                      # Yandex host operator
rhost:com.target.*                                   # Reverse host matching
site:target.com lang:en                              # Language filter
site:target.com date:2025*                           # Date filtering

# Shodan search (web interface or CLI)
shodan search "hostname:target.com"
shodan search "ssl.cert.subject.CN:target.com"
shodan search "http.title:target org:target-org"

# Censys search
# certificates: parsed.names: target.com
# hosts: services.http.response.html_title: "target"
```

### Phase 7 - Automated Dorking and Tooling

Use automation tools to scale dorking across many queries.

```bash
# pagodo: automated Google dorking using GHDB
pagodo -d target.com -g /path/to/ghdb-dorks.txt -o pagodo-results.txt

# DorkSearch.com: web-based dork generation
# Navigate to https://dorksearch.com/
# Enter target domain and select dork categories

# Custom automated dorking script
python3 << 'PYEOF'
import urllib.parse
import time

TARGET = "target.com"
dorks = [
    f'site:{TARGET} filetype:env',
    f'site:{TARGET} filetype:sql',
    f'site:{TARGET} filetype:log',
    f'site:{TARGET} intitle:"index of"',
    f'site:{TARGET} inurl:admin',
    f'site:{TARGET} inurl:login',
    f'site:{TARGET} "password" filetype:txt',
    f'site:{TARGET} ext:bak | ext:old',
    f'site:{TARGET} intitle:"phpinfo()"',
    f'site:{TARGET} inurl:wp-admin',
    f'site:{TARGET} inurl:swagger',
    f'site:{TARGET} "fatal error"',
    f'site:{TARGET} filetype:xml "password"',
    f'site:{TARGET} intitle:"dashboard"',
    f'site:{TARGET} "BEGIN RSA PRIVATE KEY"',
]

for dork in dorks:
    url = f"https://www.google.com/search?q={urllib.parse.quote(dork)}"
    print(f"[DORK] {dork}")
    print(f"  URL: {url}")
    print()
PYEOF

# Google Custom Search API (100 free queries/day)
curl -s "https://www.googleapis.com/customsearch/v1?key=${GOOGLE_API_KEY}&cx=${SEARCH_ENGINE_ID}&q=site:${TARGET_DOMAIN}+filetype:env" | \
  jq '.items[] | {title, link, snippet}'

# Compile and deduplicate results
sort -u pagodo-results.txt manual-results.txt > all-dork-findings.txt
wc -l all-dork-findings.txt
```

## Quick Reference

| Operator      | Google | Bing | DuckDuckGo | Yandex | Purpose                   |
|---------------|--------|------|------------|--------|---------------------------|
| `site:`       | Yes    | Yes  | Yes        | Yes    | Restrict to domain        |
| `inurl:`      | Yes    | Yes  | Yes        | Yes    | Match URL content         |
| `intitle:`    | Yes    | Yes  | Yes        | No     | Match page title          |
| `filetype:`   | Yes    | Yes  | Yes        | No     | Match file extension      |
| `ext:`        | Yes    | No   | No         | No     | Match extension (alias)   |
| `cache:`      | Yes    | No   | No         | No     | Cached version            |
| `intext:`     | Yes    | No   | No         | No     | Match body text           |
| `ip:`         | No     | Yes  | No         | No     | Reverse IP lookup         |
| `mime:`       | No     | No   | No         | Yes    | File MIME type            |
| `host:`       | No     | No   | No         | Yes    | Host-specific search      |

| Dork Category        | Example Dork                                    |
|----------------------|-------------------------------------------------|
| Directory listings   | `intitle:"index of" site:target.com`             |
| Login pages          | `inurl:login site:target.com`                    |
| Config files         | `filetype:env site:target.com`                   |
| SQL dumps            | `filetype:sql "CREATE TABLE" site:target.com`    |
| Error messages       | `"fatal error" site:target.com`                  |
| Admin panels         | `inurl:admin intitle:login site:target.com`      |
| API docs             | `inurl:swagger site:target.com`                  |
| Credentials          | `"password" filetype:txt site:target.com`        |

## Constraints

- Respect search engine rate limits; use delays between automated queries
- Google may temporarily block your IP for excessive automated queries
- Use a VPN or rotating proxies for large-scale automated dorking
- Never access discovered sensitive files without proper authorization
- Report exposed credentials and sensitive data through the appropriate channel
- Cache or screenshot findings as search engine results change frequently
- Some results may be false positives; verify findings before reporting
- Do not use dorking results to access systems outside the engagement scope
- Comply with search engine terms of service when using automation tools
