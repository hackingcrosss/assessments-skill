---
name: owasp-wstg-methodology
description: >
  OWASP Web Security Testing Guide overview, all 12 testing categories
  (Information Gathering through API Testing), 94+ test cases, WSTG-ID
  reference system, mapping tests to tools. Use when following OWASP WSTG
  methodology for web application security testing.
---

# OWASP Web Security Testing Guide (WSTG) Methodology

## Purpose

Provide a comprehensive testing framework based on the OWASP Web Security
Testing Guide v4.2. This skill covers all 12 testing categories, the WSTG-ID
numbering system, practical tool mappings, and structured test case checklists
for thorough web application assessments.

## Prerequisites

- Target web application URL(s) and authorized scope
- Written authorization for testing
- Burp Suite Professional or OWASP ZAP configured as intercepting proxy
- Browser with proxy configured (Firefox recommended)
- Command-line tools: curl, httpie, nikto, nuclei, sqlmap, ffuf, wfuzz
- Familiarity with HTTP protocol, HTML, JavaScript basics

## Core Workflow

### Phase 1 -- Information Gathering (WSTG-INFO)

Collect publicly available information and fingerprint the application.

| Test ID       | Test Name                              | Key Tools                    |
|---------------|----------------------------------------|------------------------------|
| WSTG-INFO-01  | Conduct Search Engine Recon            | Google dorks, Shodan         |
| WSTG-INFO-02  | Fingerprint Web Server                 | Nmap, whatweb, Wappalyzer    |
| WSTG-INFO-03  | Review Webserver Metafiles             | curl, wget (robots.txt etc.) |
| WSTG-INFO-04  | Enumerate Applications on Webserver    | Nmap, virtual host discovery |
| WSTG-INFO-05  | Review Webpage Content                 | Manual, grep, Burp spider    |
| WSTG-INFO-06  | Identify Application Entry Points      | Burp Suite, ZAP spider       |
| WSTG-INFO-07  | Map Execution Paths                    | Burp Suite sitemap           |
| WSTG-INFO-08  | Fingerprint Web Application Framework  | Wappalyzer, whatweb          |
| WSTG-INFO-09  | Fingerprint Web Application            | Custom headers, error pages  |
| WSTG-INFO-10  | Map Application Architecture           | Traceroute, CDN detection    |

```bash
# Search engine reconnaissance
# Google: site:target.com filetype:pdf
# Google: site:target.com inurl:admin

# Web server fingerprinting
whatweb https://target.com
nmap -sV -p 80,443 --script http-headers target.com

# Metafile review
curl -s https://target.com/robots.txt
curl -s https://target.com/sitemap.xml
curl -s https://target.com/.well-known/security.txt

# Application enumeration
ffuf -w /usr/share/seclists/Discovery/Web-Content/common.txt \
     -u https://target.com/FUZZ -mc 200,301,302,403
```

### Phase 2 -- Configuration and Deployment Management (WSTG-CONF)

Test the infrastructure and deployment configuration.

| Test ID       | Test Name                              | Key Tools                    |
|---------------|----------------------------------------|------------------------------|
| WSTG-CONF-01  | Test Network Infrastructure Config     | Nmap, Nessus                 |
| WSTG-CONF-02  | Test Application Platform Config       | Nikto, manual review         |
| WSTG-CONF-03  | Test File Extension Handling           | curl, Burp Intruder          |
| WSTG-CONF-04  | Review Old Backup and Unreferenced Files| ffuf, gobuster              |
| WSTG-CONF-05  | Enumerate Infrastructure Interfaces    | Nmap, directory brute-force  |
| WSTG-CONF-06  | Test HTTP Methods                      | curl, Nmap http-methods      |
| WSTG-CONF-07  | Test HTTP Strict Transport Security    | curl, SSL Labs               |
| WSTG-CONF-08  | Test RIA Cross Domain Policy           | curl (crossdomain.xml)       |
| WSTG-CONF-09  | Test File Permission                   | Manual review                |
| WSTG-CONF-10  | Test for Subdomain Takeover            | subjack, can-i-take-over-xyz |
| WSTG-CONF-11  | Test Cloud Storage                     | S3Scanner, GCPBucketBrute    |

```bash
# HTTP methods testing
nmap --script http-methods -p 80,443 target.com
curl -X OPTIONS https://target.com -i

# Security headers check
curl -sI https://target.com | grep -iE "strict-transport|content-security|x-frame|x-content"

# Backup file discovery
ffuf -w /usr/share/seclists/Discovery/Web-Content/raft-medium-files.txt \
     -u https://target.com/FUZZ -e .bak,.old,.swp,.tmp -mc 200
```

### Phase 3 -- Identity Management (WSTG-IDNT)

Test user identity management controls.

| Test ID       | Test Name                              | Key Tools                    |
|---------------|----------------------------------------|------------------------------|
| WSTG-IDNT-01  | Test Role Definitions                  | Manual review                |
| WSTG-IDNT-02  | Test User Registration Process         | Burp Suite, manual           |
| WSTG-IDNT-03  | Test Account Provisioning Process      | Manual review                |
| WSTG-IDNT-04  | Test for Account Enumeration           | Burp Intruder, ffuf          |
| WSTG-IDNT-05  | Test for Weak Username Policy          | Manual review                |

```bash
# Account enumeration via registration
curl -X POST https://target.com/register \
     -d "username=admin&password=test123&email=test@test.com" -v

# Account enumeration via login error messages
ffuf -w /usr/share/seclists/Usernames/top-usernames-shortlist.txt \
     -u https://target.com/login -X POST \
     -d "username=FUZZ&password=invalid" -mr "invalid password"
```

### Phase 4 -- Authentication (WSTG-ATHN)

Test authentication mechanisms for bypasses and weaknesses.

| Test ID       | Test Name                              | Key Tools                    |
|---------------|----------------------------------------|------------------------------|
| WSTG-ATHN-01  | Test for Credentials Over Encrypted Channel | Burp Suite, Wireshark  |
| WSTG-ATHN-02  | Test for Default Credentials           | Manual, SecLists             |
| WSTG-ATHN-03  | Test for Weak Lock Out Mechanism       | Burp Intruder                |
| WSTG-ATHN-04  | Test for Bypassing Authentication      | Burp Suite, manual           |
| WSTG-ATHN-05  | Test for Vulnerable Remember Password  | Burp Suite, manual           |
| WSTG-ATHN-06  | Test for Browser Cache Weaknesses      | Browser dev tools            |
| WSTG-ATHN-07  | Test for Weak Password Policy          | Manual review                |
| WSTG-ATHN-08  | Test for Weak Security Questions       | Manual review                |
| WSTG-ATHN-09  | Test for Weak Password Change/Reset    | Burp Suite, manual           |
| WSTG-ATHN-10  | Test for Weaker Auth in Alt Channel    | Manual review                |

```bash
# Default credentials testing
hydra -L /usr/share/seclists/Passwords/Default-Credentials/ftp-betterdefaultpasslist.txt \
      -P /usr/share/seclists/Passwords/Default-Credentials/ftp-betterdefaultpasslist.txt \
      target.com http-post-form "/login:user=^USER^&pass=^PASS^:F=incorrect"
```

### Phase 5 -- Authorization (WSTG-ATHZ)

Test access control and authorization enforcement.

| Test ID       | Test Name                              | Key Tools                    |
|---------------|----------------------------------------|------------------------------|
| WSTG-ATHZ-01  | Test Directory Traversal               | Burp Suite, dotdotpwn        |
| WSTG-ATHZ-02  | Test for Bypassing Authorization Schema| Burp Authorize plugin        |
| WSTG-ATHZ-03  | Test for Privilege Escalation          | Manual, Burp                 |
| WSTG-ATHZ-04  | Test for IDOR                          | Burp Suite, manual           |

### Phase 6 -- Session Management (WSTG-SESS)

Test session handling for weaknesses.

| Test ID       | Test Name                              | Key Tools                    |
|---------------|----------------------------------------|------------------------------|
| WSTG-SESS-01  | Test for Session Management Schema     | Burp Suite                   |
| WSTG-SESS-02  | Test for Cookie Attributes             | Browser dev tools, Burp      |
| WSTG-SESS-03  | Test for Session Fixation              | Burp Suite, manual           |
| WSTG-SESS-04  | Test for Exposed Session Variables     | Burp Suite                   |
| WSTG-SESS-05  | Test for CSRF                          | Burp Suite, manual           |
| WSTG-SESS-06  | Test for Logout Functionality          | Burp Suite, manual           |
| WSTG-SESS-07  | Test Session Timeout                   | Burp Suite, manual           |
| WSTG-SESS-08  | Test for Session Puzzling              | Burp Suite                   |
| WSTG-SESS-09  | Test for Session Hijacking             | Wireshark, Burp              |

### Phase 7 -- Input Validation (WSTG-INPV)

Test all input handling for injection and validation flaws.

| Test ID       | Test Name                              | Key Tools                    |
|---------------|----------------------------------------|------------------------------|
| WSTG-INPV-01  | Test for Reflected XSS                 | Burp Suite, XSStrike         |
| WSTG-INPV-02  | Test for Stored XSS                    | Burp Suite, manual           |
| WSTG-INPV-03  | Test for HTTP Verb Tampering           | curl, Burp                   |
| WSTG-INPV-04  | Test for HTTP Parameter Pollution      | Manual, Burp                 |
| WSTG-INPV-05  | Test for SQL Injection                 | SQLMap, Burp                 |
| WSTG-INPV-06  | Test for LDAP Injection                | Manual, Burp                 |
| WSTG-INPV-07  | Test for XML Injection                 | Burp Suite, manual           |
| WSTG-INPV-08  | Test for SSI Injection                 | Manual, Burp                 |
| WSTG-INPV-09  | Test for XPath Injection               | Manual, Burp                 |
| WSTG-INPV-10  | Test for IMAP/SMTP Injection           | Manual                       |
| WSTG-INPV-11  | Test for Code Injection                | Manual, Burp                 |
| WSTG-INPV-12  | Test for Command Injection             | Commix, manual               |
| WSTG-INPV-13  | Test for Format String Injection       | Manual                       |
| WSTG-INPV-14  | Test for Incubated Vulnerabilities     | Manual, time-delayed tests   |
| WSTG-INPV-15  | Test for HTTP Splitting/Smuggling      | Smuggler, Burp               |
| WSTG-INPV-16  | Test for HTTP Incoming Requests        | Burp Collaborator            |
| WSTG-INPV-17  | Test for Host Header Injection         | Burp Suite, manual           |
| WSTG-INPV-18  | Test for SSTI                          | tplmap, manual               |
| WSTG-INPV-19  | Test for SSRF                          | Burp Collaborator, manual    |

### Phase 8 -- Error Handling (WSTG-ERRH)

Test error handling for information disclosure.

| Test ID       | Test Name                              | Key Tools                    |
|---------------|----------------------------------------|------------------------------|
| WSTG-ERRH-01  | Test for Improper Error Handling       | Manual, Burp                 |
| WSTG-ERRH-02  | Test for Stack Traces                  | Manual, forced errors        |

### Phase 9 -- Cryptography (WSTG-CRYP)

Test cryptographic implementations.

| Test ID       | Test Name                              | Key Tools                    |
|---------------|----------------------------------------|------------------------------|
| WSTG-CRYP-01  | Test for Weak Transport Layer Security | testssl.sh, sslyze           |
| WSTG-CRYP-02  | Test for Padding Oracle                | PadBuster, manual            |
| WSTG-CRYP-03  | Test for Sensitive Info in Unencrypted Channel | Wireshark, Burp     |
| WSTG-CRYP-04  | Test for Weak Encryption               | Manual review                |

```bash
# TLS configuration testing
testssl.sh https://target.com
sslyze --regular target.com
```

### Phase 10 -- Business Logic (WSTG-BUSL)

Test for business logic flaws.

| Test ID       | Test Name                              | Key Tools                    |
|---------------|----------------------------------------|------------------------------|
| WSTG-BUSL-01  | Test Business Logic Data Validation    | Burp Suite, manual           |
| WSTG-BUSL-02  | Test Ability to Forge Requests         | Burp Suite                   |
| WSTG-BUSL-03  | Test Integrity Checks                  | Burp Suite                   |
| WSTG-BUSL-04  | Test for Process Timing                | Burp Suite, Turbo Intruder   |
| WSTG-BUSL-05  | Test Number of Times Function Used     | Burp Suite                   |
| WSTG-BUSL-06  | Test for Circumvention of Workflows    | Manual, Burp                 |
| WSTG-BUSL-07  | Test Defenses Against App Misuse       | Manual                       |
| WSTG-BUSL-08  | Test Upload of Unexpected File Types   | Burp Suite, manual           |
| WSTG-BUSL-09  | Test Upload of Malicious Files         | Burp Suite, manual           |

### Phase 11 -- Client-Side Testing (WSTG-CLNT)

Test client-side code and controls.

| Test ID       | Test Name                              | Key Tools                    |
|---------------|----------------------------------------|------------------------------|
| WSTG-CLNT-01  | Test for DOM-Based XSS                 | Browser dev tools, DOM Invader|
| WSTG-CLNT-02  | Test for JavaScript Execution          | Manual, Burp                 |
| WSTG-CLNT-03  | Test for HTML Injection                | Manual, Burp                 |
| WSTG-CLNT-04  | Test for Client-Side URL Redirect      | Manual, Burp                 |
| WSTG-CLNT-05  | Test for CSS Injection                 | Manual                       |
| WSTG-CLNT-06  | Test for Client-Side Resource Manipulation | Manual, Burp            |
| WSTG-CLNT-07  | Test for CORS                          | curl, Burp                   |
| WSTG-CLNT-08  | Test for Cross-Site Flashing           | Manual                       |
| WSTG-CLNT-09  | Test for Clickjacking                  | Manual, Burp                 |
| WSTG-CLNT-10  | Test for WebSockets                    | Burp Suite, wscat            |
| WSTG-CLNT-11  | Test for Web Messaging                 | Browser dev tools            |
| WSTG-CLNT-12  | Test for Browser Storage               | Browser dev tools            |
| WSTG-CLNT-13  | Test for Cross-Site Script Inclusion   | Manual, Burp                 |

### Phase 12 -- API Testing (WSTG-APIT)

Test API-specific security concerns.

| Test ID       | Test Name                              | Key Tools                    |
|---------------|----------------------------------------|------------------------------|
| WSTG-APIT-01  | Test GraphQL                           | GraphQL Voyager, InQL        |
| WSTG-APIT-02  | Test REST API                          | Postman, Burp                |
| WSTG-APIT-03  | Test SOAP API                          | SoapUI, Burp                 |

## Quick Reference

| Category               | WSTG Prefix | Test Count | Primary Tools               |
|------------------------|-------------|------------|-----------------------------|
| Information Gathering  | WSTG-INFO   | 10         | Nmap, whatweb, ffuf          |
| Configuration          | WSTG-CONF   | 11         | Nikto, curl, S3Scanner      |
| Identity Management    | WSTG-IDNT   | 5          | Burp Suite, ffuf             |
| Authentication         | WSTG-ATHN   | 10         | Hydra, Burp Suite            |
| Authorization          | WSTG-ATHZ   | 4          | Burp Authorize               |
| Session Management     | WSTG-SESS   | 9          | Burp Suite                   |
| Input Validation       | WSTG-INPV   | 19         | SQLMap, XSStrike, Commix    |
| Error Handling         | WSTG-ERRH   | 2          | Manual, Burp                 |
| Cryptography           | WSTG-CRYP   | 4          | testssl.sh, sslyze           |
| Business Logic         | WSTG-BUSL   | 9          | Burp Suite, manual           |
| Client-Side            | WSTG-CLNT   | 13         | Browser dev tools, Burp      |
| API Testing            | WSTG-APIT   | 3          | Postman, InQL, SoapUI        |

## Constraints

- Always test with written authorization
- Follow the WSTG-ID system for consistent finding references
- Test each category systematically; do not skip categories
- Document negative results (tests performed with no findings)
- Use the latest WSTG version (v4.2 at time of writing)
- Automated tools supplement but do not replace manual testing
- Map every finding to the relevant WSTG-ID in reports
