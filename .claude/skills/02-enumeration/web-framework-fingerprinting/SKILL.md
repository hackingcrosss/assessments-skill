---
name: web-framework-fingerprinting
description: >
  Identify web application frameworks and technology stacks through HTTP headers, cookies,
  error pages, URL patterns, and automated scanning with Wappalyzer and WhatWeb.
  Use when fingerprinting web application frameworks or identifying technology stacks.
---

# Web Framework Fingerprinting

## Purpose

Accurately identify the web application framework, programming language, web server, and
supporting technology stack powering a target application. Framework identification enables
targeted vulnerability research, default credential testing, known CVE exploitation, and
framework-specific attack techniques. Each framework has characteristic behaviors, default
configurations, known weaknesses, and specific enumeration paths that become available
once the technology is identified.

## Prerequisites

- Target web application URL accessible
- Tools installed: WhatWeb, Wappalyzer (browser extension or CLI), Nmap, curl
- Proxy configured (Burp Suite) for header and response analysis
- Access to CVE databases for identified framework versions
- Browser with developer tools for client-side technology analysis

## Core Workflow

### Phase 1: HTTP Header Analysis

1. Collect response headers from the target:
   ```
   curl -s -I https://target.com/
   curl -s -I https://target.com/nonexistent-page-404
   curl -s -I https://target.com/api/v1/
   ```
2. Analyze key headers for framework indicators:
   ```
   # Server header
   Server: Apache/2.4.41 (Ubuntu)
   Server: nginx/1.18.0
   Server: Microsoft-IIS/10.0

   # X-Powered-By header
   X-Powered-By: PHP/7.4.3
   X-Powered-By: Express
   X-Powered-By: ASP.NET
   X-Powered-By: Next.js
   X-Powered-By: Servlet/3.1

   # Framework-specific headers
   X-AspNet-Version: 4.0.30319
   X-AspNetMvc-Version: 5.2
   X-Django-Debug: true
   X-Generator: Drupal 9
   X-Drupal-Cache: HIT
   X-Drupal-Dynamic-Cache: MISS
   X-Powered-CMS: WordPress
   X-Redirect-By: WordPress
   X-Craft-Powered-By: Craft CMS
   ```
3. Note the absence of headers too; header suppression may indicate security-conscious configuration.

### Phase 2: Cookie-Based Fingerprinting

1. Analyze session cookie names for framework identification:
   ```
   curl -s -c - https://target.com/ | grep -v "^#"
   ```
2. Map cookie names to frameworks:
   ```
   # PHP:        PHPSESSID
   # Java:       JSESSIONID
   # ASP.NET:    ASP.NET_SessionId, .AspNetCore.Cookies
   # Express:    connect.sid
   # Django:     sessionid, csrftoken
   # Rails:      _appname_session
   # Flask:      session (Base64 signed)
   # Laravel:    laravel_session, XSRF-TOKEN
   # Spring:     JSESSIONID (or custom)
   # ColdFusion: CFID, CFTOKEN
   # Play:       PLAY_SESSION
   # Tomcat:     JSESSIONID
   ```
3. Analyze CSRF token cookie names:
   ```
   # Django:     csrftoken
   # Laravel:    XSRF-TOKEN
   # Rails:      authenticity_token (form field, not cookie)
   # ASP.NET:    __RequestVerificationToken (form field)
   # Spring:     XSRF-TOKEN or _csrf
   ```
4. Check cookie structure and encoding:
   ```
   # Flask sessions are base64-encoded JSON with a signature
   # Laravel sessions are encrypted and base64-encoded
   # JWT tokens have three dot-separated segments
   ```

### Phase 3: Error Page Analysis

1. Trigger error pages and analyze their content:
   ```
   # 404 Not Found
   curl -s https://target.com/nonexistent-page-xyz123

   # 500 Internal Server Error (type mismatch)
   curl -s "https://target.com/api/v1/users/not-a-number"

   # Method Not Allowed
   curl -s -X DELETE https://target.com/

   # 400 Bad Request
   curl -s https://target.com/ -H "Content-Type: invalid"
   ```
2. Identify framework-specific error page patterns:
   ```
   # Django: yellow debug page with "Django Version", traceback
   # Rails: "Action Controller: Exception Caught" or "Routing Error"
   # Laravel: "Whoops!" with Ignition debug page
   # Spring Boot: "Whitelabel Error Page" with timestamp and trace
   # Express: "Cannot GET /path" or custom error middleware
   # ASP.NET: "Server Error in '/' Application" with yellow header
   # Flask: "Internal Server Error" with Werkzeug debugger
   # Next.js: "404 | This page could not be found" or custom error
   # Tomcat: "HTTP Status 404 – Not Found" with Apache Tomcat version
   # ColdFusion: detailed error with "coldfusion" references
   ```
3. Check if debug mode is enabled (exposes more information):
   ```
   # Django debug mode shows full settings, SQL queries, template paths
   # Laravel debug shows environment variables, config values
   # Spring Boot actuator endpoints may be exposed
   # Flask Werkzeug debugger may allow code execution
   ```

### Phase 4: URL Pattern Analysis

1. Analyze URL routing patterns:
   ```
   # Django/Python:  /app/model/pk/   (e.g., /blog/post/42/)
   # Rails:          /controller/action/id  (e.g., /posts/show/42)
   # Laravel:        /resource/id     (e.g., /posts/42)
   # Spring MVC:     /controller/action (e.g., /users/list.do)
   # Struts:         *.do, *.action   (e.g., /login.action)
   # JSF:            *.xhtml, *.jsf, *.faces
   # ASP.NET MVC:    /Controller/Action/Id
   # ASP.NET WebForms: /Page.aspx?id=42
   # Next.js:        /api/route, /_next/data/
   # Nuxt.js:        /_nuxt/, /api/
   # WordPress:      /?p=42, /wp-content/, /wp-includes/
   ```
2. Check for technology-specific file extensions in URLs:
   ```
   .php    -> PHP
   .asp    -> Classic ASP
   .aspx   -> ASP.NET Web Forms
   .jsp    -> Java Server Pages
   .do     -> Struts
   .action -> Struts 2
   .jsf    -> JavaServer Faces
   .xhtml  -> JSF / Facelets
   .cfm    -> ColdFusion
   .cgi    -> CGI (Perl/Python/etc.)
   ```
3. Analyze URL segments for framework routing conventions.

### Phase 5: Automated Scanning Tools

1. Run WhatWeb for comprehensive fingerprinting:
   ```
   whatweb https://target.com -v
   whatweb https://target.com -a 3    # Aggressive mode
   whatweb https://target.com --log-json=whatweb-results.json
   ```
2. Run Wappalyzer CLI (if installed):
   ```
   wappalyzer https://target.com --pretty
   ```
3. Use Nmap HTTP enumeration scripts:
   ```
   nmap -p 80,443 --script http-headers,http-title,http-server-header,http-generator \
     target.com

   nmap -p 80,443 --script http-enum target.com

   nmap -p 80,443 --script http-wordpress-enum,http-drupal-enum \
     target.com
   ```
4. Use Nikto for technology identification:
   ```
   nikto -h https://target.com -Tuning 2
   ```
5. Use BuiltWith API or website for additional technology detection:
   ```
   # Manual: https://builtwith.com/target.com
   # Or via API if available
   ```

### Phase 6: Client-Side Technology Analysis

1. Analyze HTML source for framework indicators:
   ```
   curl -s https://target.com/ > homepage.html

   # Meta generator tag
   grep -i 'meta.*generator' homepage.html

   # Framework-specific attributes
   grep -oP 'ng-app|ng-controller|v-bind|v-model|data-reactid|data-reactroot' homepage.html
   grep -oP '__next|__nuxt|__gatsby|__remix' homepage.html

   # WordPress indicators
   grep -c 'wp-content\|wp-includes\|wp-json' homepage.html

   # Drupal indicators
   grep -c 'drupal\|sites/default\|sites/all' homepage.html
   ```
2. Analyze JavaScript framework indicators:
   ```
   # React: Look for react, ReactDOM, data-reactroot attributes
   # Angular: Look for ng-app, ng-controller, angular.js references
   # Vue.js: Look for v-bind, v-model, vue.js references
   # jQuery: Look for jquery.js, jQuery references
   # Next.js: Look for _next directory, __NEXT_DATA__
   # Nuxt.js: Look for _nuxt directory, __NUXT__
   ```
3. Check for frontend build tool artifacts:
   ```
   # Webpack: /static/js/main.*.chunk.js, webpackJsonp
   # Vite: /@vite/client
   # Parcel: /dist/index.*.js
   # Create React App: /static/js/main.*.js, react-scripts
   ```
4. Analyze CSS frameworks:
   ```
   grep -oP 'bootstrap\|tailwind\|bulma\|foundation\|materialize\|semantic-ui' homepage.html
   ```

### Phase 7: Version-Specific Fingerprinting

1. Check framework-specific version disclosure endpoints:
   ```
   # WordPress
   curl -s https://target.com/readme.html
   curl -s https://target.com/wp-includes/version.php
   curl -s https://target.com/feed/ | grep generator

   # Joomla
   curl -s https://target.com/administrator/manifests/files/joomla.xml
   curl -s https://target.com/language/en-GB/en-GB.xml

   # Drupal
   curl -s https://target.com/CHANGELOG.txt
   curl -s https://target.com/core/install.php

   # Django
   # Version shown in debug error pages if DEBUG=True

   # Spring Boot
   curl -s https://target.com/actuator/info
   curl -s https://target.com/actuator/env

   # Laravel
   # Version in Ignition debug pages or composer.lock
   curl -s https://target.com/composer.lock
   ```
2. Fingerprint using file hashes:
   ```
   # Download known static files and compare hashes
   curl -s https://target.com/wp-includes/js/jquery/jquery.min.js | md5sum
   # Compare with known version hashes from official releases
   ```
3. Check JavaScript library versions:
   ```
   # In browser console:
   # jQuery.fn.jquery or $.fn.jquery
   # React.version
   # angular.version
   # Vue.version

   # From file content:
   grep -oP 'jQuery v[0-9.]+' ./js-files/*.js
   grep -oP 'React v[0-9.]+' ./js-files/*.js
   ```

### Phase 8: Framework-Specific Enumeration Paths

1. Based on identified framework, test framework-specific paths:
   ```
   # Spring Boot Actuator endpoints
   for ep in actuator health info env beans metrics mappings configprops trace loggers; do
     curl -s -o /dev/null -w "%{http_code} /actuator/$ep\n" "https://target.com/actuator/$ep"
   done

   # Django admin and debug
   curl -s https://target.com/admin/ -i
   curl -s https://target.com/__debug__/ -i

   # Laravel debug and utilities
   curl -s https://target.com/telescope -i
   curl -s https://target.com/_debugbar/open -i
   curl -s https://target.com/horizon -i

   # Express/Node.js
   curl -s https://target.com/graphql -i
   curl -s https://target.com/playground -i
   ```
2. Document the complete technology stack for the engagement report.

## Quick Reference

| Indicator Type  | Framework         | Indicator Value                            |
|-----------------|-------------------|--------------------------------------------|
| Cookie          | PHP               | PHPSESSID                                  |
| Cookie          | Java/Tomcat       | JSESSIONID                                 |
| Cookie          | ASP.NET           | ASP.NET_SessionId                          |
| Cookie          | Express           | connect.sid                                |
| Cookie          | Django            | sessionid, csrftoken                       |
| Cookie          | Laravel           | laravel_session, XSRF-TOKEN               |
| Header          | PHP               | X-Powered-By: PHP/x.x                     |
| Header          | Express           | X-Powered-By: Express                     |
| Header          | ASP.NET           | X-AspNet-Version, X-AspNetMvc-Version      |
| Error page      | Django            | Yellow page with "Django Version"           |
| Error page      | Spring Boot       | "Whitelabel Error Page"                    |
| Error page      | Laravel           | "Whoops!" Ignition page                    |
| Error page      | Rails             | "Action Controller: Exception Caught"       |
| URL pattern     | Struts            | .do, .action extensions                    |
| URL pattern     | WordPress         | /wp-content/, /wp-admin/                   |
| HTML attribute  | Angular           | ng-app, ng-controller                      |
| HTML attribute  | Vue               | v-bind, v-model                            |
| HTML attribute  | React             | data-reactroot                             |

## Constraints

- Automated scanners may generate false positives; always verify manually
- X-Powered-By and Server headers can be spoofed or removed; do not rely on them alone
- Multiple frameworks may be in use simultaneously (e.g., React frontend + Django backend)
- Version fingerprinting accuracy decreases with customized deployments
- Some organizations deliberately remove or falsify technology indicators
- Aggressive scanning modes (WhatWeb -a 3) generate more traffic and may trigger alerts
- Framework identification should be correlated across multiple indicators
- Document confidence level (high/medium/low) for each technology identification
- Always check for framework-specific CVEs after version identification
