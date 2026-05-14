---
name: input-vector-mapping
description: >
  Identify and catalog all user-controllable input vectors including URL parameters, POST bodies,
  headers, cookies, file uploads, and WebSocket messages for comprehensive attack surface mapping.
  Use when mapping all input vectors and entry points of a web application.
---

# Input Vector Mapping

## Purpose

Systematically identify, catalog, and classify every user-controllable input that a web
application accepts. Input vectors are the foundation of all injection-based attacks (SQLi,
XSS, command injection, SSRF, etc.) and must be comprehensively mapped before vulnerability
testing begins. A thorough input vector map ensures no attack surface is missed and enables
prioritized, methodical testing across URL parameters, POST body fields, HTTP headers,
cookies, file uploads, WebSocket messages, and any other data channels the application
processes.

## Prerequisites

- Target web application accessible with valid credentials for all tested roles
- Proxy configured: Burp Suite Professional (Target tab, Site map, Scanner)
- Browser with the application fully crawled through the proxy
- Prior enumeration results: endpoint list, API documentation, JavaScript extraction
- Tools: Burp Suite, OWASP ZAP (optional secondary scanner), curl
- Spreadsheet or structured document for the input vector catalog
- Understanding of the application's business functions and user roles

## Core Workflow

### Phase 1: Application Crawling and Traffic Capture

1. Configure Burp Suite proxy and browser for traffic interception.
2. Define the target scope in Burp:
   - Target > Scope > Add target domain(s)
   - Enable "Use advanced scope control" for precise subdomain/path filtering
3. Manually browse every feature of the application:
   - All navigation links and menu items
   - All forms (login, registration, search, profile, settings, feedback)
   - All CRUD operations (create, read, update, delete)
   - File upload and download features
   - Import/export functionality
   - Admin panels and configuration interfaces
   - API documentation pages (Swagger/OpenAPI, GraphQL Playground)
   - Error pages and custom HTTP status handlers
4. Use Burp Spider/Crawler for automated discovery:
   - Dashboard > New scan > Crawl only
   - Configure crawl settings (depth, speed, login credentials)
   - Review discovered pages in Target > Site map
5. Export the complete site map for analysis:
   - Target > Site map > right-click > Save selected items

### Phase 2: URL Parameter Mapping

1. Extract all GET parameters from the site map:
   ```
   # From Burp proxy export or logged URLs
   cat urls.txt | grep "?" | while read url; do
     echo "URL: $url"
     echo "$url" | grep -oP '[?&]([^=]+)=' | sed 's/[?&]//;s/=//' | while read param; do
       echo "  Param: $param"
     done
   done
   ```
2. Categorize URL parameters by function:
   ```
   # Identification parameters: id, user_id, account, uid
   # Search/filter: q, search, query, filter, keyword, term
   # Pagination: page, offset, limit, per_page, start, count
   # Sorting: sort, order, orderby, direction, asc, desc
   # File references: file, path, document, filename, url, src
   # Redirect/navigation: redirect, url, next, return, returnUrl, goto, dest
   # Display control: view, format, template, layout, theme, lang
   # Debug/config: debug, test, verbose, env, mode
   ```
3. Document parameter data types and constraints:
   ```
   # For each parameter, note:
   # - Name
   # - Expected data type (integer, string, URL, date, boolean)
   # - Observed values
   # - Validation constraints (min/max length, character set, format)
   # - Whether it appears in multiple endpoints
   ```

### Phase 3: POST Body Parameter Mapping

1. Extract all POST request parameters from proxy history:
   ```
   # From Burp: Proxy > HTTP history > filter by method POST
   # Export requests and extract parameter names

   # Form-encoded bodies
   grep -oP '[&]?([^=]+)=' post-bodies.txt | sed 's/[&]//;s/=//' | sort -u

   # JSON bodies - extract all key names
   cat json-bodies.txt | python3 -c "
   import sys, json
   def extract_keys(obj, prefix=''):
       if isinstance(obj, dict):
           for k, v in obj.items():
               path = f'{prefix}.{k}' if prefix else k
               print(path)
               extract_keys(v, path)
       elif isinstance(obj, list) and obj:
           extract_keys(obj[0], f'{prefix}[]')
   for line in sys.stdin:
       try:
           extract_keys(json.loads(line))
       except: pass
   "
   ```
2. Categorize POST parameters by content type:
   ```
   # application/x-www-form-urlencoded: Standard form fields
   # application/json: JSON API requests
   # multipart/form-data: File uploads with form fields
   # application/xml or text/xml: SOAP/XML API requests
   # application/graphql: GraphQL queries
   ```
3. Map form fields to their HTML form elements:
   ```
   # For each form, document:
   # - Form action URL
   # - Form method (POST, GET)
   # - Enctype (url-encoded, multipart, etc.)
   # - All input fields: name, type, required, maxlength, pattern
   # - Hidden fields: name, value (often contain CSRF tokens, IDs)
   # - Select/dropdown options
   # - Textarea fields
   # - File input fields
   ```

### Phase 4: HTTP Header Input Mapping

1. Identify headers processed by the application:
   ```
   # Standard headers that applications commonly process:
   Host              # Virtual host routing, password reset links
   Cookie            # Session management, preferences
   Authorization     # Bearer tokens, Basic auth, API keys
   Content-Type      # Request body parsing behavior
   Accept            # Response format selection
   Accept-Language   # Localization
   Referer           # Access control, redirect logic
   User-Agent        # Device-specific rendering, bot detection
   X-Forwarded-For   # IP-based access control bypass
   X-Forwarded-Host  # Host header injection via proxy
   X-Real-IP         # IP spoofing
   Origin            # CORS policy decisions
   ```
2. Test each header for application processing:
   ```
   # Test X-Forwarded-For processing
   curl -s https://target.com/api/profile \
     -H "X-Forwarded-For: 127.0.0.1" \
     -H "Cookie: session=<value>" -i

   # Test Host header processing
   curl -s https://target.com/forgot-password \
     -H "Host: evil.com" -i

   # Test Referer processing
   curl -s https://target.com/admin/ \
     -H "Referer: https://target.com/admin/" \
     -H "Cookie: session=<value>" -i
   ```
3. Identify custom headers used by the application:
   ```
   # From proxy history, extract non-standard request headers
   grep -oP '^X-[A-Za-z-]+:' request-headers.txt | sort -u

   # Common custom headers:
   # X-API-Key, X-Auth-Token, X-Request-ID, X-Correlation-ID
   # X-Tenant-ID, X-User-ID, X-Role, X-Debug
   ```
4. Check which headers influence caching (for cache poisoning):
   ```
   # Headers that might be "unkeyed" by caches:
   X-Forwarded-For, X-Forwarded-Host, X-Original-URL
   X-Rewrite-URL, X-Custom-Header
   ```

### Phase 5: Cookie Input Mapping

1. Catalog all cookies and their apparent purposes:
   ```
   # From Burp: Proxy > HTTP history > select request > Cookies tab
   # Or from browser: DevTools > Application > Cookies

   # Document for each cookie:
   # - Name
   # - Value format (session ID, JWT, encoded data, preference)
   # - Attributes (Secure, HttpOnly, SameSite, Domain, Path, Expires)
   # - Whether value is reflected in responses
   # - Whether modifying value changes application behavior
   ```
2. Test cookie value manipulation:
   ```
   # For non-session cookies, modify values and observe effects
   curl -s https://target.com/dashboard \
     -H "Cookie: session=<valid>; lang=../../etc/passwd; theme=<script>alert(1)</script>"
   ```
3. Identify cookies that contain encoded data:
   ```
   # Base64 encoded cookies may contain modifiable user data
   echo "<cookie_value>" | base64 -d
   # JSON cookies may contain role/permission data
   ```

### Phase 6: File Upload Vector Mapping

1. Identify all file upload endpoints:
   ```
   # From proxy history, search for multipart/form-data requests
   # Document for each upload point:
   # - Upload URL
   # - Accepted file types (validated client-side and/or server-side)
   # - Maximum file size
   # - File name handling (renamed, preserved, sanitized)
   # - File storage location (URL of uploaded file)
   # - File processing (image resize, PDF parsing, CSV import)
   ```
2. Map file upload parameters:
   ```
   # Typical multipart form fields:
   # file: the actual file content
   # filename: often from Content-Disposition header
   # Content-Type: MIME type of the uploaded file
   # Additional form fields: description, category, folder
   ```
3. Test file upload metadata handling:
   ```
   curl -s -X POST https://target.com/upload \
     -F "file=@test.txt;filename=../../../test.txt;type=image/png" \
     -H "Cookie: session=<value>" -i
   ```

### Phase 7: Additional Input Vector Discovery

1. Map WebSocket message inputs (from WebSocket enumeration phase):
   ```
   # For each WebSocket endpoint:
   # - Message format (JSON, text, binary)
   # - All message type fields
   # - User-controllable data fields
   # - Subscription/channel names
   ```
2. Map API-specific inputs:
   ```
   # GraphQL: query string, variables object, operation name
   # gRPC: protobuf message fields
   # SOAP: XML element values, SOAP headers
   # REST: path parameters (/users/{id}), query params, body
   ```
3. Identify indirect input vectors:
   ```
   # Email-based: password reset links, email verification
   # DNS-based: host header injection, DNS rebinding
   # Browser storage: localStorage, sessionStorage manipulation
   # URL fragments: hash-based routing (#/path)
   # Referer header: logged and processed by the application
   # User-Agent: used in analytics, device detection, logging
   ```
4. Map import/export functionality:
   ```
   # CSV/Excel import: cell values processed server-side
   # XML import: potential XXE injection point
   # JSON import: structure and value injection
   # URL import (fetch from URL): SSRF injection point
   ```

### Phase 8: Input Vector Catalog and Prioritization

1. Create a structured input vector catalog:
   ```
   # For each input vector entry:
   | ID   | Endpoint        | Vector Type | Parameter | Data Type | Auth Required | Priority |
   |------|-----------------|-------------|-----------|-----------|---------------|----------|
   | IV01 | /api/v1/search  | GET param   | q         | String    | No            | High     |
   | IV02 | /api/v1/users   | Path param  | {id}      | Integer   | Yes           | High     |
   | IV03 | /api/v1/profile | JSON body   | name      | String    | Yes           | Medium   |
   | IV04 | /upload         | File        | avatar    | Image     | Yes           | High     |
   | IV05 | /forgot-pass    | Header      | Host      | Hostname  | No            | High     |
   ```
2. Prioritize input vectors for testing:
   - **Critical**: Parameters that reference files, URLs, user IDs, or database records
   - **High**: Search fields, comment/message fields, file uploads, redirect URLs
   - **Medium**: Profile fields, preference settings, pagination parameters
   - **Low**: Static identifiers, boolean toggles, sort direction
3. Map each input vector to applicable vulnerability classes:
   ```
   # String inputs -> XSS, SQLi, Command Injection, SSTI
   # Integer/ID inputs -> IDOR, SQLi, Integer Overflow
   # URL inputs -> SSRF, Open Redirect
   # File path inputs -> Path Traversal, LFI/RFI
   # File uploads -> Unrestricted Upload, XXE (XML files)
   # Header inputs -> Header Injection, CRLF, Cache Poisoning
   # Cookie inputs -> Session Fixation, Deserialization
   # XML inputs -> XXE, XPath Injection
   # JSON inputs -> Mass Assignment, Prototype Pollution
   ```
4. Generate a test plan from the input vector map:
   ```
   # For each high-priority input vector:
   # 1. Identify applicable vulnerability tests
   # 2. Prepare test payloads
   # 3. Define expected vulnerable vs. safe responses
   # 4. Execute tests and document results
   ```

## Quick Reference

| Input Vector     | Location                   | Common Vulnerabilities                     |
|------------------|----------------------------|--------------------------------------------|
| URL parameters   | Query string               | SQLi, XSS, IDOR, Open Redirect            |
| Path parameters  | URL path segments          | IDOR, Path Traversal                       |
| POST body        | Form data, JSON, XML       | SQLi, XSS, Mass Assignment, XXE           |
| HTTP headers     | Host, Referer, XFF, UA     | Host Injection, SSRF, Cache Poisoning      |
| Cookies          | Cookie header              | Session Fixation, Deserialization          |
| File uploads     | Multipart form data        | RCE, XSS, Path Traversal                  |
| WebSocket msgs   | WS message body            | Injection, Authorization Bypass            |
| GraphQL          | Query/mutation variables   | Injection, IDOR, DoS                       |
| URL fragments    | Hash portion of URL        | DOM XSS                                    |

## Constraints

- Complete input vector mapping requires crawling the application in all user roles
- Dynamic single-page applications may hide input vectors behind JavaScript interactions
- API endpoints discovered via JavaScript extraction may not appear in proxy crawl history
- Some input vectors are only accessible via specific application workflows (multi-step forms)
- File upload vectors require careful testing to avoid disrupting production file storage
- Do not modify or delete data through input vectors without explicit authorization
- Header-based vectors may behave differently behind load balancers or CDNs
- Document the authentication level required to access each input vector
- Revisit the input vector map as new endpoints are discovered during testing
- The catalog should be a living document updated throughout the engagement
