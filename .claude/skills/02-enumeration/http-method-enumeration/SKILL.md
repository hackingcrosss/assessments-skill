---
name: http-method-enumeration
description: >
  Enumerate allowed HTTP methods on web application endpoints and test for HTTP verb tampering,
  method override bypasses, and dangerous methods like PUT, DELETE, and TRACE/TRACK.
  Use when testing allowed HTTP methods or HTTP verb tampering.
---

# HTTP Method Enumeration

## Purpose

Determine which HTTP methods are accepted by web application endpoints and identify security
risks associated with misconfigured or overly permissive method handling. Dangerous methods
(PUT, DELETE, TRACE, TRACK) or verb tampering techniques can lead to file uploads, data
deletion, cross-site tracing (XST) attacks, authentication bypasses, and access control
circumvention when server configurations fail to restrict methods per endpoint.

## Prerequisites

- Target URLs and endpoints identified from prior reconnaissance
- Proxy configured (Burp Suite or similar)
- CLI tools available: curl, nmap, nikto
- Understanding of REST API conventions for the target application
- Authentication tokens if testing authenticated endpoints
- Awareness of server type (Apache, Nginx, IIS, Tomcat) for platform-specific tests

## Core Workflow

### Phase 1: OPTIONS Method Discovery

1. Send an OPTIONS request to discover advertised methods:
   ```
   curl -s -X OPTIONS https://target.com/ -i
   curl -s -X OPTIONS https://target.com/api/v1/users -i
   curl -s -X OPTIONS https://target.com/admin/ -i
   ```
2. Examine the `Allow` header in the response:
   ```
   # Expected response header:
   # Allow: GET, HEAD, POST, OPTIONS
   # Dangerous if it includes: PUT, DELETE, TRACE, CONNECT
   ```
3. Check for CORS preflight response headers as well:
   ```
   curl -s -X OPTIONS https://target.com/api/endpoint \
     -H "Origin: https://evil.com" \
     -H "Access-Control-Request-Method: PUT" \
     -i | grep -i "access-control"
   ```
4. Note that OPTIONS may be disabled or return incomplete information;
   proceed with active testing regardless of OPTIONS output.

### Phase 2: Systematic Method Testing

1. Test each HTTP method against key endpoints:
   ```
   for method in GET POST PUT PATCH DELETE HEAD OPTIONS TRACE TRACK CONNECT PROPFIND PROPPATCH MKCOL COPY MOVE LOCK UNLOCK; do
     echo -n "$method: "
     curl -s -o /dev/null -w "%{http_code} (size: %{size_download})" \
       -X $method https://target.com/endpoint
     echo ""
   done
   ```
2. Test methods against multiple endpoint categories:
   - Root path: `/`
   - Static resources: `/css/style.css`, `/js/app.js`
   - Application pages: `/login`, `/dashboard`, `/profile`
   - API endpoints: `/api/v1/users`, `/api/v1/data`
   - Admin paths: `/admin`, `/manage`, `/config`
   - Upload paths: `/upload`, `/files`
3. Record response codes, body sizes, and any error messages for each combination.
4. Use Nmap for HTTP method enumeration:
   ```
   nmap -p 80,443 --script http-methods --script-args http-methods.url-path=/api/ target.com
   nmap -p 80,443 --script http-methods --script-args http-methods.url-path=/admin/ target.com
   ```

### Phase 3: TRACE/TRACK Cross-Site Tracing (XST)

1. Test TRACE method for request reflection:
   ```
   curl -s -X TRACE https://target.com/ \
     -H "X-Custom-Header: XST-Test" \
     -i
   ```
2. Test TRACK method (Microsoft IIS variant):
   ```
   curl -s -X TRACK https://target.com/ \
     -H "X-Custom-Header: XST-Test" \
     -i
   ```
3. If the server reflects the full request including headers, XST is possible:
   - An attacker can use JavaScript (via XSS) to issue TRACE requests
   - The reflected response will include cookies with HttpOnly flag
   - This effectively bypasses HttpOnly cookie protections
4. Verify reflection includes sensitive headers:
   ```
   curl -s -X TRACE https://target.com/ \
     -H "Cookie: session=test123" \
     -H "Authorization: Bearer testtoken" \
     -i
   ```

### Phase 4: PUT and DELETE Method Testing

1. Test PUT method for arbitrary file creation:
   ```
   curl -s -X PUT https://target.com/test-upload.txt \
     -d "PUT method test content" \
     -i
   ```
2. Verify if the file was created:
   ```
   curl -s https://target.com/test-upload.txt -i
   ```
3. Test PUT on WebDAV-enabled directories:
   ```
   curl -s -X PUT https://target.com/webdav/test.txt \
     -d "WebDAV PUT test" \
     -H "Content-Type: text/plain" \
     -i
   ```
4. Test DELETE method:
   ```
   # Only test against resources you have created or are authorized to delete
   curl -s -X DELETE https://target.com/test-upload.txt -i
   ```
5. Test PATCH method for partial resource modification:
   ```
   curl -s -X PATCH https://target.com/api/v1/users/1 \
     -H "Content-Type: application/json" \
     -d '{"role":"admin"}' \
     -i
   ```

### Phase 5: HTTP Verb Tampering for Access Control Bypass

1. Identify endpoints that restrict access (403 or 302 responses):
   ```
   curl -s -o /dev/null -w "%{http_code}" https://target.com/admin/
   # Returns 403 Forbidden
   ```
2. Test if alternative HTTP methods bypass the restriction:
   ```
   # If GET returns 403, try other methods
   curl -s -o /dev/null -w "%{http_code}" -X POST https://target.com/admin/
   curl -s -o /dev/null -w "%{http_code}" -X PUT https://target.com/admin/
   curl -s -o /dev/null -w "%{http_code}" -X PATCH https://target.com/admin/
   curl -s -o /dev/null -w "%{http_code}" -X DELETE https://target.com/admin/
   curl -s -o /dev/null -w "%{http_code}" -X HEAD https://target.com/admin/
   ```
3. Test arbitrary/invented methods:
   ```
   curl -s -o /dev/null -w "%{http_code}" -X JEFF https://target.com/admin/
   curl -s -o /dev/null -w "%{http_code}" -X FOO https://target.com/admin/
   ```
4. Some security filters only check GET and POST; arbitrary verbs may pass through.

### Phase 6: Method Override Headers

1. Test X-HTTP-Method-Override header:
   ```
   # Send POST but override to DELETE
   curl -s -X POST https://target.com/api/v1/users/1 \
     -H "X-HTTP-Method-Override: DELETE" \
     -i

   # Send POST but override to PUT
   curl -s -X POST https://target.com/api/v1/users/1 \
     -H "X-HTTP-Method-Override: PUT" \
     -d '{"role":"admin"}' \
     -i
   ```
2. Test alternative override headers:
   ```
   curl -s -X POST https://target.com/api/endpoint \
     -H "X-Method-Override: DELETE" -i

   curl -s -X POST https://target.com/api/endpoint \
     -H "X-HTTP-Method: PUT" -i

   curl -s -X POST https://target.com/api/endpoint \
     -H "X-HTTP-Method-Override: PATCH" -i

   curl -s -X POST https://target.com/api/endpoint \
     -H "X-Original-Method: DELETE" -i
   ```
3. Test query string method override (some frameworks support this):
   ```
   curl -s -X POST "https://target.com/api/endpoint?_method=DELETE" -i
   curl -s -X POST "https://target.com/api/endpoint?_method=PUT" -i
   curl -s -X POST "https://target.com/api/endpoint?method=DELETE" -i
   ```
4. Test body parameter method override:
   ```
   curl -s -X POST https://target.com/api/endpoint \
     -d "_method=DELETE" \
     -H "Content-Type: application/x-www-form-urlencoded" \
     -i
   ```

### Phase 7: WebDAV Method Testing

1. Test WebDAV-specific methods on discovered paths:
   ```
   # PROPFIND - list directory contents
   curl -s -X PROPFIND https://target.com/ \
     -H "Depth: 1" \
     -H "Content-Type: application/xml" \
     -d '<?xml version="1.0"?><d:propfind xmlns:d="DAV:"><d:allprop/></d:propfind>' \
     -i

   # MKCOL - create directory
   curl -s -X MKCOL https://target.com/testdir/ -i

   # COPY - copy resource
   curl -s -X COPY https://target.com/file.txt \
     -H "Destination: https://target.com/file-copy.txt" -i

   # MOVE - move resource
   curl -s -X MOVE https://target.com/file.txt \
     -H "Destination: https://target.com/moved-file.txt" -i
   ```
2. Use davtest for comprehensive WebDAV testing:
   ```
   davtest -url https://target.com/webdav/
   ```
3. Use cadaver for interactive WebDAV exploration:
   ```
   cadaver https://target.com/webdav/
   ```

### Phase 8: Automated Scanning

1. Run Nikto to check for dangerous methods:
   ```
   nikto -h https://target.com -Tuning 2
   ```
2. Use Nmap scripting for comprehensive method enumeration:
   ```
   nmap -p 443 --script http-methods,http-trace,http-put \
     --script-args http-methods.url-path=/,http-methods.test-all=true \
     target.com
   ```
3. Use Burp Intruder to test methods across all discovered endpoints:
   - Set payload position on the HTTP method
   - Use a wordlist of all HTTP methods
   - Sort results by status code and response length

## Quick Reference

| Method       | Risk                           | Test Command                                             |
|--------------|--------------------------------|----------------------------------------------------------|
| TRACE/TRACK  | XST - HttpOnly bypass          | `curl -X TRACE URL -H "Cookie: s=test" -i`              |
| PUT          | Arbitrary file upload           | `curl -X PUT URL/test.txt -d "content" -i`              |
| DELETE       | Resource deletion               | `curl -X DELETE URL/resource -i`                         |
| PROPFIND     | WebDAV directory listing        | `curl -X PROPFIND URL -H "Depth: 1" -i`                 |
| Verb tamper  | ACL bypass                      | `curl -X JEFF URL/admin/ -w "%{http_code}"`             |
| Override HDR | Method restriction bypass       | `curl -X POST -H "X-HTTP-Method-Override: DELETE" URL`  |
| Override QS  | Method restriction bypass       | `curl -X POST "URL?_method=DELETE"`                     |
| OPTIONS      | Method enumeration              | `curl -X OPTIONS URL -i`                                |

## Constraints

- Never use PUT or DELETE on production resources without explicit authorization
- Clean up any test files created via PUT method immediately after testing
- TRACE/TRACK may be blocked by modern browsers but remains a server-side concern
- Method override headers are framework-dependent; test all known variants
- Some load balancers or reverse proxies may normalize methods before they reach the application
- Document all methods that return unexpected success responses (200, 201, 204)
- WebDAV methods are often restricted; 405 responses are expected and normal
- Verb tampering is especially relevant on Java-based servers with security constraints
- Always correlate method enumeration findings with access control testing
