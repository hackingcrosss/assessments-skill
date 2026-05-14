---
name: parameter-discovery
description: >
  Discover hidden, undocumented, or debug parameters in web applications using brute-forcing,
  fuzzing, and analysis techniques across GET, POST, cookie, and header injection points.
  Use when discovering hidden parameters in web applications.
---

# Parameter Discovery

## Purpose

Uncover hidden, undocumented, or debug parameters that web applications accept but do not
expose in their public interface. These hidden parameters can reveal admin functionality,
bypass access controls, enable debug output, modify application behavior, or expose sensitive
internal data. Discovery targets GET query strings, POST body fields, JSON keys, cookies,
and custom HTTP headers.

## Prerequisites

- Target URLs and endpoints identified from prior reconnaissance
- Proxy configured (Burp Suite with Param Miner extension installed)
- CLI tools installed: Arjun, x8, ffuf, parameth
- Parameter wordlists available (SecLists, Arjun built-in, custom)
- Valid session tokens if testing authenticated endpoints
- Understanding of the application's content type expectations (form, JSON, XML)

## Core Workflow

### Phase 1: Passive Parameter Collection

1. Review all observed parameters from proxy history:
   ```
   # Export Burp sitemap and extract unique parameter names
   # In Burp: Target > Site map > right-click > Copy URLs
   # Then extract parameters from collected URLs:
   cat urls.txt | grep -oP '[?&]\K[^=]+' | sort -u > observed-params.txt
   ```
2. Extract parameters from JavaScript files:
   ```
   # Use LinkFinder or manual grep on downloaded JS
   grep -oP '[\?&](\w+)=' /path/to/downloaded/*.js | sort -u
   grep -oP '"(\w+)"\s*:' /path/to/downloaded/*.js | sort -u
   ```
3. Review HTML source for hidden form fields:
   ```
   curl -s https://target.com/page | grep -i 'type="hidden"'
   curl -s https://target.com/page | grep -oP 'name="[^"]*"' | sort -u
   ```
4. Check robots.txt, sitemap.xml, and API documentation for parameter hints.
5. Review cached versions of the application (Wayback Machine) for historical parameters:
   ```
   waybackurls target.com | grep -oP '[?&]\K[^=&]+' | sort -u > historical-params.txt
   ```

### Phase 2: Automated Parameter Discovery

#### Arjun

1. Run Arjun against target endpoints for GET parameters:
   ```
   arjun -u https://target.com/endpoint \
     -m GET \
     -o arjun-get-results.json
   ```
2. Test POST parameters with form encoding:
   ```
   arjun -u https://target.com/endpoint \
     -m POST \
     -o arjun-post-results.json
   ```
3. Test JSON body parameters:
   ```
   arjun -u https://target.com/api/endpoint \
     -m JSON \
     -o arjun-json-results.json
   ```
4. Use custom wordlists for domain-specific parameter names:
   ```
   arjun -u https://target.com/endpoint \
     -m GET \
     -w custom-params.txt \
     --include "Content-Type: application/x-www-form-urlencoded" \
     -o arjun-custom-results.json
   ```
5. Add authentication headers for protected endpoints:
   ```
   arjun -u https://target.com/api/endpoint \
     -m JSON \
     --headers "Authorization: Bearer <token>" "Cookie: session=<value>" \
     -o arjun-auth-results.json
   ```

### Phase 2b: ParamSpider - URL-Based Parameter Mining

1. Run paramspider to extract parameters from web archives and known URLs:
   ```
   paramspider -d target.com -o paramspider-results.txt
   ```
2. Combine paramspider output with other sources:
   ```
   cat paramspider-results.txt | grep -oP '[?&]\K[^=]+' | sort -u >> all-params.txt
   ```
3. Feed paramspider output into vulnerability scanners:
   ```
   # Use with dalfox for XSS testing
   cat paramspider-results.txt | dalfox pipe
   ```

### Phase 3: x8 - Advanced Parameter Discovery

1. Run x8 for GET parameter brute-forcing with response diffing:
   ```
   x8 -u "https://target.com/endpoint" \
     -w /usr/share/seclists/Discovery/Web-Content/burp-parameter-names.txt \
     -m GET \
     -o x8-get-results.txt
   ```
2. Test POST body parameters:
   ```
   x8 -u "https://target.com/endpoint" \
     -w /usr/share/seclists/Discovery/Web-Content/burp-parameter-names.txt \
     -m POST \
     -o x8-post-results.txt
   ```
3. Test for header injection parameters:
   ```
   x8 -u "https://target.com/endpoint" \
     -w /usr/share/seclists/Discovery/Web-Content/burp-parameter-names.txt \
     -m HEADERS \
     -o x8-header-results.txt
   ```
4. Combine with cookie parameter testing:
   ```
   x8 -u "https://target.com/endpoint" \
     -w /usr/share/seclists/Discovery/Web-Content/burp-parameter-names.txt \
     -m COOKIE \
     -o x8-cookie-results.txt
   ```

### Phase 4: Burp Suite Param Miner Extension

1. Install Param Miner from BApp Store if not already installed.
2. Right-click on a request in Burp and select Extensions > Param Miner > Guess params:
   - Guess GET parameters
   - Guess POST parameters
   - Guess headers
   - Guess cookies
3. Configure Param Miner settings:
   - Set response diffing thresholds for accurate detection
   - Enable "Add dynamic cachebuster" to prevent cached responses
   - Set appropriate thread count (2-5 for stability)
4. Monitor Param Miner output in Extender > Extensions > Param Miner > Output.
5. Check Dashboard > Issue activity for discovered parameters.

### Phase 5: ffuf for Parameter Fuzzing

1. Fuzz GET parameters with response size filtering:
   ```
   ffuf -w /usr/share/seclists/Discovery/Web-Content/burp-parameter-names.txt \
     -u "https://target.com/endpoint?FUZZ=test" \
     -fs 1234 \
     -o ffuf-get-params.json
   ```
2. Fuzz POST form parameters:
   ```
   ffuf -w /usr/share/seclists/Discovery/Web-Content/burp-parameter-names.txt \
     -u "https://target.com/endpoint" \
     -X POST \
     -d "FUZZ=test" \
     -H "Content-Type: application/x-www-form-urlencoded" \
     -fs 1234 \
     -o ffuf-post-params.json
   ```
3. Fuzz JSON key names:
   ```
   ffuf -w /usr/share/seclists/Discovery/Web-Content/burp-parameter-names.txt \
     -u "https://target.com/api/endpoint" \
     -X POST \
     -H "Content-Type: application/json" \
     -d '{"FUZZ":"test"}' \
     -fs 45 \
     -o ffuf-json-params.json
   ```
4. Fuzz parameter values for known parameters:
   ```
   ffuf -w /usr/share/seclists/Discovery/Web-Content/common.txt \
     -u "https://target.com/endpoint?role=FUZZ" \
     -fs 1234 \
     -o ffuf-role-values.json
   ```

### Phase 6: Debug and Admin Parameter Discovery

1. Test common debug parameters:
   ```
   # Common debug/admin parameter names to test
   debug=true
   debug=1
   test=true
   admin=true
   verbose=1
   trace=1
   source=1
   show_errors=1
   _debug=1
   __debug=1
   devmode=1
   env=development
   profile=1
   log_level=debug
   ```
2. Automate debug parameter testing:
   ```
   ffuf -w debug-params.txt:PARAM \
     -w /usr/share/seclists/Fuzzing/true-false.txt:VAL \
     -u "https://target.com/endpoint?PARAM=VAL" \
     -fs 1234 \
     -o ffuf-debug-params.json
   ```
3. Test for framework-specific debug parameters:
   - Django: `__debugger__`, `DJANGO_SETTINGS_MODULE`
   - Laravel: `_debugbar`, `APP_DEBUG`
   - Spring: `trace=true`, `actuator` endpoints
   - Express: `DEBUG`, `NODE_ENV`
   - ASP.NET: `__VIEWSTATE`, `trace.axd`
4. Check for parameter pollution (HPP):
   ```
   # Send duplicate parameters to test server-side handling
   curl -s "https://target.com/endpoint?id=1&id=2"
   curl -s -X POST https://target.com/endpoint \
     -d "id=1&id=2" \
     -H "Content-Type: application/x-www-form-urlencoded"
   ```

### Phase 7: Consolidation and Validation

1. Merge all discovered parameters from all tools:
   ```
   cat arjun-*.json x8-*.txt ffuf-*.json | \
     python3 -c "import sys,json; [print(p) for p in set(json.loads(sys.stdin.read()).get('params',[]))]" \
     > all-discovered-params.txt
   ```
2. Manually verify each discovered parameter:
   - Confirm it changes application behavior
   - Document what functionality it controls
   - Classify severity (debug info, access control bypass, etc.)
3. Test parameter interactions (combining discovered parameters).
4. Check if discovered parameters work across different endpoints.

## Recommended Tools

| Tool | Purpose | Install |
|------|---------|---------|
| Arjun | Multi-method parameter discovery | `pip3 install arjun` |
| x8 | Response-diffing parameter brute-force | `cargo install x8` |
| paramspider | URL-based parameter mining from archives | `pip3 install paramspider` |
| ffuf | Flexible parameter fuzzing | `apt install ffuf` |
| Param Miner | Burp extension for server-side parameter mining | BApp Store |
| **qsreplace** | Replace query string values | `go install github.com/tomnomnom/qsreplace@latest` |
| **gf** | Grep patterns for param filtering | `go install github.com/tomnomnom/gf@latest` |

> See `/skills/00-tools-reference/SKILL.md` for full tool documentation.

## Quick Reference

| Tool         | Method    | Command Pattern                                            |
|--------------|-----------|-------------------------------------------------------------|
| Arjun        | GET       | `arjun -u URL -m GET -o output.json`                       |
| Arjun        | JSON      | `arjun -u URL -m JSON -o output.json`                      |
| x8           | GET       | `x8 -u URL -w wordlist -m GET`                             |
| x8           | Headers   | `x8 -u URL -w wordlist -m HEADERS`                         |
| paramspider  | Archive   | `paramspider -d target.com`                                |
| ffuf         | GET fuzz  | `ffuf -w wordlist -u "URL?FUZZ=test" -fs SIZE`             |
| ffuf         | POST fuzz | `ffuf -w wordlist -u URL -X POST -d "FUZZ=test" -fs SIZE` |
| Param Miner  | All       | Right-click > Extensions > Param Miner > Guess             |
| parameth     | GET       | `parameth -u URL -p wordlist`                              |

## Constraints

- Rate limit fuzzing to avoid triggering WAF or DoS conditions (5-20 req/s typical)
- Some applications return identical responses for all parameters; use multiple diffing strategies
- JSON parameter fuzzing may require valid JSON structure as a baseline
- Anti-CSRF tokens must be handled for POST parameter testing
- Session tokens must be refreshed if they expire during long fuzzing runs
- WAFs may block requests with unusual parameter names; consider encoding
- Always validate discovered parameters manually before reporting
- Do not modify application state through discovered parameters without authorization
- Document the content type used for each discovery attempt in notes
