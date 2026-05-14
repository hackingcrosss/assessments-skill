---
name: nuclei-template-guide
description: Nuclei template engine, writing custom templates (YAML syntax), template matchers and extractors, workflow templates, headless browser templates, fuzzing templates, community template library, CI/CD integration. Use when writing custom Nuclei templates or performing automated vulnerability scanning.
---

# Nuclei Template Guide

## Purpose

Provide comprehensive guidance for using Nuclei's template engine for automated vulnerability scanning. Covers template YAML syntax, matchers, extractors, workflow templates, headless browser templates, fuzzing integration, and CI/CD pipeline usage. Enables penetration testers to write custom detection templates and leverage the community template library effectively.

## Prerequisites

- Nuclei installed (latest version: `go install -v github.com/projectdiscovery/nuclei/v3/cmd/nuclei@latest`)
- Nuclei templates updated (`nuclei -update-templates`)
- Go 1.21+ for building from source (optional)
- Basic understanding of YAML syntax
- Familiarity with HTTP request/response structure
- Target URLs or domains for testing
- Written authorization for vulnerability scanning

## Core Workflow

### Phase 1 - Template Library Usage and Scanning

1. Update and explore the community template library
2. Run targeted scans using template tags and categories
3. Filter and combine templates for specific assessments
4. Manage scan output and results

```bash
# Update Nuclei and templates
nuclei -update
nuclei -update-templates

# List available templates
nuclei -tl                            # List all templates
nuclei -tl -tags cve                  # List CVE templates
nuclei -tl -tags oast                 # List out-of-band templates

# Basic scanning
nuclei -u https://target.com                # Scan with all templates
nuclei -l urls.txt                          # Scan list of URLs
nuclei -u https://target.com -as            # Automatic template selection

# Filter by severity
nuclei -u https://target.com -s critical,high
nuclei -u https://target.com -s medium,low,info

# Filter by tags
nuclei -u https://target.com -tags cve,sqli,xss,rce
nuclei -u https://target.com -tags config,exposure
nuclei -u https://target.com -tags token,api

# Filter by template type
nuclei -u https://target.com -type http
nuclei -u https://target.com -type dns
nuclei -u https://target.com -type network

# Exclude templates
nuclei -u https://target.com -exclude-tags dos,fuzz
nuclei -u https://target.com -etags intrusive

# Run specific template
nuclei -u https://target.com -t cves/2023/CVE-2023-XXXX.yaml
nuclei -u https://target.com -t /path/to/custom-template.yaml

# Run template directory
nuclei -u https://target.com -t exposures/
nuclei -u https://target.com -t custom-templates/

# Output options
nuclei -u https://target.com -o results.txt           # Text output
nuclei -u https://target.com -jsonl -o results.jsonl   # JSON lines
nuclei -u https://target.com -me output_dir/           # Markdown export
nuclei -u https://target.com -se output_dir/           # SARIF export

# Rate limiting and concurrency
nuclei -u https://target.com -rl 100        # Rate limit (req/sec)
nuclei -u https://target.com -c 25          # Concurrent templates
nuclei -u https://target.com -bs 25         # Bulk size (hosts per template)
nuclei -u https://target.com -headc 50      # Header concurrency
```

### Phase 2 - Writing Basic HTTP Templates

1. Define template metadata and identification
2. Configure HTTP request parameters
3. Write matchers for response validation
4. Add extractors for data collection

```yaml
# Basic HTTP template structure
# Save as: custom-templates/my-detection.yaml

id: custom-admin-panel-detection

info:
  name: Admin Panel Detection
  author: pentester
  severity: info
  description: Detects common admin panel login pages
  tags: admin,panel,discovery

http:
  - method: GET
    path:
      - "{{BaseURL}}/admin"
      - "{{BaseURL}}/administrator"
      - "{{BaseURL}}/wp-admin"
      - "{{BaseURL}}/admin/login"

    stop-at-first-match: true

    matchers-condition: and
    matchers:
      - type: status
        status:
          - 200
          - 302

      - type: word
        words:
          - "login"
          - "password"
          - "admin"
        condition: or
        part: body
```

```yaml
# Template with multiple matchers and extractors
id: custom-version-disclosure

info:
  name: Server Version Disclosure
  author: pentester
  severity: low
  description: Detects server version information in headers and body
  tags: info,version,disclosure

http:
  - method: GET
    path:
      - "{{BaseURL}}/"

    matchers-condition: or
    matchers:
      - type: regex
        part: header
        regex:
          - "Server: .+"
          - "X-Powered-By: .+"

      - type: word
        part: body
        words:
          - "PHP Version"
          - "Apache/"
          - "nginx/"
        condition: or

    extractors:
      - type: regex
        part: header
        name: server-header
        regex:
          - "Server: (.+)"

      - type: regex
        part: header
        name: powered-by
        regex:
          - "X-Powered-By: (.+)"

      - type: kval
        part: header
        kval:
          - server
          - x_powered_by
```

### Phase 3 - Advanced Matchers and Extractors

1. Use complex matching conditions for accurate detection
2. Chain matchers with AND/OR logic
3. Extract dynamic values for multi-step templates
4. Use DSL expressions for advanced matching

```yaml
# Template with DSL matchers
id: custom-dsl-detection

info:
  name: Custom DSL-Based Detection
  author: pentester
  severity: medium
  tags: custom,dsl

http:
  - method: GET
    path:
      - "{{BaseURL}}/api/status"

    matchers:
      - type: dsl
        dsl:
          - "status_code == 200"
          - "contains(body, 'version')"
          - "len(body) > 100"
          - "contains(header, 'application/json')"
        condition: and

    extractors:
      - type: json
        name: api-version
        json:
          - ".version"
          - ".build_number"

      - type: xpath
        name: title
        attribute: text
        xpath:
          - "/html/head/title"

      - type: regex
        name: tokens
        regex:
          - "[a-f0-9]{32}"
          - "eyJ[a-zA-Z0-9_-]+\\.[a-zA-Z0-9_-]+\\.[a-zA-Z0-9_-]+"
        group: 0
```

```yaml
# Multi-step template with dynamic extraction
id: custom-login-bruteforce

info:
  name: Default Credentials Check
  author: pentester
  severity: high
  tags: default-login,brute

http:
  - raw:
      - |
        GET /login HTTP/1.1
        Host: {{Hostname}}

      - |
        POST /login HTTP/1.1
        Host: {{Hostname}}
        Content-Type: application/x-www-form-urlencoded

        username=admin&password=admin&csrf={{csrf_token}}

    cookie-reuse: true
    extractors:
      - type: regex
        name: csrf_token
        part: body
        regex:
          - 'name="csrf_token" value="([a-zA-Z0-9]+)"'
        internal: true
        group: 1

    matchers:
      - type: dsl
        dsl:
          - "status_code_2 == 302"
          - "contains(header_2, 'dashboard')"
        condition: and

    req-condition: true
```

### Phase 4 - Workflow and Conditional Templates

1. Create workflow templates that chain multiple checks
2. Use conditional execution based on previous results
3. Build detection-to-exploitation pipelines
4. Organize complex scanning logic

```yaml
# Workflow template
# Save as: workflows/tech-detection-workflow.yaml
id: tech-detection-workflow

info:
  name: Technology Detection Workflow
  author: pentester
  severity: info
  tags: workflow,detection

workflows:
  - template: technologies/tech-detect.yaml
    subtemplates:
      - tags: wordpress
        matchers:
          - name: wordpress
      - tags: joomla
        matchers:
          - name: joomla
      - tags: drupal
        matchers:
          - name: drupal
```

```yaml
# Conditional template with multiple paths
id: custom-cms-exploit-chain

info:
  name: CMS Exploit Chain
  author: pentester
  severity: critical
  tags: cms,exploit,chain

http:
  # Step 1: Detect CMS version
  - method: GET
    path:
      - "{{BaseURL}}/wp-includes/version.php"

    extractors:
      - type: regex
        name: wp_version
        regex:
          - "wp_version = '([0-9.]+)'"
        group: 1
        internal: true

    matchers:
      - type: regex
        regex:
          - "wp_version = '[0-9.]+"

  # Step 2: Check vulnerable version
  - method: GET
    path:
      - "{{BaseURL}}/wp-json/wp/v2/users"

    matchers-condition: and
    matchers:
      - type: status
        status:
          - 200

      - type: word
        words:
          - '"id"'
          - '"name"'
          - '"slug"'
        condition: and

    extractors:
      - type: json
        json:
          - ".[0].slug"
        name: admin-username
```

### Phase 5 - Fuzzing Templates

1. Configure fuzzing parameters and wordlists
2. Set up payload positions and encoding
3. Define success and failure conditions
4. Handle rate limiting and large wordlists

```yaml
# Directory fuzzing template
id: custom-dir-fuzz

info:
  name: Directory Fuzzing
  author: pentester
  severity: info
  tags: fuzz,directory

http:
  - method: GET
    path:
      - "{{BaseURL}}/{{path}}"

    payloads:
      path: helpers/wordlists/web-dirs.txt

    attack: sniper
    stop-at-first-match: false

    matchers-condition: and
    matchers:
      - type: status
        status:
          - 200
          - 301
          - 302
          - 403

      - type: dsl
        dsl:
          - "len(body) > 0"

    # Filter out false positives
    matchers:
      - type: status
        negative: true
        status:
          - 404
```

```yaml
# Parameter fuzzing template
id: custom-param-fuzz

info:
  name: Hidden Parameter Discovery
  author: pentester
  severity: info
  tags: fuzz,params

http:
  - method: GET
    path:
      - "{{BaseURL}}/?{{param}}=test"

    payloads:
      param: helpers/wordlists/params.txt

    attack: sniper
    threads: 50

    matchers:
      - type: dsl
        dsl:
          - "status_code != 404"
          - "len(body) != base_body_len"
        condition: and
```

```yaml
# Multi-payload fuzzing (clusterbomb)
id: custom-credential-fuzz

info:
  name: Credential Fuzzing
  author: pentester
  severity: high
  tags: fuzz,brute,credentials

http:
  - raw:
      - |
        POST /api/login HTTP/1.1
        Host: {{Hostname}}
        Content-Type: application/json

        {"username":"{{user}}","password":"{{pass}}"}

    attack: clusterbomb
    payloads:
      user:
        - admin
        - administrator
        - root
        - user
      pass:
        - admin
        - password
        - 123456
        - root

    matchers-condition: and
    matchers:
      - type: status
        status:
          - 200

      - type: word
        words:
          - "token"
          - "session"
          - "authenticated"
        condition: or
        part: body
```

### Phase 6 - Headless Browser and Network Templates

1. Write headless browser templates for JavaScript-rendered content
2. Create network protocol templates (TCP, DNS)
3. Handle WebSocket testing
4. Test non-HTTP services

```yaml
# Headless browser template
id: custom-headless-xss

info:
  name: Reflected XSS via Headless
  author: pentester
  severity: medium
  tags: headless,xss

headless:
  - steps:
      - action: navigate
        args:
          url: "{{BaseURL}}/search?q=%3Cscript%3Ealert(1)%3C/script%3E"

      - action: waitload

      - action: script
        args:
          code: |
            () => {
              return document.body.innerHTML;
            }
        name: body_content

    matchers:
      - type: word
        part: body_content
        words:
          - "<script>alert(1)</script>"
```

```yaml
# DNS template
id: custom-dns-check

info:
  name: DNS Zone Transfer Check
  author: pentester
  severity: high
  tags: dns,zone-transfer

dns:
  - name: "{{FQDN}}"
    type: AXFR
    class: IN

    matchers:
      - type: word
        words:
          - "IN A"
          - "IN NS"
          - "IN MX"
        condition: or
```

```yaml
# TCP network template
id: custom-banner-grab

info:
  name: Service Banner Grab
  author: pentester
  severity: info
  tags: network,banner

tcp:
  - inputs:
      - data: "\r\n"

    host:
      - "{{Hostname}}"
    port: 21

    read-size: 2048

    matchers:
      - type: regex
        regex:
          - "220.*FTP"

    extractors:
      - type: regex
        regex:
          - "220 (.+)"
```

### Phase 7 - CI/CD Integration and Automation

1. Integrate Nuclei into CI/CD pipelines
2. Configure severity-based gating
3. Generate machine-readable output for processing
4. Manage template updates and custom template repos

```bash
# CI/CD pipeline integration examples:

# GitHub Actions step
# - name: Run Nuclei Scan
#   run: |
#     nuclei -u $TARGET_URL -s critical,high \
#       -jsonl -o nuclei-results.jsonl \
#       -silent -nc

# GitLab CI step
# nuclei_scan:
#   script:
#     - nuclei -l targets.txt -s critical,high -jsonl -o results.jsonl
#   artifacts:
#     paths:
#       - results.jsonl

# Severity-based gating (fail pipeline on critical/high)
nuclei -u https://target.com -s critical,high \
  -jsonl -o results.jsonl -silent
if [ -s results.jsonl ]; then
  echo "Critical/High vulnerabilities found!"
  exit 1
fi

# Scan with custom templates from private repo
nuclei -u https://target.com \
  -t /path/to/private-templates/ \
  -t nuclei-templates/ \
  -s critical,high,medium

# Markdown report generation for PRs
nuclei -u https://target.com -me report-dir/ -silent

# SARIF output for GitHub Security tab
nuclei -u https://target.com -se sarif-output/ -silent

# Scheduled scanning with notification
nuclei -l targets.txt -s critical,high \
  -jsonl -o results.jsonl \
  -silent -nc \
  -report-config notify-config.yaml

# Template validation (for CI on template repos)
nuclei -validate -t custom-templates/
nuclei -validate -t custom-templates/my-template.yaml

# Diff scanning (only new findings)
nuclei -l targets.txt -jsonl -o new_scan.jsonl
# Compare with previous results programmatically
```

## Quick Reference

| Item | Detail |
|------|--------|
| Install | `go install github.com/projectdiscovery/nuclei/v3/cmd/nuclei@latest` |
| Update Templates | `nuclei -update-templates` |
| Basic Scan | `nuclei -u URL` |
| Severity Filter | `-s critical,high,medium,low,info` |
| Tag Filter | `-tags cve,sqli,xss` |
| Custom Template | `-t /path/to/template.yaml` |
| Output JSON | `-jsonl -o results.jsonl` |
| Rate Limit | `-rl 100` (requests per second) |
| Concurrency | `-c 25` (concurrent templates) |
| Validate Template | `nuclei -validate -t template.yaml` |
| Template Path | `~/nuclei-templates/` (default) |
| Attack Types | `sniper`, `pitchfork`, `clusterbomb` |

## Constraints

- Always validate custom templates with `nuclei -validate` before deployment
- Never use fuzzing or brute-force templates against production systems without explicit authorization
- Rate limit scans against production targets to avoid service disruption
- Headless browser templates consume significantly more resources; use judiciously
- Community templates may produce false positives; always verify findings manually
- Do not run DOS-tagged templates against any system without explicit written approval
- Custom templates should be tested in lab environments before engagement use
- CI/CD integration should use severity gating appropriate to the application risk profile
- Keep template repositories updated but review changes before trusting new detections
- Never hardcode credentials or tokens in template files
