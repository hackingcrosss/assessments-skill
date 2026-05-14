# Evidence Collection Standards

## Assessment Directory Structure

Each assessment follows this layout:

```
assessments/<name>/<type>/
├── intake.md
├── .pentest-scope
├── evidences/
│   ├── engagement-plan.md
│   ├── recon/              # Phase 1: Reconnaissance
│   ├── scans/              # Phase 2: Vulnerability scanning
│   ├── exploits/           # Phase 3: Exploitation
│   │   └── poc/            # Standalone PoC scripts & HTML
│   └── scripts/            # Helper/utility scripts used during testing
├── findings/               # Individual finding reports + compiled outputs
│   ├── {id}_{description}.md
│   ├── pentest-report.md
│   └── VRC_Reviewed_Findings.md
└── deliverables/           # Final client-facing output
    ├── scripts/            # Report/VRC generation scripts
    ├── jira_mapping.md     # Jira ticket ID ↔ VULN ID mapping (created by jira-ticket-creator)
    ├── VRC-*.xlsx
    └── Security_Assessment_Report_*.docx
```

## Evidence Subdirectory Guide

### `evidences/recon/`

Reconnaissance and enumeration output. One file per recon phase or tool.

- `recon-web.md` -- web application mapping, sitemap, technology stack
- `recon-enum.md` -- service enumeration, endpoint discovery, parameter fuzzing
- `recon-assets.md` -- subdomain discovery, DNS records, IP ranges, cloud assets

### `evidences/scans/`

Vulnerability scanning results. One file per scan focus area.

- `vuln-injection.md` -- injection testing results (SQLi, XSS, SSTI, CMDi)
- `vuln-auth.md` -- authentication and session testing results
- `vuln-api-logic.md` -- API security and business logic testing
- `vuln-advanced.md` -- advanced testing (deserialization, SSRF, race conditions)

### `evidences/exploits/`

Exploitation walkthroughs and proof-of-concept artifacts.

- `exploit-primary.md` -- primary exploitation chain walkthrough with full evidence
- `exploit-secondary.md` -- secondary/supporting exploit chains
- `poc/` -- standalone PoC scripts (`.py`, `.sh`) and HTML PoCs (CSRF, clickjacking)

### `evidences/screenshots/`

Visual evidence captured via Playwright MCP browser automation. One PNG per confirmed finding.

- `manifest.md` -- index of all screenshots with finding IDs and descriptions
- `{VULN-ID}_{short-desc}.png` -- individual finding screenshots (e.g., `VULN-001_sqli-search.png`)

### `evidences/scripts/`

Helper scripts used during evidence collection. Not evidence themselves, but kept for reproducibility.

## Naming Convention

Within each subdirectory, use descriptive kebab-case names:

```
evidences/recon/recon-{focus}.md
evidences/scans/vuln-{category}.md
evidences/exploits/exploit-{label}.md
evidences/exploits/poc/{type}-{target}.{py|html|sh}
evidences/screenshots/{VULN-ID}_{short-desc}.png
```

## Evidence Requirements by Severity

| Severity | Requirements |
|----------|-------------|
| Critical | Full HTTP request/response, screenshot, PoC code, exploitation walkthrough |
| High | HTTP request/response, screenshot recommended, reproduction steps |
| Medium | HTTP request/response or code snippet, reproduction steps |
| Low | Description with reproduction steps |
| Informational | Description only |

## Evidence Types

- **HTTP Logs**: Full request and response including headers, saved as `.txt` or `.md`
- **Screenshots**: PNG format for visual evidence of exploitation
- **Code Snippets**: Relevant source code with file path and line numbers
- **PoC Scripts**: Working exploit code in `evidences/exploits/poc/`
- **Tool Output**: Raw output from scanning tools in `evidences/scans/`

## Audit Trail

The bash audit hook automatically logs every command to `evidence/audit.log` with timestamps. This file should never be manually edited or deleted during an engagement.
