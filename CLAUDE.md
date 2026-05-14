# Security Assessment Profile

A versatile security profile for penetration testing and source code review. Drop this `.claude/` directory into any project to get specialized security assessment capabilities with delegatable agents, 380 pentest/review skills, safety hooks, and structured reporting.

## Engagement Modes

| Mode | Use When | Primary Agents |
|------|----------|----------------|
| **Pentest** | Black-box/grey-box testing of running applications | recon, vuln-scanner, exploit-dev, report-writer |
| **Code Review** | Source code security analysis | code-reviewer, report-writer |
| **Hybrid** | Full assessment (code + running app) | All agents |

## Agent Delegation Guide

Use the `pentest-coordinator` agent to plan engagements and route work. For direct specialist access:

- **recon** -- Subdomain discovery, directory busting, tech fingerprinting, API discovery, cloud asset mapping
- **vuln-scanner** -- Injection testing, auth/session analysis, API security, business logic flaws
- **exploit-dev** -- PoC development, vulnerability chaining, impact demonstration
- **code-reviewer** -- Language/framework-specific security review, SAST-assisted analysis
- **report-writer** -- Finding documentation, severity calibration, report compilation
- **vrc-reviewer** -- Senior appsec triage of findings with Euronext VRC severity computation, outputs structured reviewed findings for report-writer
- **docx-report-generator** -- Reads VRC reviewed findings and generates a Python script that opens the Euronext DOCX template and fills it with assessment data (Word report only)
- **vrc-excel-generator** -- Reads VRC reviewed findings and generates a Python script that populates the Euronext VRC Excel workbook (Findings sheet only)
- **jira-ticket-creator** -- Reads VRC Excel from deliverables and creates Jira vulnerability tickets with guided interactive workflow (company, area, source, environment selection)

## Skills Library (380 skills)

| Category | Path | Count | Focus |
|----------|------|-------|-------|
| Tools Reference | `00-tools-reference/` | 1 | Master tool reference and installation guide |
| Reconnaissance | `01-reconnaissance/` | 50 | Subdomain discovery, API recon, cloud assets, OSINT, tech fingerprinting |
| Enumeration | `02-enumeration/` | 50 | Service enum, parameter discovery, API endpoints, CMS fingerprinting |
| Vulnerability Assessment | `03-vulnerability-assessment/` | 50 | Injection (26), auth/session (13), authz (2), API (5), file inclusion (2), business logic (2) |
| Exploitation | `04-exploitation/` | 50 | PoC development, exploitation chains, WAF bypass, credential attacks |
| Methodology & Reference | `05-methodology-and-reference/` | 50 | Testing methodologies, tool guides, OWASP references, compliance |
| Source Code Review | `06-source-code-review/` | 50 | Language (8), framework (10), vulnerability (14), implementation (10), infrastructure (4), methodology (2), tooling (2) |
| Red Team | `07-red-team/` | 79 | Network/AD/physical/wireless/mobile -- supplementary to web-first focus |

## Setup

```bash
cp -r .claude/ scripts/ CLAUDE.md .pentest-scope.example .gitignore /path/to/project/
cd /path/to/project && chmod +x scripts/hooks/*.sh
cp .pentest-scope.example .pentest-scope  # optional: enables scope enforcement
```

Requires `jq` for hook scripts.

## Scope Enforcement

Each assessment has its own `.pentest-scope` file inside the assessment directory (`assessments/<name>/<type>/.pentest-scope`). The scope-check hook aggregates targets from all assessment-level scope files plus the project root `.pentest-scope` (if present). Format: one target per line (domains, wildcards, IPs, CIDRs). If no scope files exist anywhere, all targets are allowed.

## Hooks

| Hook | Trigger | Effect |
|------|---------|--------|
| `audit-bash.sh` | Every Bash call | Logs to `evidence/audit.log`, blocks `rm -rf /` and similar |
| `scope-check.sh` | Every Bash call | Validates targets against `.pentest-scope` files (assessment-level + project root) |
| `sensitive-file-guard.sh` | Write/Edit calls | Blocks Claude self-modification and writes to operator's `~/.ssh`, `~/.gnupg` |

## Evidence

All output goes to `evidence/`. Audit log is auto-generated. Finding format in `.claude/rules/reporting-standards.md`.

## Environment Variables (Optional)

| Variable | Purpose |
|----------|---------|
| `PENTEST_SCOPE_FILE` | Override scope file path (default: aggregates from `assessments/**/.pentest-scope` + project root) |
| `EVIDENCE_DIR` | Override evidence directory (default: `$CLAUDE_PROJECT_DIR/evidence`) |
