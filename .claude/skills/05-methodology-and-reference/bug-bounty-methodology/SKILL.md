---
name: bug-bounty-methodology
description: >
  Bug bounty workflow: program selection, scope analysis, recon automation,
  vulnerability hunting, report writing, platform tips (HackerOne, Bugcrowd,
  Intigriti), avoiding duplicates, maximizing impact. Use when performing
  bug bounty hunting or structuring a bug bounty workflow.
---

# Bug Bounty Methodology

## Purpose

Provide a structured approach to bug bounty hunting, from program selection
through report submission. This skill covers efficient reconnaissance,
systematic vulnerability hunting, professional report writing, and
platform-specific strategies for HackerOne, Bugcrowd, and Intigriti.

## Prerequisites

- Accounts on major bug bounty platforms (HackerOne, Bugcrowd, Intigriti)
- Reconnaissance tools: amass, subfinder, httpx, nuclei, ffuf
- Testing tools: Burp Suite (Community or Pro), browser developer tools
- Automation: bash scripting, cron jobs or task scheduler
- VPS for running long-duration scans (DigitalOcean, Linode, AWS)
- Note-taking system for tracking tested targets and findings

## Core Workflow

### Phase 1 -- Program Selection

Choose programs strategically to maximize success.

1. Evaluate program characteristics:
   ```
   Criteria for program selection:
   - Scope breadth (wildcard domains = more surface area)
   - Bounty range (match effort to reward)
   - Response time (check Hacktivity / disclosed reports)
   - Program age (newer programs = less picked over)
   - Technology stack (match to your expertise)
   - VDP vs paid bounty (prioritize paid)
   ```

2. Platform-specific tips:
   ```
   HackerOne:
   - Sort by "Most Recent" to find new programs
   - Check response efficiency metrics
   - Look for programs with "Managed" badge (faster triage)

   Bugcrowd:
   - Filter by "New Programs" in the programs list
   - Review "Brief" for scope details
   - Check "Hall of Fame" for competition level

   Intigriti:
   - Review "Program Rules" carefully
   - Check "Leaderboard" for activity level
   - Look for exclusive programs with less competition
   ```

3. Read the policy completely before starting:
   - In-scope vs out-of-scope assets
   - Accepted vulnerability types
   - Testing restrictions (no DoS, no automated scanning, rate limits)
   - Safe harbor provisions
   - Disclosure policy

### Phase 2 -- Reconnaissance Automation

Build automated recon pipelines to find attack surface.

```bash
# Subdomain enumeration
subfinder -d target.com -o subs.txt
amass enum -passive -d target.com -o amass-subs.txt
cat subs.txt amass-subs.txt | sort -u > all-subs.txt

# Resolve and probe live hosts
cat all-subs.txt | httpx -silent -status-code -title \
    -tech-detect -o live-hosts.txt

# Port scanning on live hosts (check program policy first)
nmap -sV -T3 --top-ports 1000 -iL resolved-ips.txt -oA portscan

# Screenshot live hosts for visual review
gowitness file -f live-hosts.txt -P screenshots/

# JavaScript file discovery and analysis
cat live-hosts.txt | waybackurls | grep "\.js$" | sort -u > js-files.txt
cat js-files.txt | while read url; do
    curl -s "$url" | grep -oP '(?<=")[a-zA-Z0-9_/-]+/api/[a-zA-Z0-9_/-]+'
done > api-endpoints.txt

# Technology fingerprinting
whatweb -i live-hosts.txt --log-json=tech-stack.json

# Content discovery
ffuf -w /usr/share/seclists/Discovery/Web-Content/raft-medium-directories.txt \
     -u https://target.com/FUZZ -mc 200,301,302,403 -o ffuf-results.json

# Nuclei scanning (respect rate limits)
nuclei -l live-hosts.txt -severity critical,high -rate-limit 10 \
       -o nuclei-results.txt
```

**Automated daily recon script:**
```bash
#!/bin/bash
# Run nightly to find new subdomains
DOMAIN="$1"
DATE=$(date +%Y%m%d)
OUTDIR="recon/${DOMAIN}/${DATE}"
mkdir -p "$OUTDIR"

subfinder -d "$DOMAIN" -silent > "$OUTDIR/subs.txt"

# Compare with previous results
PREV=$(ls -d "recon/${DOMAIN}"/20* 2>/dev/null | sort | tail -2 | head -1)
if [ -n "$PREV" ]; then
    comm -13 <(sort "$PREV/subs.txt") <(sort "$OUTDIR/subs.txt") > "$OUTDIR/new-subs.txt"
    NEW_COUNT=$(wc -l < "$OUTDIR/new-subs.txt")
    if [ "$NEW_COUNT" -gt 0 ]; then
        echo "[+] $NEW_COUNT new subdomains found for $DOMAIN"
        cat "$OUTDIR/new-subs.txt" | httpx -silent > "$OUTDIR/new-live.txt"
    fi
fi
```

### Phase 3 -- Vulnerability Hunting

Systematically test for high-impact vulnerabilities.

**Priority order (by typical bounty value):**

1. **Remote Code Execution / SSRF**
   ```bash
   # SSRF testing
   # Replace URL parameters with Burp Collaborator or interact.sh
   curl "https://target.com/fetch?url=https://COLLABORATOR_URL"

   # Test internal network access via SSRF
   # Try: http://169.254.169.254/latest/meta-data/ (AWS)
   # Try: http://metadata.google.internal/ (GCP)
   ```

2. **Authentication / Authorization Bypass**
   ```
   - Test IDOR on every endpoint with resource IDs
   - Compare responses between different user roles
   - Test horizontal privilege escalation (user A -> user B data)
   - Test vertical privilege escalation (user -> admin functions)
   - Check JWT for none algorithm, weak secrets
   ```

3. **SQL Injection**
   ```bash
   sqlmap -u "https://target.com/api/users?id=1" --batch --level 3 --risk 2
   # Test manually with time-based payloads
   # ' OR SLEEP(5)-- -
   # ' AND (SELECT * FROM (SELECT(SLEEP(5)))a)-- -
   ```

4. **Cross-Site Scripting (Stored/Reflected)**
   ```bash
   # Reflected XSS hunting with parameter discovery
   paramspider -d target.com -o params.txt
   cat params.txt | kxss | grep -v "Not Vulnerable"

   # Manual testing with context-aware payloads
   # Test every input: search, comments, profile fields, file names
   ```

5. **Business Logic Flaws**
   ```
   - Race conditions (Turbo Intruder for parallel requests)
   - Price manipulation in checkout flows
   - Coupon/discount abuse
   - Account takeover via password reset flaws
   - Email verification bypass
   ```

### Phase 4 -- Avoiding Duplicates

Minimize wasted effort on already-reported issues.

1. Check disclosed reports on the platform before testing
2. Focus on newly added scope or features
3. Hunt for vulnerability chains rather than single issues
4. Test edge cases and unusual input combinations
5. Look at mobile API endpoints (often less tested)
6. Monitor changelog/release notes for new features
7. Test during off-peak hours when fewer hunters are active

```bash
# Monitor for new program features and scope changes
# Set up alerts for target domains
# Check program updates regularly on the platform

# Focus on less-tested areas:
# - Mobile app API endpoints
# - GraphQL endpoints
# - WebSocket connections
# - PDF/document generation features
# - Import/export functionality
# - Email-related features
```

### Phase 5 -- Report Writing

Write clear, reproducible, high-impact reports.

**Report Template:**
```markdown
## Title
[Vulnerability Type] in [Feature] allows [Impact]

## Summary
One-paragraph description of the vulnerability and its business impact.

## Severity
[Critical/High/Medium/Low] - CVSS: X.X

## Steps to Reproduce
1. Navigate to https://target.com/feature
2. Intercept the request with Burp Suite
3. Modify parameter X to value Y
4. Observe [unexpected behavior]

## Impact
Describe real-world impact:
- What data is exposed?
- What actions can an attacker perform?
- How many users are affected?
- What is the business impact?

## Proof of Concept
[Screenshots, HTTP requests/responses, video if needed]

## Remediation
Specific fix recommendations for the development team.

## References
- Relevant CWE ID
- OWASP reference
- Similar public disclosures
```

**Report quality tips:**
- Always include exact HTTP requests and responses
- Use Burp Suite to export request/response pairs
- Include screenshots at every significant step
- Write impact in business terms, not technical jargon
- Test your reproduction steps from scratch before submitting
- Include CVSS score with vector string justification
- Never exaggerate severity; let the evidence speak

### Phase 6 -- Platform Management

Manage submissions and reputation effectively.

```
HackerOne:
- Reputation points affect program invitations
- "Signal" measures report quality
- Respond promptly to triage questions
- Request mediation for disagreements (after good-faith effort)

Bugcrowd:
- Accuracy rating affects priority placement
- Provide additional info proactively during triage
- "Kudos" from programs improve visibility

General:
- Track all submissions in a spreadsheet
- Follow up on stale reports (14-day intervals)
- Be professional in all communications
- Accept N/A gracefully when warranted
- Never publicly disclose without platform approval
```

## Quick Reference

| Hunting Area              | Tools                           | Typical Severity  |
|---------------------------|---------------------------------|-------------------|
| Subdomain takeover        | subjack, can-i-take-over-xyz    | High              |
| SSRF                      | Burp Collaborator, interact.sh  | Critical-High     |
| IDOR                      | Burp Authorize, manual          | High-Medium       |
| SQL Injection             | SQLMap, manual                  | Critical          |
| XSS (Stored)              | Manual, XSStrike                | High-Medium       |
| Authentication bypass     | Manual, Burp                    | Critical-High     |
| Business logic            | Manual, Turbo Intruder          | High-Medium       |
| Information disclosure    | Nuclei, manual                  | Medium-Low        |
| Open redirect             | Manual, Burp                    | Low               |

| Platform    | Report URL                              | Avg. Response Time |
|-------------|-----------------------------------------|--------------------|
| HackerOne   | hackerone.com/reports/new               | 1-7 days           |
| Bugcrowd    | bugcrowd.com/submissions                | 1-5 days           |
| Intigriti   | app.intigriti.com                       | 1-7 days           |

## Recommended Tools

| Tool | Purpose | Install |
|------|---------|---------|
| **subfinder** | Passive subdomain enumeration | `go install github.com/projectdiscovery/subfinder/v2/cmd/subfinder@latest` |
| **httpx** | HTTP probing and tech detection | `go install github.com/projectdiscovery/httpx/cmd/httpx@latest` |
| **nuclei** | Template-based vulnerability scanning | `go install github.com/projectdiscovery/nuclei/v3/cmd/nuclei@latest` |
| **ffuf** | Content discovery and fuzzing | `apt install ffuf` |
| **dalfox** | XSS scanning and parameter analysis | `go install github.com/hahwul/dalfox/v2@latest` |
| **sqlmap** | SQL injection detection and exploitation | `apt install sqlmap` |
| **gau** | Fetch known URLs from archives | `go install github.com/lc/gau/v2/cmd/gau@latest` |
| **waybackurls** | Fetch URLs from Wayback Machine | `go install github.com/tomnomnom/waybackurls@latest` |
| **anew** | Deduplicate results across tools | `go install github.com/tomnomnom/anew@latest` |
| **gf** | Pattern-based grep for vuln params | `go install github.com/tomnomnom/gf@latest` |
| **qsreplace** | Replace query string values for injection | `go install github.com/tomnomnom/qsreplace@latest` |
| **interactsh** | OOB interaction testing (blind XSS/SSRF) | `go install github.com/projectdiscovery/interactsh/cmd/interactsh-client@latest` |

> See `/skills/00-tools-reference/SKILL.md` for full tool documentation.

## Constraints

- Always stay within program scope; out-of-scope testing is unauthorized
- Never perform DoS or destructive testing unless explicitly allowed
- Do not access, modify, or delete other users' data
- Stop testing immediately if you access sensitive user data accidentally
- Respect rate limits specified in program policies
- Do not use automated scanners if the policy prohibits them
- Never chain exploits that affect real user accounts
- Report critical findings immediately; do not stockpile
- Follow responsible disclosure timelines
- Do not publicly disclose until the program authorizes it
