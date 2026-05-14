---
name: responsible-disclosure-guide
description: >
  Vulnerability disclosure process: severity assessment, vendor communication,
  timeline management, coordinated disclosure, safe harbor, legal considerations,
  CVE assignment, write-up publication. Use when planning responsible disclosure
  of web application vulnerabilities.
---

# Responsible Disclosure Guide

## Purpose

Provide a structured guide for responsibly disclosing web application
vulnerabilities to vendors and organizations. This skill covers the full
disclosure lifecycle from initial discovery through coordinated publication,
including severity assessment, communication templates, timeline management,
legal considerations, and CVE assignment procedures.

## Prerequisites

- Confirmed vulnerability with reproducible proof of concept
- Understanding of the vulnerability's impact and scope
- Contact information for the affected vendor/organization
- Secure communication channels (PGP/GPG keys, encrypted email)
- Familiarity with relevant bug bounty program policies (if applicable)
- Legal consultation awareness (jurisdiction-specific laws)
- Patience and professional communication skills

## Core Workflow

### Phase 1 — Vulnerability Verification and Documentation

Confirm the vulnerability and prepare comprehensive documentation before disclosure.

```
Verification Checklist:
  [ ] Vulnerability is reproducible on current version
  [ ] Vulnerability affects a production system or current release
  [ ] Impact is clearly defined (not theoretical or speculative)
  [ ] Proof of concept is minimal and non-destructive
  [ ] No real user data was accessed or exfiltrated
  [ ] Discovery was made in good faith (authorized testing or public-facing)
  [ ] Screenshots and HTTP traffic captured as evidence

Vulnerability Documentation:
  Title: [Clear, descriptive vulnerability title]
  Type: [XSS, SQLi, IDOR, SSRF, etc.]
  Severity: [Critical/High/Medium/Low]
  Affected System: [URL, version, component]
  Description: [Technical explanation]
  Steps to Reproduce:
    1. [Step 1]
    2. [Step 2]
    3. [Step 3]
  Proof of Concept: [Minimal PoC code/commands]
  Impact: [What an attacker could achieve]
  Suggested Fix: [Remediation recommendation]
```

```bash
# Calculate CVSS v3.1 score for severity classification
# Use: https://www.first.org/cvss/calculator/3.1
# Or calculate manually:

# CVSS v3.1 Base Score Components:
# Attack Vector (AV): Network/Adjacent/Local/Physical
# Attack Complexity (AC): Low/High
# Privileges Required (PR): None/Low/High
# User Interaction (UI): None/Required
# Scope (S): Unchanged/Changed
# Confidentiality (C): None/Low/High
# Integrity (I): None/Low/High
# Availability (A): None/Low/High

# Example CVSS string for reflected XSS:
echo "CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:C/C:L/I:L/A:N = 6.1 (Medium)"

# Example CVSS string for SQL injection with data access:
echo "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H = 9.8 (Critical)"

# Severity thresholds:
# 0.0       = None
# 0.1 - 3.9 = Low
# 4.0 - 6.9 = Medium
# 7.0 - 8.9 = High
# 9.0 - 10.0 = Critical

# Sanitize proof of concept
# Remove any real user data
# Ensure PoC is minimal (only demonstrates the vulnerability)
# Ensure PoC is non-destructive (no data modification or deletion)
```

### Phase 2 — Identify Disclosure Channel

Find the appropriate contact for vulnerability reports.

```bash
# Check for security.txt (RFC 9116)
curl -s https://target.example/.well-known/security.txt
# Look for: Contact, Encryption (PGP key), Policy, Preferred-Languages

# Check for bug bounty program
# HackerOne: https://hackerone.com/target
# Bugcrowd: https://bugcrowd.com/target
# Intigriti: https://app.intigriti.com/programs/target
curl -s https://target.example/security
curl -s https://target.example/responsible-disclosure

# Check common security email addresses
# security@target.example
# abuse@target.example
# cert@target.example
# psirt@target.example (Product Security Incident Response Team)

# Check DNS for security contacts
dig target.example TXT | grep -i security

# Search for the organization on:
# - https://www.first.org/members/teams/ (FIRST members)
# - https://vulndb.cyberriskanalytics.com/
# - Company security page / responsible disclosure policy

# If no security contact exists:
# 1. Try info@ or support@ as last resort
# 2. Contact via social media (Twitter/X security team)
# 3. Use CERT/CC as intermediary (https://www.kb.cert.org/vuls/report/)
# 4. Contact national CERT for the vendor's country
```

### Phase 3 — Initial Vendor Communication

Send the initial disclosure report to the vendor.

```
Email Template — Initial Disclosure:

Subject: Security Vulnerability Report — [Brief Description]

Dear [Vendor Security Team / Contact Name],

I am writing to report a security vulnerability I discovered in [product/service name].
I am disclosing this in good faith following responsible disclosure practices.

## Summary
- Vulnerability Type: [e.g., Stored Cross-Site Scripting]
- Severity: [Critical/High/Medium/Low] (CVSS: X.X)
- Affected System: [URL or component]
- Discovery Date: [Date]

## Description
[Clear, concise technical description of the vulnerability]

## Steps to Reproduce
1. Navigate to [URL]
2. Enter [payload] in [field]
3. Submit the form
4. Observe [vulnerability behavior]

## Proof of Concept
[Minimal, non-destructive proof of concept]

## Impact
[What an attacker could achieve by exploiting this vulnerability]

## Suggested Remediation
[Specific fix recommendations]

## Disclosure Timeline
I would like to coordinate disclosure of this vulnerability.
I propose a 90-day disclosure window starting from this notification,
after which I may publish details publicly. I am flexible on timing
if remediation requires additional time.

Please confirm receipt of this report within 5 business days.

Best regards,
[Your Name]
[Your Contact Info]
[PGP Key ID if encrypted]
```

```bash
# Encrypt the report if PGP key is available
# Import vendor's PGP key
gpg --import vendor-security-key.asc

# Encrypt the report
gpg --encrypt --armor --recipient security@target.example \
  vulnerability-report.txt

# Sign the report for authenticity
gpg --sign --armor vulnerability-report.txt

# Send via encrypted email (if supported)
# Or use the vendor's secure submission portal
```

### Phase 4 — Timeline Management

Manage the disclosure timeline professionally.

```
Standard Disclosure Timeline:

Day 0:    Send initial vulnerability report to vendor
Day 1-5:  Wait for vendor acknowledgment
Day 7:    If no acknowledgment, send follow-up
Day 14:   If still no response, escalate (CERT/CC, alternative contacts)
Day 30:   Request status update from vendor
Day 60:   Request status update and expected fix date
Day 90:   Standard disclosure deadline
          - If fixed: publish write-up with vendor coordination
          - If not fixed: publish limited advisory (no exploit details)
Day 120:  Extended deadline (if vendor requested and justified)
          Final publication regardless

Exceptions to Timeline:
  - Actively exploited in the wild: accelerate to 7-14 days
  - Trivial fix (config change): reduce to 30 days
  - Complex architectural issue: extend to 120-180 days with justification
  - Vendor is unresponsive: proceed at 90 days regardless
```

```
Communication Log Template:

Date       | Action                    | Response
-----------|---------------------------|------------------
2026-04-14 | Initial report sent       | -
2026-04-16 | Vendor acknowledged       | Will investigate
2026-04-28 | Status update requested   | In progress
2026-05-15 | Vendor confirms vuln      | Fix ETA: June
2026-06-10 | Vendor deploys fix        | Fixed in v2.1.3
2026-06-15 | Verify fix is effective   | Confirmed
2026-06-20 | Coordinate publication    | Agreed
2026-06-25 | Publish write-up          | CVE-2026-XXXXX
```

### Phase 5 — Legal Considerations and Safe Harbor

Understand legal protections and risks.

```
Legal Frameworks:
  - Computer Fraud and Abuse Act (CFAA) — United States
  - Computer Misuse Act 1990 — United Kingdom
  - EU Directive on Attacks Against Information Systems
  - Country-specific cybercrime laws

Safe Harbor Principles:
  1. Act in good faith and with authorization (or on publicly accessible systems)
  2. Do not access data beyond what is necessary to demonstrate the vulnerability
  3. Do not modify, delete, or exfiltrate data
  4. Do not disrupt service availability
  5. Follow the vendor's responsible disclosure policy
  6. Do not use the vulnerability for personal gain
  7. Provide the vendor reasonable time to fix the issue

Bug Bounty Legal Protections:
  - Many bug bounty programs include safe harbor clauses
  - Read the program policy carefully before testing
  - Stay within the defined scope
  - Follow the program's disclosure rules

Documentation for Legal Protection:
  [ ] Written authorization (if applicable)
  [ ] Bug bounty program terms (screenshot the policy)
  [ ] Timeline of all actions taken
  [ ] Evidence that no data was exfiltrated
  [ ] Evidence that no damage was caused
  [ ] All communication with the vendor
```

### Phase 6 — CVE Assignment and Public Advisory

Request a CVE identifier and prepare public disclosure.

```bash
# Request CVE from MITRE
# For most web application vulnerabilities:
# 1. Fill out the CVE Request Form: https://cveform.mitre.org/
# 2. Or contact the CNA (CVE Numbering Authority) for the vendor

# CVE Request Information Needed:
# - Vulnerability type (CWE classification)
# - Affected product name and version
# - Vendor name
# - Your description of the vulnerability
# - References (advisory URLs, patches)

# Alternatively, some organizations are their own CNA:
# GitHub, Google, Microsoft, Apple, etc. will assign their own CVEs
# The vendor may handle CVE assignment as part of their fix process

# CWE Classification Examples:
# CWE-79:  Cross-Site Scripting (XSS)
# CWE-89:  SQL Injection
# CWE-352: Cross-Site Request Forgery (CSRF)
# CWE-918: Server-Side Request Forgery (SSRF)
# CWE-639: Authorization Bypass Through User-Controlled Key (IDOR)
# CWE-287: Improper Authentication
# CWE-200: Exposure of Sensitive Information

# Public Advisory Template:
echo "
# CVE-2026-XXXXX: [Vulnerability Title]

## Overview
- **CVE ID:** CVE-2026-XXXXX
- **CWE:** CWE-XX
- **CVSS:** X.X (Severity)
- **Affected:** [Product] versions X.X to Y.Y
- **Fixed:** [Product] version Z.Z
- **Vendor Advisory:** [URL]

## Description
[Non-exploitable description of the vulnerability]

## Timeline
- 2026-04-14: Vulnerability reported to vendor
- 2026-04-16: Vendor acknowledged
- 2026-06-10: Fix released in version Z.Z
- 2026-06-25: Public disclosure

## Credit
Discovered by [Your Name]

## References
- Vendor advisory: [URL]
- Fix commit: [URL]
"
```

### Phase 7 — Write-Up Publication

Publish a responsible write-up after the fix is deployed.

```
Write-Up Structure:
  1. Title and CVE reference
  2. Summary (1-2 paragraphs for non-technical audience)
  3. Technical Details:
     - Discovery methodology
     - Vulnerability description
     - Proof of concept (sanitized)
     - Impact analysis
  4. Remediation:
     - How the vendor fixed it
     - Lessons learned
  5. Timeline of disclosure
  6. Acknowledgments

Write-Up Guidelines:
  [ ] Wait until the fix is widely deployed
  [ ] Sanitize all proof-of-concept code (no weaponized exploits)
  [ ] Remove any real user data from examples
  [ ] Give the vendor credit for their response
  [ ] Include the timeline showing good-faith coordination
  [ ] Link to the vendor's advisory
  [ ] Do not publish zero-day exploit code
  [ ] Focus on education and defense, not attack instruction

Publication Channels:
  - Personal blog / website
  - HackerOne Hacktivity (if via HackerOne)
  - GitHub Security Advisories
  - Full Disclosure mailing list (seclists.org)
  - Twitter/X (brief summary with link)
  - Conference presentations (DEF CON, Black Hat, BSides)
```

```bash
# Verify the fix is deployed before publishing
curl -s "https://target.example/previously-vulnerable-endpoint?q=<script>alert(1)</script>" | \
  grep -c "alert"
# Should return 0 (payload is no longer reflected)

# Check the version is updated
curl -sI https://target.example/ | grep -i "x-version\|server"
```

## Quick Reference

| Stage                | Timeline        | Key Action                        |
|----------------------|-----------------|-----------------------------------|
| Discovery            | Day 0           | Document and verify vulnerability |
| Initial Report       | Day 0           | Send to vendor security contact   |
| Acknowledgment       | Day 1-5         | Expect vendor confirmation        |
| Follow-Up            | Day 7           | Re-send if no acknowledgment      |
| Escalation           | Day 14          | Contact CERT/CC if unresponsive   |
| Status Check         | Day 30, 60      | Request update on remediation     |
| Disclosure Deadline  | Day 90          | Standard disclosure window        |
| Extended Deadline    | Day 120-180     | If vendor justifies need          |
| CVE Assignment       | After fix       | Request from MITRE or vendor CNA  |
| Public Write-Up      | After deployment| Publish sanitized advisory        |

## Constraints

- Always follow the vendor's responsible disclosure policy if one exists
- Do not publish exploit details before the fix is widely deployed
- Do not threaten the vendor with disclosure to pressure for bug bounty payment
- Respect embargo requests if they are reasonable and time-bound
- Do not disclose vulnerabilities found during authorized penetration tests without client approval
- Bug bounty findings are governed by the program's disclosure policy
- Some jurisdictions may not have safe harbor protections — seek legal advice if uncertain
- Do not use vulnerability discovery as leverage for employment or business relationships
- Keep all communications professional and factual
- If the vendor is hostile or threatening, consult a lawyer before proceeding
- Never sell vulnerability information to threat actors or gray-market brokers
