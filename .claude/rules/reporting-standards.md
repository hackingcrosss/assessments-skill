# Reporting Standards

## Finding Format

Every security finding must follow this structure:

```markdown
### [SEVERITY] Finding Title

**CVSS Score**: X.X (AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H)
**CWE**: CWE-XXX -- Name
**Affected Component**: URL, endpoint, file:line, or function
**Status**: Confirmed | Suspected | Requires Verification

#### Description
What the vulnerability is, in one paragraph.

#### Impact
What an attacker can achieve. Be specific about data types, access levels, or systems affected.

#### Steps to Reproduce
1. Numbered, copy-paste-ready reproduction steps
2. Include exact URLs, payloads, and parameters
3. Note any prerequisites (authentication, specific state)

#### Evidence
Link to evidence files or inline HTTP request/response logs.

#### Remediation
Specific fix with code examples. Reference secure coding patterns where applicable.

#### References
- OWASP link
- CWE link
- Relevant CVE if applicable
```

## Severity Calibration

| Severity | CVSS Range | Examples |
|----------|-----------|----------|
| Critical | 9.0-10.0 | RCE, auth bypass, mass data breach, full system compromise |
| High | 7.0-8.9 | Significant data access, privilege escalation, stored XSS with impact |
| Medium | 4.0-6.9 | Limited data exposure, CSRF on sensitive actions, information disclosure |
| Low | 0.1-3.9 | Minor information leak, missing headers, verbose errors |
| Informational | N/A | Best practice recommendations, defense-in-depth suggestions |

## Report Structure

Final reports follow this structure:
1. Executive Summary (1 page, business audience)
2. Scope and Methodology
3. Findings Summary (table sorted by severity)
4. Detailed Findings (using the format above)
5. Remediation Roadmap (prioritized by severity and effort)
6. Appendices (tool output, full evidence, methodology references)
