# VRC Finding Classification Skill

This skill provides the **exact decision logic** for mapping a security finding to the Euronext VRC (Vulnerability Rating and Categorization) spreadsheet columns. Every value MUST match an entry from the dropdown lists in the VRC template. Free-form text is never acceptable in dropdown columns.

---

## Column Reference (Findings sheet)

| Col | Header | Type | Source |
|-----|--------|------|--------|
| B | Category2 | Dropdown | Support!E41:E50 |
| C | Sub-Category | Dropdown | INDIRECT from Category2 |
| D | Severity | **FORMULA** | Do not write |
| E | Column1 | **FORMULA** | Do not write |
| F | Final Severity | **FORMULA** | Do not write |
| G | Column2 | **FORMULA** | Do not write |
| H | Name | Free text | Finding title |
| I | High Level description | Free text | One-paragraph description |
| J | Remediation Summary | Free text | Semicolon-separated recommendations |
| K | Mitigation Effort | Dropdown | `High`, `Medium`, `Low` |
| L | Attack Vector | Dropdown | Support!B2:B5 |
| M | User Interaction | Dropdown | Support!B6:B8 |
| N | Privilege Required | Dropdown | Support!B9:B11 |
| O | Attack Complexity | Dropdown | Support!B12:B13 |
| P | Attack Requirements | Dropdown | Support!B14:B15 |
| Q | Score (EoE) | **FORMULA** | Do not write |
| R | Ease of Exploitation | **FORMULA** | Do not write |
| S | Exposition | Dropdown | Support!G3:J3 |
| T | Likelihood | **FORMULA** | Do not write |
| U | Confidentiality | Dropdown | `High`, `Medium`, `Low` |
| V | Integrity | Dropdown | `High`, `Medium`, `Low` |
| W | Availability | Dropdown | `High`, `Medium`, `Low` |
| X | Data Classification | Dropdown | Support!B81:B83 |
| Y | Business Criticality | Dropdown | Support!B84:B87 |
| Z | CIA Triad Result | **FORMULA** | Do not write |
| AA | Impact | Dropdown | Support!F15:F19 |

---

## Column B: Category2

Choose the **one** category that best describes the vulnerability class.

| Value | Use when the finding involves |
|-------|-------------------------------|
| `Access Controls` | Authentication flaws, authorization bypass, credential issues, broken access control |
| `Known Vulnerabilities` | Outdated software, known CVEs in third-party components |
| `Application Level` | Injection (SQLi, XSS, SSTI, CMDi), CSRF, SSRF, path traversal, session handling, IDOR, business logic, deserialization |
| `Cryptography` | Weak ciphers, insecure TLS, broken hashing, missing encryption |
| `Data Exposure` | Information disclosure, sensitive data in responses, directory listing, debug info, error messages |
| `Availability` | DoS, resource exhaustion, brute force, rate limiting |
| `Insufficient Logging and Monitoring` | Missing WAF, no IDS/IPS, no logging, no traffic monitoring |
| `Privilege` | Privilege escalation (vertical/horizontal), memory corruption |
| `Components with known Vulnerabilities` | Vulnerable libraries (when no specific CVE) |
| `Other` | Misconfigurations, findings that don't fit above categories |

### Decision tiebreakers

- **SQLi that leaks data** → `Application Level` (the attack class), not `Data Exposure` (the consequence)
- **Hardcoded credentials** → `Access Controls`, not `Application Level`
- **Debug console exposed** → `Data Exposure` (information exposure is the primary risk)
- **Missing rate limiting on login** → `Application Level` > `Session Handling`
- **Insecure cookies** → `Application Level` > `Session Handling`
- **Privilege escalation via broken authz** → `Access Controls` > `Broken Access Control`
- **Privilege escalation via memory corruption** → `Privilege`

---

## Column C: Sub-Category

Must match a value from the named range corresponding to the chosen Category2. Use `INDIRECT(SUBSTITUTE(B," ","_"))` in Excel.

### Access Controls
| Value | Use when |
|-------|----------|
| `Weak Credentials` | Weak password policy, default passwords, guessable credentials |
| `Hardcoded Credentials` | Secrets in source code, config files, or environment variables |
| `Missing Access Control` | No authentication on endpoints, unauthenticated access to protected resources |
| `Broken Access Control` | IDOR, horizontal/vertical privilege escalation via authz bypass |
| `Other` | Access control issues not covered above |

### Application Level
| Value | Use when |
|-------|----------|
| `SQL Injection` | Any SQLi variant (UNION, blind, error-based, second-order) |
| `Cross Site Scripting` | Reflected, stored, or DOM-based XSS |
| `Cross Site Request Forgery` | Missing or bypassable CSRF protection |
| `Remote command execution` | OS command injection, SSTI leading to RCE, deserialization RCE, code injection |
| `Path Transversal` | LFI, RFI, directory traversal, arbitrary file read/write |
| `External XML Entity Injection` | XXE, SSRF via XML parser |
| `Session Handling` | Session fixation, insecure session tokens, session not invalidated, insecure cookies, missing rate limiting on auth |
| `Insecure Direct Object References` | IDOR (when categorized under Application Level) |
| `Application Logic/Flow` | Business logic flaws, race conditions, workflow bypass |
| `Other` | Clickjacking, missing security headers, misconfigurations, other app-level issues |

### Data Exposure
| Value | Use when |
|-------|----------|
| `Information Disclosure` | Server version disclosure, error messages leaking internals, debug console, username enumeration |
| `Sensitive Data Exposure` | Credentials in plaintext, PII exposure, API keys in responses |
| `Other` | Data exposure not covered above |

### Cryptography
| Value | Use when |
|-------|----------|
| `Weak Ciphers` | Weak TLS ciphers, obsolete protocols (SSLv3, TLS 1.0) |
| `Other` | Insecure hashing (MD5/SHA1 for passwords), missing encryption |

### Known Vulnerabilities
| Value | Use when |
|-------|----------|
| `Outdated Software Versions` | Known CVE in identified component version |
| `Other` | Vulnerable component without specific CVE |

### Availability
| Value | Use when |
|-------|----------|
| `Denial-of-Service` | Resource exhaustion, application crash |
| `Brute force` | Unrestricted brute force (when primary impact is availability) |
| `Other` | Other availability issues |

### Insufficient Logging and Monitoring
| Value | Use when |
|-------|----------|
| `No IDS/IPS` | Missing intrusion detection/prevention |
| `No Traffic Tapping` | No network monitoring |
| `No Web Application Firewall` | Missing WAF |

### Privilege
| Value | Use when |
|-------|----------|
| `Escalation of privileges` | Vertical or horizontal privilege escalation |
| `Memory Corruption` | Buffer overflow, use-after-free, heap spray |
| `Other` | Other privilege-related issues |

### Other
| Value | Use when |
|-------|----------|
| `Misconfiguration` | Server/application misconfiguration |
| `Components with known Vulnerabilities` | Vulnerable components (when Category2 = Other) |
| `Other` | Anything else |

---

## Column L: Attack Vector

**EXACT** dropdown values and decision logic:

| VRC Value | Score | CVSS Equivalent | Choose when |
|-----------|-------|-----------------|-------------|
| `Remote` | 5 | AV:N | Exploitable over the network (HTTP, TCP/IP). **Default for all web findings** |
| `Adjacent network` | 3 | AV:A | Requires same network segment (ARP spoofing, Bluetooth, Wi-Fi) |
| `Local` | 2 | AV:L | Requires local system access (local file read, privilege escalation from shell) |
| `Physical` | 1 | AV:P | Requires physical access to the device |

> **Rule**: If the finding is exploitable via an HTTP request, always use `Remote`.

---

## Column M: User Interaction

| VRC Value | Score | CVSS Equivalent | Choose when |
|-----------|-------|-----------------|-------------|
| `None` | 5 | UI:N | Attacker exploits directly, no victim action needed. **Default for server-side vulns** |
| `Passive` | 3 | UI:R (passive) | Victim must visit a page or click a link (reflected XSS, CSRF, clickjacking) |
| `Active` | 1 | UI:R (active) | Victim must perform a specific complex action (install software, change settings) |

> **Rule**: Stored XSS = `None` (victim just visits the page). Reflected XSS / CSRF = `Passive`. Social engineering = `Active`.

---

## Column N: Privilege Required

| VRC Value | Score | CVSS Equivalent | Choose when |
|-----------|-------|-----------------|-------------|
| `No privilege` | 5 | PR:N | No authentication needed. **Default for unauthenticated findings** |
| `Standard privilege` | 2 | PR:L | Requires a regular user account |
| `Administrator privilege` | 1 | PR:H | Requires admin/root access |

> **Rule**: If the vulnerable endpoint has no auth check, use `No privilege` even if the app has authentication elsewhere.

---

## Column O: Attack Complexity

| VRC Value | Score | CVSS Equivalent | Choose when |
|-----------|-------|-----------------|-------------|
| `Low pre-requirements` | 5 | AC:L | Exploit is straightforward, repeatable, no special conditions. **Default** |
| `Highly complex to exploit` | 1 | AC:H | Requires race condition, MITM, specific configuration, or chaining multiple vulnerabilities |

> **Rule**: If a single curl/browser request triggers the vuln, it's `Low pre-requirements`.

---

## Column P: Attack Requirements

| VRC Value | Score | Choose when |
|-----------|-------|-------------|
| `None` | 1 | No special prerequisites beyond network access. **Default** |
| `Exists` | 5 | Specific preconditions required: target must be in a specific state, specific library version, MITM position, or prior information gathering needed |

> **Rule**: `Exists` raises the EoE denominator (makes exploitation appear harder). Only use when there is a genuine precondition beyond normal access.

---

## Column S: Exposition

Set **once per assessment** based on the target's exposure. All findings in the same assessment share this value.

| VRC Value | Choose when |
|-----------|-------------|
| `Internet` | Public-facing application, accessible from the internet |
| `Extranet` | Partner/client-facing, accessible from external trusted networks |
| `Internal network` | Internal corporate network only |
| `Limited number of users` | Restricted access, small user base, isolated system |

> **Rule**: If the intake says "Production Environment: yes" and the target is a web app, default to `Internet`.

---

## Columns U, V, W: Confidentiality, Integrity, Availability

Rate each CIA dimension **independently** based on the worst-case impact of THIS specific finding.

| VRC Value | Score | CVSS Equivalent | Meaning |
|-----------|-------|-----------------|---------|
| `High` | 1 | C:H / I:H / A:H | Total loss of confidentiality/integrity/availability |
| `Medium` | 3 | C:L / I:L / A:L | Partial or limited impact |
| `Low` | 5 | C:N / I:N / A:N | No meaningful impact on this dimension |

### CVSS to VRC CIA mapping

| CVSS | VRC | Rationale |
|------|-----|-----------|
| C:H | `High` | All data readable (SQLi dump, file read, RCE) |
| C:L | `Medium` | Partial data (enumeration, limited disclosure) |
| C:N | `Low` | No confidentiality impact |
| I:H | `High` | Arbitrary data modification (RCE, SQLi write, auth bypass to admin) |
| I:L | `Medium` | Limited modification (stored XSS, CSRF on non-critical action) |
| I:N | `Low` | No integrity impact |
| A:H | `High` | Full service disruption (RCE → shutdown, DoS) |
| A:L | `Medium` | Partial disruption (resource exhaustion, degraded performance) |
| A:N | `Low` | No availability impact |

### Quick reference by finding type

| Finding Type | C | I | A |
|-------------|---|---|---|
| RCE (command injection, SSTI, deserialization) | High | High | High |
| SQLi (UNION/blind, full dump) | High | High | Low |
| SQLi (auth bypass only) | High | High | Low |
| SQLi (blind, limited extraction) | High | Low | Low |
| Path traversal (read-only) | High | Low | Low |
| Stored XSS | High | Low | Low |
| Reflected XSS | Low | Low | Low |
| CSRF on sensitive action | High | High | Low |
| IDOR (read-only) | High | Low | Low |
| Missing security headers | Low | Low | Low |
| Information disclosure | Low-Medium | Low | Low |
| Hardcoded credentials | High | High | High |
| Insecure password storage | High | Low | Low |
| Session issues | High | Low | Low |
| Clickjacking | Low | Low | Low |

---

## Column X: Data Classification

Set **once per assessment** from the intake. All findings share this value.

| VRC Value | Score | Choose when |
|-----------|-------|-------------|
| `Restricted` | 1 | Handles PII, financial data, health records, classified information |
| `Internal / Confidential` | 3 | Internal business data, non-public APIs, employee data. **Default for Euronext apps** |
| `Public` | 5 | Publicly available information only |

---

## Column Y: Business Criticality

Set **once per assessment** from the intake. All findings share this value.

| VRC Value | Score | Choose when |
|-----------|-------|-------------|
| `Critical` | 2 | Core business system, trading platform, payment processing |
| `Important` | 3 | Business-supporting system, internal tools with broad impact. **Default** |
| `Medium` | 4 | Departmental tool, limited business impact |
| `Low` | 5 | Non-critical, experimental, or sandbox system |

---

## Column K: Mitigation Effort

| VRC Value | Choose when |
|-----------|-------------|
| `Low` | Fix is a configuration change, adding a header, updating a library, or a one-line code fix |
| `Medium` | Fix requires moderate code changes, refactoring a component, or deploying a new control |
| `High` | Fix requires architectural changes, rewriting a major component, or long-term migration |

---

## Column AA: Impact

This is a **manual input** that drives the Severity formula. It should be consistent with the CIA Triad Result (column Z) which is auto-computed from columns U-Y.

### Decision logic based on CIA Result

The CIA Result formula computes: `AVERAGE(C_score, I_score, A_score, DataClass_score, BizCrit_score)`

Lower score = higher impact (scores: High=1, Medium=3, Low=5).

| CIA Result Range | Impact Value | Typical Profile |
|-----------------|--------------|-----------------|
| 1.0 - 1.8 | `Major` | C:H + I:H + A:H (full compromise) |
| 1.8 - 2.6 | `Significant` | C:H + I:H + A:L or two High + one Medium |
| 2.6 - 3.4 | `Moderate` | Mixed High/Medium/Low, or C:H + I:L + A:L |
| 3.4 - 4.2 | `Minor` | Mostly Low with one Medium, limited impact |
| 4.2 - 5.0 | `Insignificant` | C:L + I:L + A:L (no meaningful impact) |

### Quick reference by finding type

| Finding Type | Impact |
|-------------|--------|
| RCE (unauthenticated, as root) | `Major` |
| SQLi (full database dump) | `Major` |
| Auth bypass (full admin access) | `Major` |
| Hardcoded credentials (admin) | `Major` |
| Stored XSS with session hijacking | `Moderate` |
| CSRF on sensitive action | `Significant` |
| Path traversal (read-only) | `Moderate` |
| IDOR (user data access) | `Moderate` |
| Reflected XSS | `Minor` |
| Missing security headers | `Minor` |
| Information disclosure (versions) | `Minor` |
| Clickjacking | `Minor` |
| Username enumeration | `Minor` |

> **Rule**: When in doubt, compute the CIA Result mentally and use the threshold table. The Impact you choose and the CIA Result (Z) should be coherent -- if CIA Result says 1.8, Impact should be `Major`, not `Minor`.

---

## Formula Chain (read-only -- for understanding)

The formulas compute the final severity through this chain:

```
Step 1: EoE Score (Q) = AVERAGE(AV_score, UI_score, PR_score, AC_score)
        ↓
Step 2: EoE Label (R) = Easy (≥4.5) | Medium (>3) | Difficult (>2) | Very Difficult (≤2)
        ↓
Step 3: Likelihood (T) = TbLikelihood[EoE Label, Exposition]
        ↓                                              ↑ Column S
Step 4: Severity (D) = TbSeverity[Impact, Likelihood]
        ↓                          ↑ Column AA
Step 5: Final Severity (F) = TableSeverities[Severity, Business Criticality]
                                                        ↑ Column Y
```

### TbLikelihood: EoE Label × Exposition → Likelihood

| EoE \ Exposition | Limited users | Internal | Extranet | Internet |
|-----------------|---------------|----------|----------|----------|
| Easy | Likely | Likely | Almost certain | Almost certain |
| Medium | Possible | Likely | Likely | Almost certain |
| Difficult | Unlikely | Possible | Likely | Likely |
| Very Difficult | Almost never | Unlikely | Possible | Likely |

### TbSeverity: Impact × Likelihood → Base Severity

| Impact \ Likelihood | Almost never | Unlikely | Possible | Likely | Almost certain |
|--------------------|--------------|----------|----------|--------|----------------|
| Major | Medium | Medium | High | High | Critical |
| Significant | Low | Medium | Medium | High | High |
| Moderate | Low | Medium | Medium | Medium | High |
| Minor | Low | Low | Medium | Medium | Medium |
| Insignificant | Informational | Low | Low | Low | Medium |

### TableSeverities: Base Severity × Business Criticality → Final Severity

| Severity \ Criticality | Critical | Important | Medium | Low |
|------------------------|----------|-----------|--------|-----|
| Critical | Critical | Critical | Critical | Critical |
| High | Critical | High | High | High |
| Medium | High | High | Medium | Medium |
| Low | Medium | Medium | Medium | Low |

---

## Severity Guardrails (Exposition-based)

These rules override the formula output. Apply them as a final sanity check after computing Final Severity.

| Exposition | Forbidden Final Severity | Rationale | Action |
|-----------|-------------------------|-----------|--------|
| `Internet` | `Low` | An internet-exposed application carries inherent risk — no confirmed finding should be rated Low | Escalate to `Medium` |
| `Limited number of users` or `Internal network` | `Critical` | A non-exposed application cannot justify Critical — the limited reachability caps the risk | Downgrade to `High` |

### How to apply

1. Compute the Final Severity normally through the formula chain (Steps 1-5).
2. Check the Exposition (column S) against the table above.
3. If the computed Final Severity is forbidden for that Exposition, adjust it to the value in the Action column.
4. When adjusting, add a note in the review explaining the override (e.g., "Final Severity escalated from Low to Medium — internet-exposed application").

> **Rule**: These guardrails apply to **Final Severity only**, not to Base Severity. The formula cells (D, F) in Excel will still show the raw computed value — the reviewer must flag the override in the VRC Reviewed Findings output.

---

## H, I, J: Free Text Columns

### Column H: Name (Finding Title)

- Keep under 80 characters
- Format: `[Vulnerability Type] [allows/enables] [Impact] [via/on Component]`
- Examples:
  - `OS Command Injection Allows Root-Level RCE via /ping`
  - `SQL Injection Enables Full Database Dump via Product Search`
  - `Missing Security Headers on All HTTP Responses`

### Column I: High Level Description

- One paragraph, 2-4 sentences maximum
- Describe WHAT the vulnerability is, WHERE it exists, and WHY it's exploitable
- Do not include reproduction steps or evidence

### Column J: Remediation Summary

- Semicolon-separated list of specific fixes
- Start each with an action verb
- Example: `Replace os.popen() with subprocess.run() using argument lists; Run application as non-root user; Deploy WAF as defense-in-depth`
