---
name: remediation-guidance
description: >
  Writing effective remediation recommendations, prioritization frameworks
  (risk-based, effort-based), quick wins vs long-term fixes, secure coding
  references, framework-specific remediation (OWASP Cheat Sheets), and
  retesting methodology.
  Use when providing remediation guidance or writing remediation recommendations.
---

# Remediation Guidance

## Purpose

Provide a structured approach for writing clear, actionable remediation
recommendations in penetration test reports. Covers prioritization frameworks,
writing effective fix guidance for different vulnerability types, referencing
secure coding standards, and planning retesting to verify remediation.

## Prerequisites

- Completed vulnerability assessment with findings documented
- Understanding of the client's technology stack and architecture
- Knowledge of the client's development lifecycle and patching cadence
- Access to OWASP Cheat Sheet Series and relevant secure coding guides
- Understanding of the client's risk tolerance and business priorities
- Familiarity with the deployment environment (cloud, on-premise, hybrid)

## Core Workflow

### Phase 1 -- Remediation Recommendation Structure

Write consistent, actionable remediation for each finding.

1. Each remediation recommendation must include:
   ```
   ## Remediation for VULN-001: [Finding Title]

   ### Immediate Action (Quick Fix)
   [What to do right now to reduce risk. Should be implementable
   within hours or a single sprint.]

   ### Recommended Fix (Proper Remediation)
   [The correct long-term fix. May require architectural changes
   or significant development effort.]

   ### Verification Steps
   [How to confirm the fix is effective. Include specific test
   cases the development team can run.]

   ### References
   - [Link to OWASP Cheat Sheet or vendor documentation]
   - [CWE reference]
   ```

2. Remediation language guidelines:
   - Use imperative verbs: "Implement", "Configure", "Replace", "Remove"
   - Be specific: name the exact parameter, header, configuration setting
   - Avoid vague advice: not "improve input validation" but "implement server-side
     allowlist validation for the `user_id` parameter using integer type checking"
   - Include code examples in the client's technology stack when possible
   - State what NOT to do (common anti-patterns) alongside the correct approach

3. Remediation effort estimation:
   ```
   | Effort Level | Definition                              | Typical Time  |
   |--------------|-----------------------------------------|---------------|
   | Low          | Configuration change, single file edit   | < 1 day       |
   | Medium       | Code change in one component             | 1-5 days      |
   | High         | Multi-component or architectural change  | 1-4 weeks     |
   | Very High    | Major redesign or platform migration     | 1+ months     |
   ```

### Phase 2 -- Prioritization Frameworks

Help clients decide what to fix first.

1. **Risk-Based Prioritization** (fix highest risk first):
   ```
   Priority = Severity x Exploitability x Exposure

   | Priority | Criteria                                          |
   |----------|---------------------------------------------------|
   | P1       | Critical/High severity + externally exposed        |
   | P2       | Critical/High severity + internally exposed        |
   | P3       | Medium severity + externally exposed               |
   | P4       | Medium severity + internally exposed               |
   | P5       | Low severity + any exposure                        |
   ```

2. **Effort-Based Prioritization** (maximize risk reduction per effort):
   ```
   Value = Risk Reduction / Remediation Effort

   | Category    | Risk  | Effort | Value  | Action       |
   |-------------|-------|--------|--------|--------------|
   | Quick Wins  | High  | Low    | Best   | Fix first    |
   | Major Fixes | High  | High   | Good   | Plan sprint  |
   | Easy Fixes  | Low   | Low    | OK     | Batch fix    |
   | Defer       | Low   | High   | Low    | Backlog      |
   ```

3. **Combined Prioritization Matrix:**
   ```
   Step 1: Rank by risk (P1-P5)
   Step 2: Within each risk tier, sort by effort (Low first)
   Step 3: Group quick wins (high risk, low effort) as "Wave 1"
   Step 4: Group major fixes as "Wave 2"
   Step 5: Group remaining as "Wave 3"
   ```

4. Present the prioritized remediation roadmap:
   ```
   | Wave | Findings       | Target    | Effort | Risk Reduced |
   |------|----------------|-----------|--------|--------------|
   | 1    | VULN-001, 003  | Week 1-2  | Low    | 60%          |
   | 2    | VULN-002, 005  | Week 3-6  | Medium | 25%          |
   | 3    | VULN-004, 006  | Week 7-12 | High   | 15%          |
   ```

### Phase 3 -- Common Vulnerability Remediation

Specific fix guidance for frequently encountered vulnerabilities.

**SQL Injection:**
- Immediate: Deploy WAF rules to block SQL injection patterns
- Fix: Use parameterized queries/prepared statements exclusively
  ```python
  # Python (psycopg2)
  cursor.execute("SELECT * FROM users WHERE id = %s", (user_id,))

  # Java (PreparedStatement)
  PreparedStatement ps = conn.prepareStatement("SELECT * FROM users WHERE id = ?");
  ps.setInt(1, userId);
  ```
- Reference: OWASP SQL Injection Prevention Cheat Sheet

**Cross-Site Scripting (XSS):**
- Immediate: Implement Content-Security-Policy header
- Fix: Apply context-specific output encoding
  ```python
  # Python (Jinja2) - auto-escaping enabled
  {{ user_input | e }}

  # JavaScript - use textContent instead of innerHTML
  element.textContent = userInput;
  ```
- Fix: Implement CSP with nonce-based script allowlisting:
  ```
  Content-Security-Policy: default-src 'self'; script-src 'nonce-{random}';
  ```
- Reference: OWASP XSS Prevention Cheat Sheet

**Broken Access Control / IDOR:**
- Immediate: Add authorization checks to affected endpoints
- Fix: Implement object-level authorization using indirect references
  ```python
  # Check ownership before returning data
  def get_document(request, doc_id):
      doc = Document.objects.get(id=doc_id)
      if doc.owner != request.user:
          raise PermissionDenied()
      return doc
  ```
- Reference: OWASP Authorization Cheat Sheet

**Security Misconfigurations:**
- Fix: Implement security headers:
  ```
  Strict-Transport-Security: max-age=31536000; includeSubDomains; preload
  Content-Security-Policy: default-src 'self'
  X-Content-Type-Options: nosniff
  X-Frame-Options: DENY
  Referrer-Policy: strict-origin-when-cross-origin
  Permissions-Policy: geolocation=(), camera=(), microphone=()
  ```
- Fix: Disable verbose error messages in production
- Fix: Remove default credentials and unnecessary services

**Cryptographic Failures:**
- Fix: Enforce TLS 1.2+ with strong cipher suites:
  ```
  # Nginx
  ssl_protocols TLSv1.2 TLSv1.3;
  ssl_ciphers ECDHE-ECDSA-AES128-GCM-SHA256:ECDHE-RSA-AES128-GCM-SHA256;
  ssl_prefer_server_ciphers on;
  ```
- Fix: Use bcrypt or Argon2id for password hashing:
  ```python
  # Python
  from argon2 import PasswordHasher
  ph = PasswordHasher()
  hash = ph.hash(password)
  ```

**CSRF:**
- Fix: Implement anti-CSRF tokens in all state-changing forms
- Fix: Use SameSite cookie attribute:
  ```
  Set-Cookie: session=abc123; SameSite=Strict; Secure; HttpOnly
  ```
- Reference: OWASP CSRF Prevention Cheat Sheet

### Phase 4 -- Framework-Specific Remediation References

Map findings to authoritative remediation resources.

1. **OWASP Cheat Sheet Series** (primary reference):
   ```
   | Vulnerability Category       | OWASP Cheat Sheet                          |
   |------------------------------|---------------------------------------------|
   | SQL Injection                | SQL Injection Prevention                    |
   | XSS                         | Cross-Site Scripting Prevention              |
   | CSRF                        | Cross-Site Request Forgery Prevention        |
   | Authentication               | Authentication Cheat Sheet                  |
   | Session Management           | Session Management Cheat Sheet              |
   | Access Control               | Authorization Cheat Sheet                   |
   | Input Validation             | Input Validation Cheat Sheet                |
   | File Upload                  | File Upload Cheat Sheet                     |
   | Cryptography                 | Cryptographic Storage Cheat Sheet           |
   | Error Handling               | Error Handling Cheat Sheet                  |
   | Logging                      | Logging Cheat Sheet                         |
   | API Security                 | REST Security Cheat Sheet                   |
   ```
   Base URL: https://cheatsheetseries.owasp.org/

2. **CIS Benchmarks** for infrastructure hardening:
   - Windows Server, Linux, Cloud (AWS/Azure/GCP), Databases, Web Servers

3. **Vendor-specific hardening guides:**
   - AWS Well-Architected Security Pillar
   - Azure Security Benchmark
   - GCP Security Best Practices
   - Kubernetes CIS Benchmark

### Phase 5 -- Quick Wins Catalog

Common low-effort, high-impact remediation actions.

1. Security header implementation (1-2 hours)
2. Disabling directory listing (15 minutes)
3. Removing server version headers (15 minutes)
4. Enabling HTTPS redirect (30 minutes)
5. Setting cookie security flags (Secure, HttpOnly, SameSite) (30 minutes)
6. Disabling unnecessary HTTP methods (OPTIONS, TRACE) (15 minutes)
7. Implementing rate limiting on authentication endpoints (1-2 hours)
8. Disabling verbose error messages in production (30 minutes)
9. Removing default/test accounts (15 minutes)
10. Updating outdated software with known CVEs (varies)
11. Enabling account lockout after failed login attempts (30 minutes)
12. Implementing CORS with specific origins instead of wildcard (30 minutes)

### Phase 6 -- Retesting Methodology

Plan and execute remediation verification.

1. Retesting scope definition:
   ```
   | Finding ID | Title                    | Fix Applied | Retest Status |
   |------------|--------------------------|-------------|---------------|
   | VULN-001   | SQL Injection in search  | Yes         | Pending       |
   | VULN-002   | IDOR in user API         | Yes         | Pending       |
   | VULN-003   | Missing CSP header       | Partial     | Pending       |
   ```

2. Retesting approach for each finding:
   - Reproduce the original exploit using the same steps documented in the report
   - Verify the fix addresses the root cause, not just the specific test case
   - Test for bypass techniques (encoding, alternate parameters, edge cases)
   - Confirm no new vulnerabilities were introduced by the fix

3. Retesting commands and verification:
   ```
   # Verify security headers
   curl -sI https://target.example.com | grep -iE 'strict-transport|content-security|x-frame'

   # Verify TLS configuration
   nmap --script ssl-enum-ciphers -p 443 target.example.com

   # Verify input validation
   sqlmap -u 'https://target.example.com/search?q=test' --batch --level 3
   ```

4. Retesting status values:
   ```
   | Status       | Definition                                           |
   |--------------|------------------------------------------------------|
   | Fixed        | Vulnerability confirmed remediated                   |
   | Partially Fixed | Some attack vectors mitigated, others remain      |
   | Not Fixed    | Vulnerability still present as originally reported   |
   | Regression   | Previously fixed vulnerability has reappeared        |
   | New Finding  | Remediation introduced a new vulnerability           |
   ```

5. Document retesting results with updated evidence.

### Phase 7 -- Remediation Tracking and Follow-Up

Help clients manage remediation across multiple findings.

1. Provide a remediation tracker template:
   ```
   | ID       | Title          | Severity | Owner   | Status  | Due Date   |
   |----------|----------------|----------|---------|---------|------------|
   | VULN-001 | SQLi in search | Critical | Dev-A   | In Prog | 2026-04-01 |
   | VULN-002 | IDOR in API    | High     | Dev-B   | Fixed   | 2026-04-07 |
   | VULN-003 | Missing CSP    | Medium   | Ops-C   | Open    | 2026-04-21 |
   ```

2. Recommend SLA targets based on severity:
   ```
   | Severity       | Remediation SLA | Retest Window |
   |----------------|-----------------|---------------|
   | Critical       | 7 days          | +3 days       |
   | High           | 30 days         | +7 days       |
   | Medium         | 90 days         | +14 days      |
   | Low            | 180 days        | Next assessment|
   | Informational  | Best effort     | Next assessment|
   ```

3. Offer to schedule a retest engagement after the remediation window.

## Quick Reference

| Vulnerability | Quick Fix | Proper Fix |
|---------------|-----------|------------|
| SQL Injection | WAF rules | Parameterized queries |
| XSS | CSP header | Output encoding + CSP |
| IDOR | Auth check at endpoint | Object-level authorization framework |
| CSRF | SameSite cookies | Anti-CSRF tokens + SameSite |
| Weak TLS | Disable TLS 1.0/1.1 | TLS 1.2+ with strong ciphers |
| Missing headers | Add security headers | Full header policy with CSP |
| Default creds | Change passwords | Remove defaults, enforce policy |
| Info disclosure | Disable verbose errors | Custom error handler |

## Constraints

- Remediation recommendations must be specific to the client's technology stack
- Never recommend "stop using" a technology without providing an alternative
- Code examples should be in the client's primary language/framework
- Do not provide exploit code in remediation sections
- Prioritization must consider the client's business context and resources
- Retesting must use the same methodology as the original test for consistency
- Track and document any findings that the client accepts as risk
- Remediation guidance should reference the latest OWASP resources
- Do not promise that remediation eliminates all risk -- reduce to acceptable levels
- Account for regression risk when recommending code changes
- Consider the impact of remediation on application functionality
