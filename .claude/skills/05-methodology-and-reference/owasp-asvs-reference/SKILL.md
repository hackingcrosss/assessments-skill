---
name: owasp-asvs-reference
description: >
  OWASP Application Security Verification Standard levels 1-3, verification
  requirements per category, mapping ASVS to testing techniques, compliance
  checklist. Use when following OWASP ASVS for structured web application
  security verification.
---

# OWASP ASVS Reference

## Purpose

Provide a practical reference for applying the OWASP Application Security
Verification Standard (ASVS) during web application security assessments.
This skill maps ASVS verification levels 1-3 to concrete testing techniques,
tools, and commands so testers can systematically verify compliance across
all fourteen ASVS categories.

## Prerequisites

- Familiarity with OWASP ASVS v4.0.3 documentation
- Web proxy tool (Burp Suite, Caido, or OWASP ZAP) configured
- Access to the target application with appropriate authorization
- Credentials for at least two distinct user roles
- cURL, httpie, or similar HTTP client installed
- Python 3.x for custom verification scripts

## Core Workflow

### Phase 1 — Determine Verification Level

Select the appropriate ASVS level based on the application risk profile.

- **Level 1 (Opportunistic):** Low-value applications, minimum baseline, automated checks.
- **Level 2 (Standard):** Applications handling sensitive data, most business applications.
- **Level 3 (Advanced):** Critical applications — healthcare, finance, military, high-trust systems.

Map the engagement scope to a level:

```
Level 1: ~70 verification requirements  (automated + light manual)
Level 2: ~160 verification requirements (thorough manual testing)
Level 3: ~190 verification requirements (code review + architecture review)
```

Document the agreed level in the engagement scope before proceeding.

### Phase 2 — Category Inventory and Prioritization

ASVS v4.0.3 has 14 categories. Inventory which apply to the target:

| # | Category                            | L1 | L2 | L3 |
|---|-------------------------------------|----|----|----|
| V1 | Architecture, Design, Threat Model | -  | Y  | Y  |
| V2 | Authentication                     | Y  | Y  | Y  |
| V3 | Session Management                 | Y  | Y  | Y  |
| V4 | Access Control                     | Y  | Y  | Y  |
| V5 | Validation, Sanitization, Encoding | Y  | Y  | Y  |
| V6 | Stored Cryptography                | -  | Y  | Y  |
| V7 | Error Handling and Logging         | Y  | Y  | Y  |
| V8 | Data Protection                    | Y  | Y  | Y  |
| V9 | Communication                      | Y  | Y  | Y  |
| V10| Malicious Code                     | -  | -  | Y  |
| V11| Business Logic                     | Y  | Y  | Y  |
| V12| Files and Resources                | Y  | Y  | Y  |
| V13| API and Web Service                | Y  | Y  | Y  |
| V14| Configuration                      | Y  | Y  | Y  |

Prioritize categories with the largest attack surface first.

### Phase 3 — Authentication Verification (V2)

Test V2 requirements systematically:

```bash
# V2.1 — Password Security: Test minimum password length enforcement
curl -s -X POST https://target.example/api/register \
  -H "Content-Type: application/json" \
  -d '{"username":"testuser","password":"short"}' | jq .

# V2.1.1 — Verify passwords >= 12 characters required (L1/L2/L3)
# V2.1.2 — Verify passwords >= 64 characters allowed
curl -s -X POST https://target.example/api/register \
  -H "Content-Type: application/json" \
  -d '{"username":"testuser","password":"'"$(python3 -c "print('A'*65)")"'"}' | jq .

# V2.2 — Anti-automation: Check for rate limiting on login
for i in $(seq 1 20); do
  curl -s -o /dev/null -w "%{http_code}" -X POST https://target.example/api/login \
    -d '{"username":"admin","password":"wrong'$i'"}'
  echo " attempt $i"
done

# V2.5 — Credential Recovery: Test password reset token entropy
curl -s -X POST https://target.example/api/forgot-password \
  -d '{"email":"test@example.com"}' | jq .
```

Verify MFA enforcement (V2.8-V2.9) for Level 2 and above.

### Phase 4 — Session and Access Control (V3, V4)

```bash
# V3.2 — Session Binding: Verify session token changes after login
# Capture pre-auth cookie, then post-auth cookie, compare
PRE=$(curl -s -c - https://target.example/login | grep -i session)
POST=$(curl -s -c - -X POST https://target.example/login \
  -d 'user=test&pass=test' | grep -i session)
echo "Pre:  $PRE"
echo "Post: $POST"

# V3.4 — Cookie attributes: Check Secure, HttpOnly, SameSite
curl -sI https://target.example/login | grep -i set-cookie

# V4.1 — Access Control: Verify horizontal privilege separation
# Authenticate as User A, attempt to access User B resources
TOKEN_A="<user_a_token>"
curl -s -H "Authorization: Bearer $TOKEN_A" \
  https://target.example/api/users/user_b_id/profile | jq .

# V4.2 — Verify vertical privilege escalation blocked
TOKEN_USER="<normal_user_token>"
curl -s -H "Authorization: Bearer $TOKEN_USER" \
  https://target.example/api/admin/users | jq .
```

### Phase 5 — Input Validation and Cryptography (V5, V6)

```bash
# V5.1 — Input Validation: Test for injection in all input vectors
# SQLi basic test
curl -s "https://target.example/search?q=test'+OR+1=1--" | head -50

# V5.3 — Output Encoding: Check for reflected XSS
curl -s "https://target.example/search?q=<script>alert(1)</script>" | \
  grep -c "<script>alert"

# V6.2 — Verify TLS configuration (Level 2+)
nmap --script ssl-enum-ciphers -p 443 target.example

# V6.3 — Verify no weak algorithms in use
openssl s_client -connect target.example:443 2>/dev/null | \
  openssl x509 -noout -text | grep -E "Signature Algorithm|Public-Key"
```

### Phase 6 — Error Handling, Data Protection, Business Logic (V7, V8, V11, V12)

```bash
# V7.1 — Error Handling: Verify no stack traces or debug info in production
curl -s "https://target.example/nonexistent-path-xyz" | \
  grep -iE "stack trace|exception|error in|debug|traceback|at line"

# V7.1.1 — Verify application uses a generic error message
curl -s -X POST https://target.example/api/data \
  -H "Content-Type: application/json" \
  -d '{"invalid json' | head -20

# V7.2 — Verify errors do not reveal system details
curl -s "https://target.example/api/users/999999999" | \
  grep -iE "mysql|postgres|oracle|mssql|sqlite|mongodb|internal server"

# V7.4 — Logging: Verify security-relevant events are logged
# Test failed login and check if the event is recorded
curl -s -X POST https://target.example/api/login \
  -d '{"username":"admin","password":"wrong"}'
# Ask client to verify this appears in security logs

# V8.1 — Data Protection: Verify sensitive data is not cached
curl -sI https://target.example/api/account/profile | \
  grep -iE "cache-control|pragma|expires"
# Should include: Cache-Control: no-store or no-cache

# V8.2 — Verify sensitive data is not stored in browser storage
# Use browser DevTools to check localStorage and sessionStorage

# V8.3 — Verify sensitive form fields disable autocomplete
curl -s https://target.example/login | \
  grep -iE 'autocomplete="off"|autocomplete="new-password"'

# V11.1 — Business Logic: Verify business flow integrity
# Test order of operations — can steps be skipped?
# Example: Skip payment step and go directly to order confirmation
curl -s -X POST https://target.example/api/orders/confirm \
  -H "Authorization: Bearer $TOKEN" \
  -H "Content-Type: application/json" \
  -d '{"order_id":"test123"}' | jq .

# V12.1 — File Upload: Verify uploaded files are validated
echo "test" > test.txt
curl -s -X POST https://target.example/api/upload \
  -F "file=@test.txt" -H "Authorization: Bearer $TOKEN" | jq .

# V12.3 — Verify uploaded files are not stored in web root
# or are served with Content-Disposition: attachment
```

### Phase 7 — Communication, Configuration, API (V9, V13, V14)

```bash
# V9.1 — TLS for all connections
# Check HSTS header
curl -sI https://target.example/ | grep -i strict-transport

# V9.1.2 — Verify TLS 1.2+ is enforced
testssl.sh --protocols https://target.example

# V9.2 — Verify no mixed content
curl -s https://target.example/ | grep -oP 'http://[^"]+' | head -20

# V13.1 — API input validation: Test with unexpected content types
curl -s -X POST https://target.example/api/data \
  -H "Content-Type: application/xml" \
  -d '<test>payload</test>' | jq .

# V13.2 — Verify API rate limiting is enforced
for i in $(seq 1 50); do
  CODE=$(curl -s -o /dev/null -w "%{http_code}" \
    https://target.example/api/data \
    -H "Authorization: Bearer $TOKEN")
  [ "$CODE" = "429" ] && echo "Rate limited at $i" && break
done

# V14.2 — Verify security headers present
curl -sI https://target.example/ | grep -iE \
  "x-content-type|x-frame-options|content-security|referrer-policy"

# V14.3 — Verify debug headers not present in production
curl -sI https://target.example/ | grep -iE \
  "x-debug|x-powered-by|server:|x-aspnet-version|x-runtime"

# V14.5 — Verify HTTP method restrictions
for METHOD in PUT DELETE PATCH TRACE OPTIONS; do
  CODE=$(curl -s -o /dev/null -w "%{http_code}" -X $METHOD https://target.example/)
  echo "$METHOD: $CODE"
done
```

### Phase 8 — Compliance Mapping and Reporting

For each ASVS requirement tested, record:

1. **Requirement ID** — e.g., V2.1.1
2. **Verification Level** — L1, L2, or L3
3. **Status** — Pass, Fail, N/A, or Partial
4. **Evidence** — Screenshot, HTTP request/response, tool output
5. **Remediation** — If Fail, provide specific fix guidance

Generate a compliance matrix:

```
Requirement | Level | Status  | Evidence   | Notes
V2.1.1      | L1    | PASS    | screenshot | Min 12 chars enforced
V2.1.2      | L1    | FAIL    | curl log   | Max 50 chars, should be 64+
V2.2.1      | L1    | PASS    | curl log   | Rate limiting after 10 attempts
V3.2.1      | L1    | PASS    | proxy log  | Token rotates on auth
V3.4.1      | L1    | FAIL    | curl log   | Missing SameSite attribute
V4.1.1      | L1    | FAIL    | curl log   | IDOR on /api/users/{id}
V5.1.1      | L1    | PASS    | sqlmap log | No SQLi found in search param
V7.1.1      | L1    | FAIL    | curl log   | Stack trace in 500 response
V8.1.1      | L1    | PASS    | curl log   | Cache-Control: no-store present
V9.1.1      | L1    | PASS    | testssl    | TLS 1.2+ only, HSTS present
V13.1.1     | L1    | FAIL    | curl log   | API accepts XML unexpectedly
V14.2.1     | L1    | PASS    | curl log   | All security headers present
```

Summarize compliance by category:

```
Category                  | Total | Pass | Fail | N/A | Partial | % Pass
V2 Authentication         |   15  |  12  |   2  |  0  |    1    |   80%
V3 Session Management     |   10  |   8  |   1  |  0  |    1    |   80%
V4 Access Control         |   12  |  10  |   2  |  0  |    0    |   83%
V5 Input Validation       |   18  |  15  |   3  |  0  |    0    |   83%
...
TOTAL                     |  120  |  95  |  18  |  3  |    4    |   79%
```

## Quick Reference

| ASVS Category       | Key Tools                          | Primary Technique         |
|----------------------|------------------------------------|---------------------------|
| V2 Authentication    | Burp Intruder, hydra, curl         | Brute-force, policy check |
| V3 Session Mgmt      | Burp Sequencer, curl               | Token entropy analysis    |
| V4 Access Control    | Burp Autorize, curl                | Role-switching requests   |
| V5 Input Validation  | sqlmap, XSS payloads, curl         | Injection testing         |
| V6 Cryptography      | nmap ssl-enum, testssl.sh          | Cipher/cert analysis      |
| V7 Error Handling    | ffuf, curl                         | Error triggering          |
| V8 Data Protection   | Burp, browser DevTools             | Storage inspection        |
| V9 Communication     | testssl.sh, curl                   | TLS verification          |
| V13 API Security     | Postman, curl, nuclei              | API-specific fuzzing      |
| V14 Configuration    | nikto, curl, nmap                  | Header/config checks      |

## Constraints

- Always verify you have written authorization before testing
- ASVS level must be agreed with the client before starting
- Level 3 requires source code access; do not attempt without it
- Do not brute-force production accounts — use test accounts only
- Rate-limit testing must respect the engagement rules of engagement
- Record all evidence contemporaneously; do not reconstruct after the fact
- ASVS is a verification standard, not a penetration testing methodology — pair with WSTG for full coverage
- Some V10 (Malicious Code) checks require secure code review, not black-box testing
- Ensure compliance matrix is delivered even for partial assessments
