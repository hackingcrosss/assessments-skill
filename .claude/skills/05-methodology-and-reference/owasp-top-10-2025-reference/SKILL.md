---
name: owasp-top-10-2025-reference
description: >
  OWASP Top 10 2025 quick reference covering A01-Broken Access Control,
  A02-Security Misconfiguration, A03-Software Supply Chain Failures,
  A04-Cryptographic Failures, A05-Injection, A06-Insecure Design,
  A07-Authentication Failures, A08-Software/Data Integrity Failures,
  A09-Security Logging Failures, A10-Mishandling Exceptional Conditions.
  Use when referencing OWASP Top 10 2025 categories or mapping findings.
---

# OWASP Top 10 2025 Reference

## Purpose

Provide a concise reference for the OWASP Top 10 2025 vulnerability categories
to support penetration testers in mapping findings, structuring test plans, and
communicating risk using the industry's most recognized web application security
framework. Each category includes a description, common examples, testing
approaches, and remediation guidance.

## Prerequisites

- Familiarity with web application security testing fundamentals
- Access to the target application for testing
- Proxy tool (Burp Suite, OWASP ZAP) configured
- Understanding of the target application's technology stack
- Current OWASP Testing Guide for detailed test procedures

## Core Workflow

### Phase 1 -- A01: Broken Access Control

The most critical web application risk. Access control enforces policy so users
cannot act outside their intended permissions.

**Common Vulnerabilities:**
- IDOR (Insecure Direct Object References) -- accessing other users' data by
  modifying identifiers in requests
- Missing function-level access control -- accessing admin endpoints as a regular user
- CORS misconfiguration allowing unauthorized cross-origin access
- Bypassing access control by modifying URL parameters, API requests, or internal state
- Horizontal privilege escalation (accessing peer accounts)
- Vertical privilege escalation (accessing higher-privilege functions)
- Metadata manipulation (JWT, cookies, hidden fields)

**Testing Approach:**
1. Map all endpoints and their required authorization levels
2. Test each endpoint with different user roles (unauthenticated, low-priv, admin)
3. Modify object references (IDs, filenames) to access other users' resources
4. Test forced browsing to admin or restricted paths
5. Verify CORS headers with crafted Origin values

**Remediation:**
- Implement server-side access control checks on every request
- Deny by default -- require explicit grants for each resource
- Use indirect object references (UUIDs, mapped tokens)
- Implement proper CORS configuration with specific allowed origins
- Log and alert on access control failures

### Phase 2 -- A02: Security Misconfiguration

Insecure default configurations, incomplete setups, open cloud storage,
misconfigured HTTP headers, and verbose error messages.

**Common Vulnerabilities:**
- Default credentials on admin interfaces
- Unnecessary services, ports, or features enabled
- Missing security headers (CSP, HSTS, X-Frame-Options)
- Directory listing enabled
- Verbose error messages exposing stack traces
- Outdated or unpatched software
- Permissive cloud storage bucket policies (S3, GCS, Azure Blob)
- XML External Entity (XXE) processing enabled by default

**Testing Approach:**
1. Scan for default credentials on management interfaces
2. Check HTTP response headers for security headers
3. Test for directory listing on web servers
4. Trigger error conditions and analyze error messages
5. Review cloud storage permissions
6. Scan for unnecessary open ports and services

**Remediation:**
- Implement a hardening process applied to all environments
- Remove default accounts and credentials
- Implement all recommended security headers
- Disable directory listing, verbose errors, and unnecessary features
- Automate configuration auditing across environments

### Phase 3 -- A03: Software Supply Chain Failures

Risks related to third-party components, dependencies, build pipelines, and
software distribution -- an expansion covering the full software supply chain.

**Common Vulnerabilities:**
- Using components with known CVEs
- Dependency confusion attacks
- Compromised CI/CD pipelines
- Malicious packages in registries (typosquatting)
- Lack of Software Bill of Materials (SBOM)
- Unsigned or unverified software updates
- Vulnerable transitive dependencies

**Testing Approach:**
1. Run dependency scanners against the application:
   ```
   npm audit
   pip-audit
   mvn dependency-check:check
   trivy fs --scanners vuln .
   ```
2. Check for known CVEs in identified components
3. Verify integrity of downloaded packages and updates
4. Review CI/CD pipeline security configuration
5. Assess dependency pinning and lock file usage

**Remediation:**
- Maintain an inventory of all dependencies (SBOM)
- Implement automated dependency scanning in CI/CD
- Pin dependency versions and verify checksums
- Monitor advisories for all third-party components
- Implement least-privilege for CI/CD pipeline access

### Phase 4 -- A04: Cryptographic Failures

Previously "Sensitive Data Exposure." Focuses on failures related to
cryptography that lead to exposure of sensitive data.

**Common Vulnerabilities:**
- Transmitting data in cleartext (HTTP, FTP, SMTP without TLS)
- Using weak or deprecated algorithms (MD5, SHA1, DES, RC4)
- Hardcoded or default encryption keys
- Missing TLS or weak TLS configuration
- Improper certificate validation
- Storing passwords in plain text or with reversible encryption
- Using ECB mode or other insecure cipher modes

**Testing Approach:**
1. Test TLS configuration:
   ```
   nmap --script ssl-enum-ciphers -p 443 target.example.com
   testssl.sh target.example.com
   ```
2. Check for cleartext transmission of sensitive data
3. Verify password storage mechanisms (hashing algorithm, salt)
4. Inspect for hardcoded credentials or keys in client-side code
5. Test certificate validation in mobile/thick clients

**Remediation:**
- Enforce TLS 1.2+ for all data in transit
- Use strong algorithms: AES-256-GCM, SHA-256+, RSA-2048+
- Store passwords with bcrypt, scrypt, or Argon2id
- Do not hardcode keys -- use key management systems
- Implement HSTS with preloading

### Phase 5 -- A05: Injection

Code injection attacks where untrusted data is sent to an interpreter as part
of a command or query.

**Common Vulnerabilities:**
- SQL injection (classic, blind, second-order)
- NoSQL injection (MongoDB, CouchDB operators)
- OS command injection
- LDAP injection
- XSS (Cross-Site Scripting) -- HTML/JavaScript injection
- Server-Side Template Injection (SSTI)
- Header injection (CRLF, Host header)
- Expression Language injection

**Testing Approach:**
1. Identify all user input points (parameters, headers, cookies, file uploads)
2. Test for SQL injection:
   ```
   sqlmap -u 'https://target/page?param=value' --batch --level 3
   ```
3. Test for XSS with context-specific payloads
4. Test for command injection with time-based and out-of-band techniques
5. Test for SSTI with template syntax probes (`{{7*7}}`, `${7*7}`)

**Remediation:**
- Use parameterized queries/prepared statements for all database access
- Implement context-aware output encoding for XSS prevention
- Use allowlist input validation
- Apply least privilege to database and OS accounts
- Use safe APIs that avoid direct interpreter use

### Phase 6 -- A06: Insecure Design

Flaws in architecture and design that cannot be fixed by perfect implementation.
Represents the shift-left movement in security.

**Common Vulnerabilities:**
- Missing threat modeling leading to unaddressed attack surfaces
- Lack of rate limiting on sensitive operations
- No account lockout mechanism
- Trusting client-side validation only
- Missing business logic controls (negative quantities, race conditions)
- Insecure password recovery flows
- Lack of multi-factor authentication on critical functions

**Testing Approach:**
1. Review application architecture for trust boundary violations
2. Test business logic flows for abuse scenarios
3. Test rate limiting on authentication and sensitive endpoints
4. Verify server-side validation mirrors client-side controls
5. Test for race conditions in critical operations

**Remediation:**
- Implement threat modeling during design phase
- Use secure design patterns (defense in depth, least privilege)
- Implement rate limiting and fraud detection
- Require server-side validation for all inputs
- Use secure design references (OWASP ASVS, SAMM)

### Phase 7 -- A07: Authentication Failures

Weaknesses in identification and authentication mechanisms.

**Common Vulnerabilities:**
- Credential stuffing (no brute-force protection)
- Default or weak passwords permitted
- Broken password recovery mechanisms
- Missing or ineffective MFA
- Session IDs in URLs
- Session fixation
- Insufficient session invalidation on logout

**Testing Approach:**
1. Test password policy enforcement
2. Test account lockout and rate limiting
3. Test session management (fixation, invalidation, timeout)
4. Test MFA bypass techniques
5. Test password reset flow for vulnerabilities

**Remediation:**
- Implement MFA for all users
- Enforce strong password policies with breach database checking
- Implement account lockout with progressive delays
- Use secure session management (random IDs, proper invalidation)
- Log and alert on authentication anomalies

### Phase 8 -- A08: Software and Data Integrity Failures

Assumptions about software updates, critical data, and CI/CD pipelines
without verifying integrity.

**Common Vulnerabilities:**
- Insecure deserialization (Java, PHP, .NET, Python)
- Auto-update without integrity verification
- CI/CD pipeline manipulation
- Unsigned code or packages
- Object modification through mass assignment

**Testing Approach:**
1. Identify serialized data in requests (Java serialized objects, PHP serialized strings)
2. Test deserialization with crafted payloads (ysoserial, phpggc)
3. Check for mass assignment by adding extra parameters
4. Verify software update integrity mechanisms
5. Review CI/CD pipeline access controls

**Remediation:**
- Implement digital signatures for software and data integrity
- Validate serialized data from untrusted sources
- Secure CI/CD pipelines with access controls and audit logging
- Use allowlists for mass assignment (explicit attribute binding)

### Phase 9 -- A09: Security Logging and Monitoring Failures

Insufficient logging, monitoring, and alerting that allows attacks to proceed
undetected.

**Common Vulnerabilities:**
- Authentication events not logged
- Failed access control not logged or alerted
- Logs not protected from tampering
- No real-time alerting on suspicious activity
- Insufficient log detail for forensic investigation
- Logs stored only locally (lost if system compromised)

**Testing Approach:**
1. Verify that authentication success/failure is logged
2. Check that access control violations generate log entries
3. Test whether log injection is possible
4. Verify log integrity protection
5. Assess alerting and monitoring coverage

**Remediation:**
- Log all authentication, access control, and input validation failures
- Use structured logging with sufficient context
- Forward logs to centralized SIEM
- Implement real-time alerting rules for attack patterns
- Protect log integrity with append-only storage or signatures

### Phase 10 -- A10: Mishandling Exceptional Conditions

New in 2025. Failures in error handling, exception management, and unexpected
conditions that lead to security vulnerabilities.

**Common Vulnerabilities:**
- Unhandled exceptions revealing stack traces or internal paths
- Error messages disclosing technology stack or version information
- Fail-open behavior (granting access when an error occurs)
- Resource exhaustion from unhandled edge cases
- Inconsistent error handling across the application
- Race conditions in exception handling paths
- Denial of service through crafted input triggering exceptions

**Testing Approach:**
1. Send malformed input to all endpoints and analyze error responses
2. Test boundary conditions (empty values, very long strings, special characters)
3. Test for fail-open behavior by disrupting backend services
4. Send concurrent requests to test race conditions in error paths
5. Verify error responses do not leak sensitive information

**Remediation:**
- Implement global exception handlers with generic error messages
- Ensure fail-closed behavior (deny access on error by default)
- Handle all expected and unexpected input gracefully
- Test exception handling paths explicitly
- Monitor and alert on elevated error rates

## Quick Reference

| Category | Risk Area | Key Test |
|----------|-----------|----------|
| A01 | Broken Access Control | Test endpoints with different user roles |
| A02 | Security Misconfiguration | Check headers, defaults, error messages |
| A03 | Supply Chain Failures | Scan dependencies for known CVEs |
| A04 | Cryptographic Failures | Test TLS config, check data in transit |
| A05 | Injection | Test all input points with injection payloads |
| A06 | Insecure Design | Review architecture, test business logic |
| A07 | Authentication Failures | Test password policy, session mgmt, MFA |
| A08 | Integrity Failures | Test deserialization, mass assignment |
| A09 | Logging Failures | Verify events are logged and monitored |
| A10 | Exceptional Conditions | Send malformed input, check error handling |

| CWE Mapping (Key Examples) | OWASP Category |
|-----------------------------|----------------|
| CWE-200 Information Exposure | A02, A10 |
| CWE-284 Improper Access Control | A01 |
| CWE-287 Improper Authentication | A07 |
| CWE-311 Missing Encryption | A04 |
| CWE-502 Deserialization | A08 |
| CWE-79 XSS | A05 |
| CWE-89 SQL Injection | A05 |
| CWE-918 SSRF | A05 |

## Constraints

- The OWASP Top 10 is a broad awareness document, not a comprehensive testing standard
- For detailed testing requirements, use OWASP ASVS (Application Security Verification Standard)
- Map findings to the most specific applicable category
- Some findings may span multiple OWASP categories -- choose the primary one
- The 2025 list reflects current threat landscape -- do not use outdated versions
- Category numbering indicates prevalence ranking, not necessarily severity
- Client reports should reference specific CWEs alongside OWASP categories
- Use OWASP Testing Guide v4.2+ for detailed test procedures per category
- Some categories overlap (e.g., XXE can be A02 or A05 depending on context)
- The Top 10 is updated periodically -- verify you are using the current version
