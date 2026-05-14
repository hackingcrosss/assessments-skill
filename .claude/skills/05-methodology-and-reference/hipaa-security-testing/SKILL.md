---
name: hipaa-security-testing
description: HIPAA security assessment methodology, testing ePHI access controls, audit log verification, encryption testing (at rest and in transit), authentication and session management for healthcare apps, HIPAA-specific findings format. Use when performing HIPAA security assessments.
---

# HIPAA Security Testing

## Purpose

Provide a structured methodology for conducting security assessments aligned with HIPAA Security Rule requirements. Covers testing of administrative, physical, and technical safeguards for electronic protected health information (ePHI). Ensures assessments address access controls, audit controls, integrity controls, transmission security, and authentication mechanisms specific to healthcare environments.

## Prerequisites

- Written authorization from covered entity or business associate
- Understanding of the organization's ePHI data flows and system inventory
- Copy of the organization's HIPAA risk assessment (if available)
- Network diagrams showing ePHI storage, processing, and transmission paths
- List of applications and systems handling ePHI
- Business Associate Agreements (BAAs) for in-scope third parties
- Testing tools: Nmap, Burp Suite, vulnerability scanner, SSL/TLS testing tools
- Familiarity with 45 CFR Part 164 (Security Rule) requirements

## Core Workflow

### Phase 1 - ePHI Scope Identification

1. Identify all systems that create, receive, maintain, or transmit ePHI
2. Map data flows from creation through storage, transmission, and disposal
3. Identify all user roles with access to ePHI
4. Document third-party systems and integrations handling ePHI

```
# ePHI system inventory categories:
#
# Electronic Health Record (EHR) systems:
# - Epic, Cerner, Allscripts, athenahealth
# - Custom EMR/EHR applications
# - Patient portal systems
#
# Clinical systems:
# - Picture Archiving (PACS/DICOM)
# - Laboratory Information Systems (LIS)
# - Pharmacy management systems
# - Medical device interfaces
#
# Administrative systems:
# - Billing and claims processing
# - Insurance verification systems
# - Scheduling systems with patient data
# - Help desk/ticketing with ePHI
#
# Communication systems:
# - Secure messaging platforms
# - Fax servers (electronic fax)
# - Email systems transmitting ePHI
# - Telehealth/telemedicine platforms
#
# Infrastructure:
# - Databases storing ePHI
# - File servers and shares
# - Backup and disaster recovery systems
# - Cloud services (AWS, Azure, GCP) hosting ePHI
#
# Data flow documentation should include:
# - Source system -> transmission method -> destination system
# - Encryption status at each stage
# - User roles accessing data at each point
# - Retention periods and disposal methods
```

### Phase 2 - Access Control Testing (§164.312(a))

1. Test user authentication mechanisms for ePHI systems
2. Verify role-based access control implementation
3. Test for unauthorized access to ePHI across user roles
4. Validate automatic logoff and session management

```bash
# Authentication testing for healthcare applications:

# Test password policies on ePHI systems
# HIPAA requires: unique user identification (§164.312(a)(2)(i))
# Check for:
# - Individual accounts (no shared/generic accounts)
# - Password complexity requirements
# - Account lockout policies
# - Multi-factor authentication (recommended, not required by rule)

# Test emergency access procedures (§164.312(a)(2)(ii))
# Verify break-the-glass functionality:
# - Can emergency access be triggered?
# - Is emergency access logged and auditable?
# - Are alerts generated for emergency access events?
# - Is there a review process for emergency access usage?

# Role-based access testing:
# For each role (physician, nurse, admin, billing, IT):
# 1. Attempt to access ePHI outside role scope
# 2. Attempt to access other providers' patient records
# 3. Attempt to access VIP/restricted patient records
# 4. Test minimum necessary principle enforcement

# Session management testing:
# - Test automatic logoff timer (§164.312(a)(2)(iii))
# - Verify session timeout on clinical workstations
# - Test session fixation and hijacking
# - Check for persistent sessions after logout
# - Test concurrent session controls

# Burp Suite for web-based EHR/patient portals:
# 1. Map all authenticated endpoints
# 2. Test horizontal privilege escalation (patient A accessing patient B data)
# 3. Test vertical privilege escalation (patient accessing provider functions)
# 4. Test IDOR on patient record identifiers
# 5. Check API endpoints for authorization enforcement
```

### Phase 3 - Audit Control Testing (§164.312(b))

1. Verify audit logging is enabled on all ePHI systems
2. Test log completeness for CRUD operations on ePHI
3. Validate log integrity and tamper protection
4. Confirm log review processes and alerting

```bash
# Audit log verification:

# Check what events are being logged:
# Required events for ePHI systems:
# - User login/logout (successful and failed)
# - ePHI access (read/view operations)
# - ePHI modification (create/update/delete)
# - Permission changes
# - System administrator actions
# - Emergency access invocations
# - Export/print/download of ePHI

# Verify log content includes:
# - User identity (who)
# - Action performed (what)
# - Date and time (when)
# - Patient record identifier (which record)
# - Source system/IP address (where)
# - Success or failure (outcome)

# Test log integrity:
# - Can logs be modified by administrators?
# - Are logs forwarded to a centralized SIEM?
# - Is there write-once storage for compliance logs?
# - Are log timestamps synchronized (NTP)?

# Test log retention:
# - HIPAA requires 6-year retention for policies/procedures
# - Verify actual log retention meets organizational policy
# - Check backup and archival of historical logs

# Database audit testing (example for SQL Server):
# Verify SQL Server Audit is configured
# Check for C2 audit mode or Extended Events
# Verify SELECT auditing on ePHI tables
# Test: SELECT from ePHI table, verify log entry created

# Application audit testing:
# Perform CRUD operations on test patient record
# Verify each operation generates audit log entry
# Check audit trail is visible to compliance officers
```

### Phase 4 - Transmission Security Testing (§164.312(e))

1. Test encryption of ePHI in transit across all transmission paths
2. Validate TLS configuration on all ePHI-handling services
3. Test for cleartext ePHI transmission on the network
4. Verify email encryption for ePHI communications

```bash
# TLS/SSL testing on ePHI systems:
testssl.sh --quiet https://ehr.target.com | tee tls_ehr_results.txt
testssl.sh --quiet https://portal.target.com | tee tls_portal_results.txt

# Check all ePHI-handling ports for encryption:
nmap -sV --script ssl-enum-ciphers -p 443,8443,1433,3306,5432,389,636 \
  ePHI_HOSTS -oA tls_scan_results

# Test for unencrypted ePHI transmission:
# - HTTP (port 80) serving ePHI applications
# - Unencrypted database connections
# - LDAP (port 389) vs LDAPS (port 636)
# - FTP vs SFTP for file transfers
# - Telnet vs SSH for system management
# - Unencrypted SMTP for ePHI email

# HL7/FHIR interface testing:
# - Check HL7 MLLP connections for TLS wrapping
# - Test FHIR API endpoints for HTTPS enforcement
# - Verify DICOM connections use TLS
# - Check lab interfaces for encrypted transport

# Network capture for cleartext ePHI:
# (Only on authorized network segments)
tcpdump -i eth0 -w capture.pcap -c 10000 'port not 443 and port not 22'
# Analyze capture for ePHI patterns:
# - Patient names, DOB, SSN, MRN
# - Medical record numbers
# - Diagnosis codes (ICD-10)
# - Insurance/billing information

# Email encryption testing:
# - Verify TLS for SMTP between mail servers
# - Test S/MIME or PGP for ePHI email
# - Check for DLP rules preventing unencrypted ePHI email
# - Test secure messaging portal functionality
```

### Phase 5 - Integrity Controls Testing (§164.312(c))

1. Test mechanisms protecting ePHI from improper alteration
2. Validate input validation on ePHI fields
3. Test database integrity controls
4. Verify backup integrity and recovery procedures

```bash
# Data integrity testing:

# Test input validation on clinical data fields:
# - Patient demographics (name, DOB, SSN, MRN)
# - Clinical notes (free text fields)
# - Medication orders (dosage, frequency)
# - Lab results (reference ranges, values)
# - Diagnosis codes (ICD-10 validation)

# SQL injection testing on ePHI databases:
sqlmap -u "https://app.target.com/patient?id=123" \
  --cookie="session=COOKIE" --level=2 --risk=1 \
  --batch --technique=BEUSTQ

# Test for mass assignment on patient records:
# Attempt to modify read-only fields via API
# - Modify patient MRN
# - Change audit trail entries
# - Alter diagnosis or treatment records
# - Modify provider attribution on records

# Check database integrity mechanisms:
# - Referential integrity constraints
# - Check constraints on clinical values
# - Trigger-based validation
# - Digital signatures on critical records

# Backup integrity testing:
# - Verify backup encryption
# - Test restoration of ePHI from backup
# - Confirm backup access controls
# - Validate offsite backup security
```

### Phase 6 - Authentication Testing (§164.312(d))

1. Test entity authentication across all ePHI access points
2. Verify identity proofing for patient portal enrollment
3. Test device authentication for medical devices
4. Validate service-to-service authentication

```bash
# Patient portal authentication testing:
# - Test enrollment identity verification process
# - Test password reset workflow (knowledge-based auth)
# - Test MFA implementation if present
# - Check for credential stuffing protections
# - Test account enumeration via registration/reset
# - Verify CAPTCHA or rate limiting on login

# Provider authentication testing:
# - Test single sign-on (SSO) integration
# - Test smart card / PIV authentication if used
# - Verify badge-based workstation login
# - Test proximity card timeout and logoff
# - Check for cached credentials on shared workstations

# API authentication testing:
# - Test OAuth/OIDC implementation for FHIR APIs
# - Verify SMART on FHIR authorization
# - Test API key management
# - Check for unauthenticated API endpoints
# - Test token expiration and refresh

# Medical device authentication:
# - Check for default credentials on devices
# - Test network authentication of medical devices
# - Verify device certificate validation
# - Test for unauthenticated management interfaces
# - Check DICOM service authentication
```

### Phase 7 - HIPAA-Specific Reporting

1. Map all findings to specific HIPAA Security Rule sections
2. Rate findings based on risk to ePHI confidentiality, integrity, and availability
3. Document required vs. addressable implementation specifications
4. Provide remediation recommendations with compliance context

```
# HIPAA security assessment report structure:
#
# 1. Executive Summary
#    - Overall ePHI security posture
#    - Critical findings summary
#    - Compliance gap overview
#
# 2. Scope and Methodology
#    - Systems and data flows tested
#    - Testing methodology (aligned with NIST SP 800-66)
#    - Testing dates and tester qualifications
#
# 3. Findings Format:
#    Finding ID: HIPAA-[number]
#    Title: [descriptive title]
#    HIPAA Reference: §164.312(x)(y) - [specification name]
#    Specification Type: Required / Addressable
#    Risk Level: Critical / High / Medium / Low
#    Description: [detailed finding]
#    Evidence: [screenshots, command output]
#    Impact to ePHI: [CIA impact description]
#    Remediation: [specific steps]
#    Timeline: [recommended remediation timeframe]
#
# 4. Compliance Mapping Matrix
#    | HIPAA Section | Requirement | Status | Finding Ref |
#    | §164.312(a)(1) | Access Control | Partial | HIPAA-001 |
#    | §164.312(b) | Audit Controls | Pass | N/A |
#    | ... | ... | ... | ... |
#
# 5. Risk Rating Methodology
#    - Based on likelihood and impact to ePHI
#    - Aligned with NIST SP 800-30 risk assessment
#    - Considers both technical and compliance risk
#
# 6. Remediation Roadmap
#    - Prioritized action items
#    - Quick wins vs. long-term improvements
#    - Budget considerations for addressable specifications
```

## Quick Reference

| Item | Detail |
|------|--------|
| HIPAA Security Rule | 45 CFR Part 164, Subpart C |
| Key Sections | §164.312 (Technical Safeguards) |
| Access Control | §164.312(a) - Required |
| Audit Controls | §164.312(b) - Required |
| Integrity | §164.312(c)(1) - Required |
| Authentication | §164.312(d) - Required |
| Transmission Security | §164.312(e)(1) - Required |
| Encryption at Rest | §164.312(a)(2)(iv) - Addressable |
| Encryption in Transit | §164.312(e)(2)(ii) - Addressable |
| Risk Assessment Standard | NIST SP 800-66 Rev2 / SP 800-30 |
| Breach Notification | 60 days for breaches affecting 500+ individuals |
| Penalty Range | $100 to $50,000 per violation, max $1.5M per category/year |

## Constraints

- Never access, copy, or exfiltrate real patient ePHI during testing
- Use synthetic or de-identified test data whenever possible
- Coordinate testing windows to avoid disruption to clinical operations
- Never test systems actively involved in patient care without clinical staff awareness
- Immediately report any confirmed ePHI breach to the covered entity's privacy officer
- Never store ePHI captured during testing on unauthorized systems
- Ensure all testing evidence containing ePHI is encrypted and securely disposed of after reporting
- Comply with minimum necessary standard when accessing systems during testing
- Do not disrupt clinical workflows or patient care delivery systems
- Coordinate with biomedical engineering before testing any medical devices
