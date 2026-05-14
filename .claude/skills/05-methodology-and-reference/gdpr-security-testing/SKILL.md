---
name: gdpr-security-testing
description: GDPR data protection assessment, testing data subject rights implementation, consent mechanism testing, data minimization verification, cross-border data transfer analysis, privacy by design evaluation, DPIA security testing. Use when performing GDPR-related security assessments.
---

# GDPR Security Testing

## Purpose

Provide a structured methodology for conducting security assessments that evaluate GDPR compliance from a technical perspective. Covers testing data subject rights implementation, consent mechanisms, data minimization, cross-border transfer safeguards, privacy by design principles, and Data Protection Impact Assessment (DPIA) security controls. Bridges the gap between legal compliance requirements and technical security testing.

## Prerequisites

- Written authorization from the data controller or processor
- Record of Processing Activities (ROPA) or data inventory for in-scope systems
- Data flow diagrams showing personal data movement across systems and borders
- List of applications processing personal data (especially special category data)
- Privacy policy and cookie/consent policy documents
- DPIA documents for high-risk processing activities (if available)
- Testing tools: Burp Suite, browser developer tools, network analysis tools
- Understanding of GDPR Articles 5, 6, 12-22, 25, 32, 35, and 44-49

## Core Workflow

### Phase 1 - Personal Data Mapping and Scope

1. Identify all personal data categories processed by in-scope systems
2. Map data flows from collection through processing, storage, and deletion
3. Identify cross-border data transfers and legal bases
4. Determine which systems process special category data (Article 9)

```
# Personal data categories to identify:
#
# Standard personal data:
# - Name, email, phone, address
# - IP address, cookie identifiers, device IDs
# - Account credentials and authentication data
# - Financial data (payment details, bank accounts)
# - Employment data (job title, salary, performance)
# - Location data (GPS, IP geolocation)
#
# Special category data (Article 9):
# - Racial or ethnic origin
# - Political opinions
# - Religious or philosophical beliefs
# - Trade union membership
# - Genetic data
# - Biometric data (for identification)
# - Health data
# - Sex life or sexual orientation
#
# Data flow documentation:
# For each processing activity:
# - What personal data is collected?
# - Legal basis for processing (Art 6(1)(a-f))
# - Where is it stored? (systems, databases, cloud services)
# - Who has access? (roles, third parties)
# - Is it transferred outside EEA? (if so, what safeguards?)
# - What is the retention period?
# - How is it deleted/anonymized?
```

### Phase 2 - Consent Mechanism Testing (Articles 6-7)

1. Test consent collection interfaces for GDPR compliance
2. Verify consent is freely given, specific, informed, and unambiguous
3. Test consent withdrawal mechanisms
4. Validate consent records and audit trails

```bash
# Cookie consent banner testing:
# Use browser developer tools and Burp Suite

# Test 1: Pre-consent cookie behavior
# Clear all cookies, visit site, check cookies set BEFORE consent
# Non-essential cookies set before consent = violation
document.cookie  # Check in browser console before interacting with banner

# Test 2: Consent granularity
# Verify users can accept/reject individual cookie categories:
# - Strictly necessary (no consent needed)
# - Analytics/performance
# - Functional
# - Marketing/advertising
# - Third-party cookies
# "Accept all" and "Reject all" should be equally prominent

# Test 3: Consent withdrawal
# Accept cookies, then withdraw consent
# Verify: previously set cookies are actually deleted
# Check: third-party tracking stops after withdrawal
# Monitor network requests before and after withdrawal

# Test 4: Dark patterns detection
# Check for:
# - Pre-checked consent boxes (violation of Art 7)
# - "Accept" button more prominent than "Reject"
# - Confusing language or double negatives
# - Required consent for non-essential processing
# - Bundled consent (all-or-nothing)
# - Consent wall blocking access to service

# Test 5: Consent for marketing communications
# - Is there separate opt-in for email marketing?
# - Can users unsubscribe easily (every email)?
# - Is consent recorded with timestamp and scope?
# - Test unsubscribe link functionality

# Burp Suite analysis:
# 1. Intercept traffic before and after consent
# 2. Compare third-party requests (analytics, ads, tracking pixels)
# 3. Check for tracking without consent
# 4. Verify consent cookie values match user choices
```

### Phase 3 - Data Subject Rights Testing (Articles 12-22)

1. Test right of access (Article 15) - Subject Access Request (SAR)
2. Test right to rectification (Article 16)
3. Test right to erasure (Article 17) - Right to be forgotten
4. Test right to data portability (Article 20)

```bash
# Right of Access testing (Article 15):
# Submit SAR through available channels:
# - In-app self-service portal
# - Email request to DPO/privacy team
# - Web form submission
#
# Verify response includes:
# - All personal data held about the subject
# - Processing purposes
# - Categories of data
# - Recipients of data
# - Retention periods
# - Source of data (if not collected directly)
# - Automated decision-making information
# Response deadline: 1 month (extendable to 3 months for complex requests)
#
# Technical tests:
# - Can users export their data from the application?
# - Is the export complete (all data categories)?
# - Is the export in a machine-readable format?
# - Does the export include data from all integrated systems?

# Right to Erasure testing (Article 17):
# Submit deletion request and verify:
# 1. Primary database records deleted/anonymized
# 2. Backup systems - verify deletion propagates (or note retention schedule)
# 3. Third-party systems - verify deletion request forwarded
# 4. Search engine delisting (if applicable)
# 5. Logs containing personal data - verify handling
#
# Technical verification:
# - Search databases for residual personal data after deletion
# - Check cached data, CDN caches, search indexes
# - Verify API responses no longer return deleted data
# - Check analytics systems for residual data
# - Verify associated files (uploads, attachments) are deleted

# Right to Portability testing (Article 20):
# Request data in portable format:
# - Verify format is structured, commonly used, machine-readable
# - Common formats: JSON, CSV, XML
# - Verify data can be imported to another service
# - Test direct transfer to another controller (if offered)

# Right to Rectification testing (Article 16):
# - Submit corrections through available interfaces
# - Verify corrections propagate to all systems
# - Check that third parties are notified of corrections
# - Verify audit trail of changes
```

### Phase 4 - Data Minimization and Storage Limitation Testing (Article 5)

1. Analyze data collection forms for unnecessary fields
2. Test retention periods and automated deletion
3. Verify data anonymization and pseudonymization implementations
4. Check for excessive data in logs, backups, and analytics

```bash
# Data minimization analysis:

# Review registration and data collection forms:
# - Are all collected fields necessary for stated purpose?
# - Are optional vs. required fields clearly marked?
# - Is sensitive data collected only when strictly necessary?
# - Compare collected data against stated processing purposes

# API response analysis for excessive data:
# Intercept API responses with Burp Suite
# Check for personal data fields not displayed in UI but returned in API
# Example: API returns full DOB, address, phone when only name is needed
# This violates data minimization principle

# Retention period testing:
# - Create test accounts with known creation dates
# - Wait beyond stated retention period (or check existing aged accounts)
# - Verify data is deleted/anonymized per retention schedule
# - Check for retention policy enforcement automation
# - Verify deleted accounts cannot be restored

# Log analysis for personal data:
# Check application logs for personal data exposure:
# - Usernames and email addresses in access logs
# - IP addresses with user correlation
# - Request parameters containing personal data
# - Error messages exposing personal data
# - Debug logs with full request/response bodies

# Pseudonymization verification:
# - Verify pseudonymized data cannot be re-identified without additional information
# - Check that pseudonymization keys are stored separately
# - Test if analytics data is properly aggregated/anonymized
# - Verify k-anonymity or differential privacy if claimed
```

### Phase 5 - Cross-Border Transfer Testing (Articles 44-49)

1. Identify all data transfers outside the EEA
2. Verify appropriate safeguards for each transfer
3. Test technical measures supporting transfer mechanisms
4. Evaluate cloud service provider data residency controls

```bash
# Network analysis for cross-border transfers:

# DNS and geolocation analysis of third-party services:
# Identify all domains contacted by the application
# Resolve IP addresses and check geolocation
dig +short third-party-analytics.com
whois $(dig +short third-party-analytics.com) | grep -i country

# Check cloud service data residency:
# AWS: verify region configuration
# Azure: verify data center location
# GCP: verify data location constraints

# CDN analysis:
# Check if CDN edge nodes are limited to EEA
# Verify cache controls for personal data
# Test if personal data is cached at non-EEA locations

# Third-party SDK/library analysis:
# - Analytics (Google Analytics, Mixpanel, Amplitude)
# - Advertising (Facebook Pixel, Google Ads)
# - Customer support (Intercom, Zendesk)
# - Payment processors
# - Email service providers
# Document for each:
# - Where is data processed?
# - What transfer mechanism is used? (SCCs, adequacy decision, BCRs)
# - Is a supplementary measures assessment available?

# Verify Standard Contractual Clauses (SCCs) are supported by technical measures:
# - Encryption in transit (TLS 1.2+)
# - Encryption at rest
# - Access controls limiting non-EEA access to personal data
# - Logging of cross-border data access
```

### Phase 6 - Privacy by Design and Security Testing (Articles 25, 32)

1. Evaluate security measures protecting personal data (Article 32)
2. Test encryption, pseudonymization, and access controls
3. Assess resilience and recovery capabilities
4. Verify security testing and evaluation processes

```bash
# Article 32 security measures testing:

# Encryption testing:
# At rest:
# - Verify database encryption (TDE, column-level, application-level)
# - Check file storage encryption
# - Verify backup encryption
# - Test key management practices

# In transit:
testssl.sh --quiet https://target.com
# Check all services handling personal data for TLS 1.2+
nmap --script ssl-enum-ciphers -p 443,8443 target.com

# Access control testing:
# - Test RBAC/ABAC implementation
# - Verify principle of least privilege
# - Test administrative access controls
# - Check for shared accounts (violates accountability)
# - Test MFA on systems processing personal data

# Vulnerability assessment:
# Standard vulnerability scanning on personal data systems
nmap -sV --script vuln -p- PERSONAL_DATA_HOSTS

# Application security testing:
# Focus areas for GDPR:
# - SQL injection (direct access to personal data)
# - IDOR (access to other users' personal data)
# - XSS (theft of session handling personal data)
# - Broken authentication (unauthorized access to personal data)
# - API security (bulk data extraction)
# - File upload vulnerabilities (access to stored documents)

# Resilience testing:
# - Verify backup procedures for personal data systems
# - Test disaster recovery procedures
# - Check for redundancy in critical personal data systems
# - Verify data restoration procedures and timelines
```

### Phase 7 - GDPR-Specific Reporting

1. Map findings to specific GDPR articles and recitals
2. Assess impact on data subject rights and freedoms
3. Provide remediation recommendations with compliance context
4. Include DPIA-relevant findings separately

```
# GDPR security assessment report structure:
#
# 1. Executive Summary
#    - Overall data protection posture
#    - Key compliance gaps identified
#    - Risk to data subject rights and freedoms
#
# 2. Scope and Methodology
#    - Systems and data flows assessed
#    - GDPR articles evaluated
#    - Testing approach and tools
#
# 3. Findings Format:
#    Finding ID: GDPR-[number]
#    Title: [descriptive title]
#    GDPR Article: Art. [X] - [Article title]
#    Severity: Critical / High / Medium / Low
#    Description: [detailed finding]
#    Risk to Data Subjects: [impact description]
#    Evidence: [screenshots, network captures]
#    Remediation: [specific technical steps]
#    Supervisory Authority Risk: [potential enforcement exposure]
#
# 4. Compliance Mapping Matrix
#    | GDPR Article | Requirement | Status | Finding Ref |
#    | Art. 5(1)(c) | Data Minimization | Gap | GDPR-003 |
#    | Art. 17 | Right to Erasure | Partial | GDPR-007 |
#    | Art. 32 | Security of Processing | Gap | GDPR-012 |
#
# 5. DPIA Input
#    - Findings relevant to high-risk processing activities
#    - Technical risk assessment for DPIA documentation
#    - Recommended supplementary measures
#
# 6. Remediation Roadmap
#    - Prioritized by risk to data subjects
#    - Quick wins vs. architectural changes
#    - Regulatory deadline considerations
```

## Quick Reference

| Item | Detail |
|------|--------|
| Key Articles | 5 (Principles), 6 (Lawfulness), 12-22 (Data Subject Rights), 25 (Privacy by Design), 32 (Security), 35 (DPIA), 44-49 (Transfers) |
| Consent Standard | Freely given, specific, informed, unambiguous (Art 7) |
| SAR Response | 1 month, extendable to 3 months |
| Erasure Scope | All systems, backups, third parties, logs |
| Portability Format | Structured, commonly used, machine-readable |
| Encryption Standard | TLS 1.2+ in transit; AES-256 or equivalent at rest |
| Breach Notification | 72 hours to supervisory authority (Art 33) |
| DPIA Required When | High risk to rights and freedoms (Art 35) |
| Fines - Tier 1 | Up to 10M EUR or 2% global annual turnover |
| Fines - Tier 2 | Up to 20M EUR or 4% global annual turnover |
| Transfer Mechanisms | Adequacy decision, SCCs, BCRs, derogations |

## Constraints

- Never access, copy, or export real personal data of actual data subjects during testing
- Use synthetic test data or properly anonymized datasets whenever possible
- Never submit real Subject Access Requests on behalf of data subjects without their consent
- Coordinate testing to avoid disrupting data subject rights mechanisms in production
- Never transfer personal data outside the EEA during testing without appropriate safeguards
- Encrypt all testing evidence containing personal data and securely dispose after reporting
- Respect data minimization principles in testing evidence collection
- Never test consent mechanisms in a way that affects real users' consent preferences
- Report any discovered personal data breaches immediately to the data controller
- Do not store personal data captured during testing beyond the engagement period
