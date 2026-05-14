---
name: soc2-testing-guide
description: >
  SOC 2 Trust Services Criteria testing (Security, Availability, Processing
  Integrity, Confidentiality, Privacy), mapping pentest findings to SOC 2
  criteria, testing access controls, encryption, logging, change management,
  and vendor risk assessment. Use when performing SOC 2 compliance-related
  security assessments.
---

# SOC 2 Testing Guide

## Purpose

Provide a structured guide for conducting security assessments aligned with
SOC 2 Trust Services Criteria. Covers testing approaches for each trust
services category, mapping penetration test findings to SOC 2 criteria,
and evaluating the effectiveness of controls required for SOC 2 compliance.

## Prerequisites

- Understanding of SOC 2 Type I and Type II audit requirements
- Access to the organization's SOC 2 scope definition and system description
- Authorized security assessment covering SOC 2-relevant systems
- List of controls the organization has implemented for SOC 2 compliance
- Knowledge of the Trust Services Criteria (TSC) framework
- Access to network, application, and infrastructure components in scope

## Core Workflow

### Phase 1 -- Understanding SOC 2 Trust Services Criteria

Map testing activities to the five TSC categories.

1. **Security (Common Criteria -- CC):**
   The foundational category required for all SOC 2 reports. Covers protection
   of information and systems against unauthorized access, disclosure, and damage.
   - CC1: Control Environment
   - CC2: Communication and Information
   - CC3: Risk Assessment
   - CC4: Monitoring Activities
   - CC5: Control Activities
   - CC6: Logical and Physical Access Controls
   - CC7: System Operations
   - CC8: Change Management
   - CC9: Risk Mitigation

2. **Availability (A):**
   System is available for operation and use as committed or agreed.
   - A1.1: Capacity management
   - A1.2: Recovery and continuity mechanisms
   - A1.3: Recovery testing

3. **Processing Integrity (PI):**
   System processing is complete, valid, accurate, timely, and authorized.
   - PI1.1: Processing completeness and accuracy
   - PI1.2: Input validation
   - PI1.3: Error handling
   - PI1.4: Output review
   - PI1.5: Data retention and disposal

4. **Confidentiality (C):**
   Information designated as confidential is protected as committed or agreed.
   - C1.1: Identification of confidential information
   - C1.2: Disposal of confidential information

5. **Privacy (P):**
   Personal information is collected, used, retained, disclosed, and disposed
   of in conformity with commitments and criteria.
   - P1-P8: Collection, use, access, disclosure, quality, monitoring, etc.

### Phase 2 -- Security Controls Testing (CC6)

Test logical access controls which form the core of SOC 2 security.

**CC6.1 -- Logical Access Security:**
1. Test authentication mechanisms:
   ```
   # Password policy testing
   # Verify minimum length, complexity, expiration
   # Test account lockout thresholds
   hydra -l testuser -P /usr/share/wordlists/common-passwords.txt \
     target.example.com https-post-form "/login:user=^USER^&pass=^PASS^:Invalid"
   ```
2. Test multi-factor authentication:
   - Verify MFA is enforced for all privileged access
   - Test MFA bypass techniques (if in scope)
   - Verify MFA for remote access and VPN connections
3. Test single sign-on (SSO) configuration:
   ```
   # Verify SAML/OIDC configuration
   # Check for proper session management
   # Test for SSO bypass via direct authentication
   ```

**CC6.2 -- Access Provisioning:**
1. Review user access provisioning process
2. Verify principle of least privilege:
   ```
   # Test if users have only necessary permissions
   # Check for excessive database privileges
   # Verify IAM policies in cloud environments
   aws iam get-account-authorization-details --output json > iam_audit.json
   ```
3. Test for orphaned accounts:
   ```
   # Check for accounts of terminated employees
   # Verify service accounts are documented and necessary
   ```

**CC6.3 -- Access Removal:**
1. Verify timely access revocation for terminated users
2. Test for stale access:
   ```
   # Check last login dates for all accounts
   # Identify accounts inactive for 90+ days
   ```

**CC6.6 -- External Threats:**
1. Conduct external vulnerability scanning:
   ```
   nmap -sV -sC -oA external_scan target.example.com
   ```
2. Test web application security:
   ```
   nikto -h https://target.example.com -output nikto_results.txt
   ```
3. Test for known CVEs:
   ```
   nmap --script vuln -p- target.example.com
   ```

**CC6.7 -- Transmission Security:**
1. Test TLS configuration:
   ```
   testssl.sh target.example.com
   nmap --script ssl-enum-ciphers -p 443 target.example.com
   ```
2. Verify encryption in transit for all data channels:
   - Web traffic (HTTPS enforcement, HSTS)
   - API communications
   - Database connections
   - Email (TLS, SPF, DKIM, DMARC)
   ```
   # Check email security records
   dig TXT _dmarc.example.com
   dig TXT example.com | grep spf
   ```

**CC6.8 -- Malware Prevention:**
1. Verify endpoint protection is deployed and current
2. Test if malware can be downloaded or executed:
   ```
   # Use EICAR test file (not actual malware)
   curl -o eicar.txt https://secure.eicar.org/eicar.com.txt
   ```

### Phase 3 -- Encryption and Data Protection Testing

Validate cryptographic controls for data at rest and in transit.

1. Test encryption at rest:
   ```
   # Verify database encryption
   # Check disk/volume encryption status
   # Verify encryption key management

   # AWS - check EBS encryption
   aws ec2 describe-volumes --query 'Volumes[?Encrypted==`false`]' --output table

   # AWS - check S3 bucket encryption
   aws s3api get-bucket-encryption --bucket BUCKET_NAME

   # AWS - check RDS encryption
   aws rds describe-db-instances --query 'DBInstances[?StorageEncrypted==`false`]'
   ```

2. Test key management:
   - Verify encryption keys are stored separately from encrypted data
   - Check key rotation policies and schedules
   - Verify access controls on key management systems
   ```
   # AWS KMS key rotation
   aws kms get-key-rotation-status --key-id KEY_ID
   ```

3. Verify data classification and handling:
   - Confirm confidential data is identified and labeled
   - Verify appropriate encryption is applied per classification level
   - Test for data leakage through logs, error messages, or backups

### Phase 4 -- Logging and Monitoring Testing (CC4, CC7)

Validate security logging and monitoring capabilities.

1. Verify audit logging is enabled:
   ```
   # Check application audit logs
   # Verify authentication events are logged
   # Confirm access control decisions are logged
   # Check for log completeness (success AND failure events)
   ```

2. Test log integrity:
   - Verify logs are forwarded to centralized SIEM
   - Check if logs can be tampered with by application users
   - Verify log retention meets SOC 2 requirements (typically 1 year)
   ```
   # AWS CloudTrail verification
   aws cloudtrail describe-trails --output table
   aws cloudtrail get-trail-status --name TRAIL_NAME

   # Check CloudWatch log groups
   aws logs describe-log-groups --output table
   ```

3. Test alerting and monitoring:
   - Verify alerts are configured for security events:
     - Failed authentication attempts (brute force)
     - Privilege escalation attempts
     - Unauthorized access attempts
     - Configuration changes
     - Anomalous network activity
   - Test if alerts trigger appropriately (with client coordination)

4. Test incident response readiness:
   - Verify incident response plan exists and is current
   - Check that security contacts are defined and reachable
   - Verify escalation procedures are documented

### Phase 5 -- Change Management Testing (CC8)

Validate change management controls in the development lifecycle.

1. Review change management process:
   - Verify all changes require approval before deployment
   - Check for separation of duties (developer != deployer)
   - Verify change documentation and tracking

2. Test CI/CD pipeline security:
   ```
   # Verify branch protection rules
   gh api repos/ORG/REPO/branches/main/protection

   # Check for required reviews
   # Verify automated testing in pipeline
   # Check deployment approval gates
   ```

3. Test environment segregation:
   - Verify development, staging, and production are separated
   - Check that production data is not in non-production environments
   - Verify access controls differ by environment

4. Review code review practices:
   - Verify mandatory code reviews for all changes
   - Check for security review requirements for sensitive changes
   - Verify that security testing is integrated into the pipeline

### Phase 6 -- Mapping Pentest Findings to SOC 2 Criteria

Translate technical findings into SOC 2 compliance language.

1. Finding-to-criteria mapping reference:
   ```
   | Finding Type                     | SOC 2 Criteria      |
   |----------------------------------|---------------------|
   | SQL Injection                    | CC6.1, CC5.2, PI1.2 |
   | XSS                              | CC6.1, CC5.2        |
   | Broken Authentication            | CC6.1, CC6.2        |
   | Missing Encryption (transit)     | CC6.7               |
   | Missing Encryption (at rest)     | CC6.1, C1.1         |
   | Weak Password Policy             | CC6.1               |
   | Missing MFA                      | CC6.1               |
   | Excessive Permissions            | CC6.2, CC6.3        |
   | Missing Security Headers         | CC6.1, CC7.1        |
   | Unpatched Software               | CC7.1, CC6.6        |
   | Missing Audit Logging            | CC4.1, CC7.2        |
   | Insecure Configuration           | CC6.1, CC7.1        |
   | Missing Rate Limiting            | CC6.6, A1.1         |
   | Data Exposure                    | C1.1, P4.1          |
   | Missing Backup/Recovery          | A1.2                |
   | Insufficient Input Validation    | PI1.2               |
   | Improper Error Handling           | CC7.2, PI1.3        |
   | Missing Change Approval           | CC8.1               |
   | No Vulnerability Scanning         | CC7.1               |
   ```

2. When writing SOC 2-aligned findings:
   ```
   ## Finding: Weak Password Policy (CC6.1)

   ### SOC 2 Criteria
   CC6.1: The entity implements logical access security software,
   infrastructure, and architectures over protected information assets
   to protect them from security events.

   ### Observation
   The application permits passwords as short as 6 characters without
   complexity requirements, does not enforce password rotation, and
   lacks account lockout after failed attempts.

   ### Risk
   Weak password policies increase the likelihood of unauthorized access
   through brute-force or credential stuffing attacks, potentially
   resulting in a security event affecting the confidentiality and
   integrity of customer data.

   ### Recommendation
   Implement a password policy requiring minimum 12 characters with
   complexity requirements, enforce account lockout after 5 failed
   attempts, and implement MFA for all user accounts.

   ### SOC 2 Impact
   This finding indicates a deficiency in the design/operating
   effectiveness of controls related to CC6.1.
   ```

### Phase 7 -- Vendor Risk Assessment and Third-Party Testing

Evaluate third-party service provider security posture.

1. Identify all third-party services processing data:
   ```
   | Vendor              | Service         | Data Shared    | SOC 2 Report |
   |---------------------|-----------------|----------------|--------------|
   | AWS                 | Cloud hosting   | All app data   | Yes (Type II)|
   | Stripe              | Payments        | Payment data   | Yes (Type II)|
   | SendGrid            | Email           | Email addresses| Yes (Type II)|
   | Datadog             | Monitoring      | Logs, metrics  | Yes (Type II)|
   | Custom Integration  | Data processing | Customer PII   | No           |
   ```

2. For each vendor:
   - Request and review their SOC 2 Type II report
   - Verify their report covers the relevant trust services criteria
   - Check for any exceptions or qualified opinions
   - Validate that Complementary User Entity Controls (CUECs) are implemented
   - Assess residual risk for vendors without SOC 2 reports

3. Test vendor integration security:
   ```
   # Verify API key/secret management for vendor integrations
   # Check webhook signature validation
   # Verify data minimization in vendor data sharing
   # Test vendor API access controls
   ```

4. Document the vendor risk assessment:
   ```
   | Vendor     | Risk Level | SOC 2 | CUECs Met | Residual Risk |
   |------------|------------|-------|-----------|---------------|
   | AWS        | Low        | Yes   | Yes       | Acceptable    |
   | Stripe     | Low        | Yes   | Yes       | Acceptable    |
   | Custom API | High       | No    | N/A       | Requires review|
   ```

## Quick Reference

| SOC 2 Category | Key Tests | Common Findings |
|----------------|-----------|-----------------|
| CC6 - Access Control | Auth, MFA, RBAC, least privilege | Weak passwords, excessive perms |
| CC6.7 - Encryption | TLS config, data at rest, key mgmt | Weak TLS, unencrypted data |
| CC4/CC7 - Logging | SIEM, log coverage, retention | Missing logs, no alerting |
| CC8 - Change Mgmt | CI/CD security, approvals, reviews | No code review, no approval gates |
| A1 - Availability | DR/BCP, capacity, redundancy | No tested backups, single points |
| PI1 - Integrity | Input validation, error handling | Injection vulns, poor validation |
| C1 - Confidentiality | Data classification, disposal | Unclassified data, no encryption |
| P1-P8 - Privacy | PII handling, consent, retention | Over-collection, no retention policy |

| Cloud Provider Check | Command |
|---------------------|---------|
| AWS EBS encryption | `aws ec2 describe-volumes --query 'Volumes[?Encrypted==false]'` |
| AWS S3 encryption | `aws s3api get-bucket-encryption --bucket NAME` |
| AWS CloudTrail | `aws cloudtrail describe-trails` |
| AWS KMS rotation | `aws kms get-key-rotation-status --key-id ID` |
| AWS IAM audit | `aws iam get-account-authorization-details` |
| GitHub branch protection | `gh api repos/ORG/REPO/branches/main/protection` |
| TLS testing | `testssl.sh target.example.com` |

## Constraints

- SOC 2 assessments are not penetration tests alone -- they require process and policy review
- Penetration testing supports SOC 2 but does not replace the formal SOC 2 audit
- SOC 2 Type II requires evidence over a period (typically 6-12 months), not point-in-time
- The Security (Common Criteria) category is always required; others are optional
- Findings should be framed in SOC 2 language for maximum impact with auditors
- Coordinate with the SOC 2 auditor to ensure testing aligns with their requirements
- SOC 2 scope may be narrower than the full organization -- test only in-scope systems
- CUECs from subservice organizations must be validated by the entity being audited
- Privacy criteria (P1-P8) are only relevant if included in the SOC 2 report scope
- Document testing dates and evidence carefully -- auditors require time-stamped proof
- Technical findings without SOC 2 criteria mapping lose value in the compliance context
- SOC 2 is based on the AICPA Trust Services Criteria -- reference the latest version
