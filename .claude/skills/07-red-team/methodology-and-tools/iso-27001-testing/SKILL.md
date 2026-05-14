---
name: iso-27001-testing
description: ISO 27001 security controls testing, Annex A control mapping, risk assessment methodology alignment, testing against Statement of Applicability, evidence collection for ISO audits, gap analysis testing approach. Use when aligning penetration test activities with ISO 27001 controls.
---

# ISO 27001 Testing

## Purpose

Provide a structured methodology for conducting penetration tests and security assessments aligned with ISO 27001:2022 requirements. Covers testing against Annex A controls, aligning findings with the organization's Statement of Applicability (SoA), collecting audit-ready evidence, and performing gap analysis. Ensures penetration testing supports both security improvement and ISO 27001 certification/surveillance audit objectives.

## Prerequisites

- Written authorization and engagement scope document
- Organization's Statement of Applicability (SoA) with control selections
- Risk assessment and risk treatment plan (if available)
- ISMS scope document defining boundaries of the management system
- Network diagrams and asset inventory for in-scope systems
- Current ISO 27001 certification status and audit timeline
- Previous audit reports and non-conformity records (if available)
- Testing tools: vulnerability scanner, Nmap, Burp Suite, and domain-specific tools

## Core Workflow

### Phase 1 - ISMS Scope Alignment

1. Review the ISMS scope document to understand certification boundaries
2. Map penetration testing scope to ISMS scope
3. Identify which Annex A controls are applicable per the SoA
4. Coordinate with the ISMS manager on testing priorities

```
# ISO 27001:2022 Annex A control categories:
#
# A.5 - Organizational controls (37 controls)
#   Relevant to pentest: policies, asset management, access control policies
#
# A.6 - People controls (8 controls)
#   Relevant to pentest: awareness, screening, terms of employment
#
# A.7 - Physical controls (14 controls)
#   Relevant to pentest: physical entry, securing offices, clear desk
#
# A.8 - Technological controls (34 controls)
#   Most relevant to pentest: network security, access rights,
#   malware protection, vulnerability management, logging, encryption
#
# ISMS scope mapping:
# 1. Identify all information assets within ISMS scope
# 2. Map assets to Annex A controls in the SoA
# 3. Determine which controls can be technically tested
# 4. Prioritize controls based on risk treatment plan
# 5. Align testing methodology with control objectives
#
# Controls typically NOT tested in penetration tests:
# - A.5.1 (Policies for information security) - document review
# - A.6.1 (Screening) - HR process review
# - A.5.23 (Information security for cloud) - contract review
# These require document/process review rather than technical testing
```

### Phase 2 - Technical Controls Testing (Annex A.8)

1. Test network security controls (A.8.20, A.8.21, A.8.22)
2. Test access control mechanisms (A.8.2, A.8.3, A.8.5)
3. Test cryptographic controls (A.8.24)
4. Test vulnerability and patch management (A.8.8)

```bash
# A.8.20 - Network security
# Test network segmentation and filtering
nmap -sS -p- -T4 --reason -oA network_segmentation INTERNAL_RANGES
# Verify firewall rules and ACLs between zones
# Test IDS/IPS detection capabilities
# Check for unauthorized network services

# A.8.21 - Security of network services
# Test VPN configurations
nmap -sU -p 500,4500 -sV VPN_GATEWAY  # IPsec
nmap -p 1194 VPN_GATEWAY              # OpenVPN
nmap -p 443 VPN_GATEWAY               # SSL VPN
# Test remote access security
# Verify network service SLAs include security requirements

# A.8.22 - Segregation of networks
# Test VLAN segregation
# Attempt VLAN hopping between segments
# Verify DMZ isolation
nmap -sS -p- DMZ_TO_INTERNAL_RANGE

# A.8.2 - Privileged access rights
# Enumerate privileged accounts
# Test privilege escalation paths
# Verify principle of least privilege
# Check for dormant administrative accounts
net user /domain  # Windows domain user enumeration
# Verify privileged access is reviewed regularly

# A.8.3 - Information access restriction
# Test role-based access controls
# Attempt cross-role data access
# Verify segregation of duties enforcement
# Test data classification enforcement in access controls

# A.8.5 - Secure authentication
# Test authentication mechanisms
# Check password policy enforcement
# Verify MFA implementation on critical systems
# Test account lockout and brute force protections
hydra -L users.txt -P common_passwords.txt \
  -t 4 -W 30 ssh://TARGET

# A.8.24 - Use of cryptography
testssl.sh --quiet https://target.com
# Check encryption at rest for classified data
# Verify key management procedures
# Test certificate validity and chain
# Check for weak algorithms (DES, RC4, MD5)

# A.8.8 - Management of technical vulnerabilities
# Verify patch levels on in-scope systems
nmap -sV --script vulners -p- TARGET -oA vuln_scan
# Check for missing critical patches
# Verify vulnerability scanning is performed regularly
# Test remediation timelines against policy
```

### Phase 3 - Access Control Testing (A.5.15-A.5.18, A.8.2-A.8.5)

1. Test access control policy enforcement (A.5.15)
2. Test identity management processes (A.5.16)
3. Test authentication information management (A.5.17)
4. Test access rights provisioning and review (A.5.18)

```bash
# A.5.15 - Access control policy
# Verify access control policy is technically enforced
# Test for default-deny vs default-allow configurations
# Check firewall rules align with access control policy
iptables -L -n -v  # Linux firewall rules
# Or review firewall management interface

# A.5.16 - Identity management
# Check for unique user identification
# Test for shared or generic accounts
# Verify user provisioning process
# Test deprovisioning (disabled accounts still active?)

# Active Directory identity management testing:
# Enumerate users and check for anomalies
ldapsearch -H ldap://DC_IP -x -b "dc=target,dc=com" \
  "(objectClass=user)" sAMAccountName userAccountControl \
  lastLogonTimestamp

# Check for accounts that should be disabled:
# - Former employees
# - Service accounts with interactive login
# - Test/default accounts
# - Accounts with non-expiring passwords

# A.5.17 - Authentication information
# Verify password complexity requirements
# Check for default credentials on systems
# Test password storage mechanisms (hashing algorithm)
# Verify secure password reset procedures

# A.5.18 - Access rights
# Test for excessive permissions
# Verify access review process effectiveness
# Check for privilege creep (accumulated unnecessary rights)
# Test temporary access removal after project completion

# Map findings to control objectives:
# Each finding should reference:
# - Specific Annex A control number
# - Control objective from the SoA
# - Whether the control is implemented, partially implemented, or missing
```

### Phase 4 - Logging and Monitoring Testing (A.8.15-A.8.17)

1. Test event logging completeness (A.8.15)
2. Test monitoring and alerting capabilities (A.8.16)
3. Test clock synchronization (A.8.17)
4. Validate log protection and retention

```bash
# A.8.15 - Logging
# Verify logging is enabled on all in-scope systems
# Check log content completeness:
# - Authentication events (success and failure)
# - Authorization events (access granted/denied)
# - System events (startup, shutdown, errors)
# - Administrative actions
# - Data access events for classified information

# Generate test events and verify logging:
# 1. Failed login attempts
# 2. Successful login from unusual location
# 3. Privilege escalation attempts
# 4. Access to sensitive data
# 5. Configuration changes

# A.8.16 - Monitoring activities
# Test detection capabilities:
# - Port scan detection
nmap -sS -p 1-1000 -T4 TARGET
# Wait and check if security team is alerted

# - Brute force detection
hydra -L users.txt -P passwords.txt -t 1 ssh://TARGET
# Verify account lockout and alert generation

# - Malware detection
# Use EICAR test file to validate AV detection
# Download EICAR and verify quarantine/alert

# - Data exfiltration detection
# Attempt large data transfer to external destination
# Verify DLP or network monitoring alerts

# A.8.17 - Clock synchronization
# Verify NTP configuration on sampled systems
ntpq -p  # Check NTP peers and sync status
# Verify all systems use authorized time sources
# Check for clock drift between systems
# Verify log timestamps are consistent across systems

# Log protection testing:
# - Can logs be modified by system administrators?
# - Are logs forwarded to centralized SIEM?
# - Is log integrity verified (hashing, signing)?
# - What is the log retention period?
# - Are logs encrypted in transit and at rest?
```

### Phase 5 - Physical Security Controls Testing (A.7)

1. Test physical entry controls (A.7.1, A.7.2)
2. Test office and facility security (A.7.3, A.7.4)
3. Test clear desk and clear screen (A.7.7)
4. Test equipment security (A.7.8, A.7.9, A.7.10)

```
# A.7.2 - Physical entry controls
# Test badge/card access systems
# Attempt tailgating at controlled entrances
# Check visitor management procedures
# Test after-hours access controls
# Verify surveillance camera coverage and recording

# A.7.3 - Securing offices, rooms, and facilities
# Check server room access controls
# Verify network closet/wiring closet locks
# Test access to UPS and power distribution
# Check environmental controls (temperature, humidity, fire)

# A.7.7 - Clear desk and clear screen
# Walk through office areas and document:
# - Sensitive documents left on desks
# - Unlocked/unattended workstations
# - Passwords written on sticky notes
# - Whiteboards with sensitive information
# - Printers with uncollected printouts

# A.7.8 - Equipment siting and protection
# Check for unsecured network ports
# Verify cable management and labeling
# Test for rogue devices on the network
# Check for unsecured USB ports on servers/workstations

# A.7.10 - Storage media
# Check for unencrypted removable media
# Verify media disposal procedures
# Test for data on decommissioned equipment
# Check USB device control policies
```

### Phase 6 - Evidence Collection for ISO Audits

1. Document all testing activities with timestamps
2. Capture evidence mapped to specific Annex A controls
3. Format evidence for auditor consumption
4. Prepare control effectiveness statements

```
# Evidence collection format for ISO 27001 auditors:
#
# For each control tested, provide:
#
# Control Reference: A.8.XX
# Control Title: [from ISO 27001:2022]
# SoA Status: Implemented / Partially Implemented / Not Implemented
# Test Description: [what was tested and how]
# Test Date: [date of testing]
# Test Result: Effective / Partially Effective / Not Effective
# Evidence:
#   - Screenshots with timestamps
#   - Command output logs
#   - Network scan results
#   - Configuration file excerpts
# Finding (if any): [description of gap or weakness]
# Risk Impact: [aligned with organization's risk criteria]
# Recommendation: [improvement action]
#
# Evidence naming convention:
# [ControlNumber]_[TestType]_[Date].[ext]
# Example: A8.20_NetworkScan_20260414.xml
#          A8.5_AuthTest_20260414.png
#          A8.15_LogReview_20260414.txt
#
# Evidence chain of custody:
# - All evidence timestamped and integrity-verified
# - Evidence stored in encrypted container
# - Access log maintained for evidence repository
# - Evidence retained per ISMS document retention policy
```

### Phase 7 - Gap Analysis and Reporting

1. Map all findings to Annex A controls and risk assessment
2. Classify gaps as non-conformities (major/minor) or observations
3. Provide remediation recommendations aligned with ISMS objectives
4. Deliver report in ISO audit-compatible format

```
# ISO 27001 penetration test report structure:
#
# 1. Executive Summary
#    - ISMS security posture assessment
#    - Key control gaps identified
#    - Impact on certification readiness
#
# 2. Scope and Methodology
#    - ISMS scope alignment
#    - Annex A controls tested
#    - Testing methodology and tools
#    - Testing dates and team
#
# 3. Control Effectiveness Matrix
#    | Control | Title | SoA Status | Test Result | Finding |
#    | A.8.5 | Secure Auth | Implemented | Partial | PT-004 |
#    | A.8.8 | Vuln Mgmt | Implemented | Effective | None |
#    | A.8.20 | Network Sec | Implemented | Not Effective | PT-007 |
#
# 4. Detailed Findings
#    Finding ID: PT-[number]
#    Annex A Control: A.X.XX
#    Classification: Major NC / Minor NC / Observation / Opportunity
#    Description: [detailed finding]
#    Evidence: [reference to evidence files]
#    Risk Assessment Alignment: [link to risk register entry]
#    Remediation: [specific corrective action]
#    Timeline: [aligned with audit schedule]
#
# 5. Risk Treatment Recommendations
#    - Findings mapped to risk treatment plan
#    - Residual risk assessment after proposed remediation
#    - Cost-benefit analysis for remediation options
#
# 6. Certification Impact Assessment
#    - Findings that could result in major non-conformities
#    - Recommended pre-audit remediation priority
#    - Timeline considerations for upcoming audits
#
# Gap classification:
# Major Non-Conformity: Control objective not met, significant risk
# Minor Non-Conformity: Control partially effective, limited risk
# Observation: Improvement opportunity, not a compliance failure
# Opportunity for Improvement: Best practice recommendation
```

## Quick Reference

| Item | Detail |
|------|--------|
| Standard | ISO/IEC 27001:2022 |
| Annex A Controls | 93 controls in 4 categories (Org, People, Physical, Tech) |
| Certification Cycle | 3-year certificate with annual surveillance audits |
| Key Technical Controls | A.8.2-A.8.34 (Technological controls) |
| Risk Assessment | Aligned with ISO 27005 or organization's chosen methodology |
| SoA | Statement of Applicability - lists all controls and justifications |
| Non-Conformity Types | Major (systemic failure) / Minor (isolated gap) |
| Evidence Format | Timestamped, control-mapped, auditor-readable |
| Pen Test Requirement | A.8.8 (Vulnerability management) supports regular testing |
| Audit Preparation | Complete testing at least 2 months before scheduled audit |
| Report Audience | ISMS manager, risk owners, certification auditor |

## Constraints

- Align all testing activities with the organization's defined ISMS scope
- Map every finding to a specific Annex A control from the Statement of Applicability
- Use the organization's risk assessment methodology and criteria for risk rating
- Coordinate testing schedule with ISO audit timeline to maximize value
- Do not test controls marked as not applicable in the SoA without justification
- Maintain evidence integrity with timestamps and chain of custody documentation
- Format all evidence for auditor consumption (clear, labeled, organized)
- Do not classify findings as non-conformities; that is the auditor's prerogative. Use gap terminology
- Respect the organization's change management process for any remediation recommendations
- Ensure testing does not create risks that would themselves constitute non-conformities
