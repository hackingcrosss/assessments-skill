---
name: nist-cybersecurity-framework
description: >
  NIST CSF core functions (Identify, Protect, Detect, Respond, Recover),
  using NIST for pentest scoping and reporting, NIST SP 800-115 penetration
  testing guidance, mapping findings to NIST controls. Use when aligning
  penetration test findings with NIST Cybersecurity Framework.
---

# NIST Cybersecurity Framework

## Purpose

Align penetration testing activities and findings with the NIST Cybersecurity
Framework (CSF) v2.0 and NIST SP 800-115 (Technical Guide to Information
Security Testing and Assessment). This skill enables structured scoping,
testing, and reporting that maps directly to NIST controls, making findings
actionable for organizations using NIST as their security standard.

## Prerequisites

- Familiarity with NIST CSF v2.0 core functions and categories
- Access to NIST SP 800-115 and SP 800-53 control catalog
- Written authorization for penetration testing
- Understanding of the target organization's NIST compliance posture
- Standard penetration testing toolset

## Core Workflow

### Phase 1 -- Understand NIST CSF Core Functions

The NIST CSF organizes cybersecurity outcomes into six core functions.

| Function   | Code | Purpose                                    |
|------------|------|--------------------------------------------|
| Govern     | GV   | Establish cybersecurity risk strategy       |
| Identify   | ID   | Understand assets, risks, and capabilities  |
| Protect    | PR   | Implement safeguards for critical services  |
| Detect     | DE   | Identify cybersecurity events in real time  |
| Respond    | RS   | Take action on detected incidents           |
| Recover    | RC   | Restore capabilities after incidents        |

Each function contains categories and subcategories. Penetration testing
primarily validates controls in Protect and Detect, while also testing
Respond capabilities.

**Key CSF Categories for Pentest Scoping:**
```
PR.AC  - Identity Management, Authentication, Access Control
PR.DS  - Data Security
PR.IP  - Information Protection Processes
PR.MA  - Maintenance
PR.PT  - Protective Technology
DE.AE  - Anomalies and Events
DE.CM  - Security Continuous Monitoring
DE.DP  - Detection Processes
RS.RP  - Response Planning
RS.CO  - Communications
RS.AN  - Analysis
RS.MI  - Mitigation
```

### Phase 2 -- NIST SP 800-115 Testing Methodology

NIST SP 800-115 defines four phases of technical security testing.

**2a. Planning:**
1. Define testing objectives aligned with NIST controls
2. Identify target systems and applicable control families
3. Establish rules of engagement and communication plan
4. Determine testing approach (external, internal, blind, targeted)

**2b. Discovery:**
```bash
# Network discovery (maps to ID.AM - Asset Management)
nmap -sn 10.0.0.0/24 -oA network-discovery
nmap -sV -sC -p- -oA service-enumeration target.com

# Vulnerability scanning (maps to ID.RA - Risk Assessment)
openvas-cli --scan-target 10.0.0.0/24
nessus --scan --targets targets.txt

# Web application scanning
nikto -h https://target.com
nuclei -u https://target.com -severity critical,high
```

**2c. Attack:**
```bash
# Access control testing (maps to PR.AC)
hydra -L users.txt -P pass.txt target ssh
crackmapexec smb target -u user -p pass

# Data protection testing (maps to PR.DS)
testssl.sh target.com
sqlmap -u "https://target.com/api?id=1" --batch

# Protective technology testing (maps to PR.PT)
# Test firewall rules, IDS/IPS effectiveness, WAF bypass
nmap -sS -T2 --data-length 50 target  # IDS evasion test
wafw00f https://target.com
```

**2d. Reporting:**
Map all findings to NIST control families and provide remediation aligned
with NIST guidance.

### Phase 3 -- Map Findings to NIST SP 800-53 Controls

Every finding should reference the applicable NIST SP 800-53 control family.

**Common Pentest Finding to NIST Control Mappings:**

| Finding Category         | NIST Control Family              | Control IDs        |
|--------------------------|----------------------------------|--------------------|
| Weak passwords           | IA - Identification & Auth       | IA-5, IA-11       |
| Missing MFA              | IA - Identification & Auth       | IA-2(1), IA-2(2)  |
| Unpatched systems        | SI - System & Info Integrity     | SI-2, SI-5        |
| SQL injection            | SI - System & Info Integrity     | SI-10, SI-16      |
| XSS vulnerabilities      | SI - System & Info Integrity     | SI-10             |
| Missing encryption       | SC - System & Comms Protection   | SC-8, SC-13       |
| Weak TLS configuration   | SC - System & Comms Protection   | SC-8(1), SC-17    |
| Excessive privileges     | AC - Access Control              | AC-6, AC-6(1)     |
| No account lockout       | AC - Access Control              | AC-7              |
| Missing audit logging    | AU - Audit & Accountability      | AU-2, AU-3, AU-6  |
| Default credentials      | CM - Configuration Management    | CM-6, CM-7        |
| Open admin interfaces    | CM - Configuration Management    | CM-7              |
| No network segmentation  | SC - System & Comms Protection   | SC-7              |
| Information disclosure   | AC - Access Control              | AC-4, AC-23       |
| Session management flaws | AC - Access Control              | AC-12             |
| Missing WAF              | SC - System & Comms Protection   | SC-7(17)          |

### Phase 4 -- Test Detection and Response Controls

Validate the organization's Detect and Respond capabilities.

```bash
# Test DE.CM - Security Continuous Monitoring
# Generate known-detectable events
nmap -sS -T4 target          # Should trigger IDS
nikto -h target               # Should trigger WAF alerts
hydra -l admin -P pass.txt target ssh  # Should trigger brute-force detection

# Test DE.AE - Anomalies and Events
# Verify alerts are generated and triaged
# Check SIEM correlation rule effectiveness

# Test RS.RP - Response Planning
# Measure time from attack to detection
# Measure time from detection to containment
# Verify incident response runbook execution
```

**Detection Testing Matrix:**
| Test Activity               | Expected Detection          | NIST Control    |
|-----------------------------|-----------------------------|-----------------|
| Port scan from external     | IDS alert within 5 min      | DE.CM-1         |
| Brute-force login           | Account lockout, SOC alert  | AC-7, DE.CM-1   |
| Web exploit attempt         | WAF block, SIEM alert       | SC-7, DE.AE-2   |
| Lateral movement attempt    | NDR alert, host-based alert | DE.CM-1, DE.CM-7|
| Data exfiltration attempt   | DLP alert, proxy alert      | DE.CM-1, SC-7   |
| Malware execution attempt   | EDR block, SOC alert        | DE.CM-4, RS.AN-1|

### Phase 5 -- NIST-Aligned Reporting

Structure the penetration test report to align with NIST frameworks.

**Report Structure:**
```markdown
1. Executive Summary
   - Overall security posture relative to NIST CSF
   - CSF function maturity heat map
   - Critical findings summary

2. Scope and Methodology
   - NIST SP 800-115 phases followed
   - Systems tested and applicable control families

3. Findings by NIST Control Family
   For each finding:
   - NIST SP 800-53 control reference
   - CSF function and category mapping
   - Finding description and evidence
   - CVSS severity rating
   - Remediation recommendation with NIST guidance

4. Detection and Response Assessment
   - DE function effectiveness summary
   - RS function effectiveness summary
   - Mean time to detect (MTTD) measurements
   - Mean time to respond (MTTR) measurements

5. CSF Maturity Assessment
   - Per-function maturity level
   - Gap analysis against target profile

6. Recommendations
   - Prioritized by NIST control family
   - Mapped to CSF implementation tiers
```

**Finding Template:**
```markdown
### Finding: Weak Password Policy

**Severity:** High (CVSS 7.5)
**NIST SP 800-53:** IA-5 (Authenticator Management)
**CSF Mapping:** PR.AC-1 (Identities and credentials managed)
**CSF Tier Impact:** Moves from Tier 3 to Tier 2

**Description:**
Password policy permits 6-character passwords with no complexity
requirements, enabling offline brute-force attacks.

**Evidence:**
Successfully cracked 47/200 (23.5%) password hashes within 4 hours.

**Remediation:**
Implement IA-5 requirements: minimum 12 characters, complexity rules,
password history of 24, and maximum age of 60 days. Consider
implementing NIST SP 800-63B guidelines (composition rules replaced
by length and breach checking).
```

### Phase 6 -- CSF Tier Assessment

Map overall findings to NIST CSF Implementation Tiers.

| Tier | Name         | Characteristics                                |
|------|--------------|------------------------------------------------|
| 1    | Partial      | Ad hoc, reactive, limited awareness            |
| 2    | Risk Informed| Risk-aware but not org-wide policy             |
| 3    | Repeatable   | Formal policies, regularly reviewed            |
| 4    | Adaptive     | Continuous improvement, lessons learned applied|

Assess the organization against each function:
- What tier do current controls reflect?
- What tier should the organization target?
- What gaps prevent reaching the target tier?

## Quick Reference

| CSF Function | Pentest Focus                        | Key NIST 800-53 Families   |
|--------------|--------------------------------------|----------------------------|
| Identify     | Asset discovery, risk assessment     | RA, PM, CA                 |
| Protect      | Access control, data security, config| AC, IA, SC, CM, SI        |
| Detect       | Monitoring, alerting, anomaly detect | AU, CA, SI                 |
| Respond      | Incident response, containment       | IR, CA                     |
| Recover      | Recovery planning, improvement       | CP, CA                     |

## Constraints

- NIST CSF is a framework, not a testing methodology; pair with PTES or WSTG
- SP 800-53 control mappings should reference the latest revision (Rev 5)
- Not all pentest findings map cleanly to a single NIST control
- CSF tier assessments require organizational context beyond technical testing
- Detection testing requires coordination with the SOC/security team
- Always reference specific control IDs, not just control families
- NIST compliance does not equal security; findings exist at all maturity levels
- FedRAMP environments have additional testing requirements beyond base NIST
