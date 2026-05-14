---
name: pci-dss-testing-guide
description: PCI DSS penetration testing requirements (Req 11.3/11.4), scoping for cardholder data environment, network segmentation testing, application-layer testing, PCI-specific reporting format, ASV scan requirements. Use when performing PCI DSS compliance penetration testing.
---

# PCI DSS Testing Guide

## Purpose

Provide a structured methodology for conducting penetration tests that satisfy PCI DSS requirements. Covers scoping the cardholder data environment (CDE), network segmentation validation, application-layer testing, and PCI-specific reporting formats. Ensures testing meets PCI DSS v4.0 requirements 11.4 and 6.4 standards for penetration testing and vulnerability management.

## Prerequisites

- PCI DSS v4.0 requirements document and current SAQ or ROC scope
- Network diagrams showing CDE boundaries and segmentation controls
- Data flow diagrams for cardholder data (CHD) and sensitive authentication data (SAD)
- List of all systems in the CDE and connected-to systems
- Written authorization from the entity being tested (QSA engagement letter or internal approval)
- Understanding of the entity's PCI DSS compliance level (1-4)
- Previous ASV scan results and penetration test reports
- Access to testing tools (Nmap, Burp Suite, Metasploit, vulnerability scanners)

## Core Workflow

### Phase 1 - CDE Scoping and Segmentation Review

1. Review network diagrams to identify CDE boundaries
2. Identify all systems that store, process, or transmit CHD
3. Map connected-to systems and determine segmentation effectiveness
4. Validate scope with QSA or internal compliance team

```
# CDE scoping checklist:
#
# Systems that STORE cardholder data:
# - Databases holding PANs
# - File servers with CHD
# - Backup systems containing CHD
# - Log servers that may capture CHD
#
# Systems that PROCESS cardholder data:
# - Payment applications
# - Point-of-sale (POS) terminals
# - Payment gateways and processors
# - Tokenization/encryption systems
#
# Systems that TRANSMIT cardholder data:
# - Web servers handling payment pages
# - Network devices routing CHD traffic
# - API endpoints receiving payment data
#
# Connected-to systems:
# - DNS servers used by CDE
# - Authentication servers (AD, LDAP)
# - Monitoring and logging servers
# - Jump hosts / bastion servers for CDE access
# - Any system with network path to CDE (if segmentation is inadequate)
#
# Segmentation technologies to evaluate:
# - Firewalls and ACLs
# - VLANs (alone NOT sufficient)
# - Network segmentation appliances
# - Micro-segmentation solutions
```

### Phase 2 - Network Segmentation Testing (Requirement 11.4.5)

1. Test from outside the CDE attempting to reach CDE systems
2. Test from each segmented network attempting cross-segment access
3. Validate that only authorized traffic crosses segment boundaries
4. Confirm segmentation controls block unauthorized protocols

```bash
# Segmentation validation scanning:

# From outside CDE - attempt to reach CDE systems
nmap -sS -p- -T4 --reason -oA seg_test_external CDE_IP_RANGE

# From each network segment - test connectivity to CDE
nmap -sS -p- -T4 --reason -oA seg_test_segment1 CDE_IP_RANGE

# Test specific payment-related ports
nmap -sS -p 80,443,8080,8443,1433,3306,5432,1521,27017 \
  --reason -oA seg_test_payment_ports CDE_IP_RANGE

# Test from wireless network to CDE
nmap -sS -p- -T4 --reason -oA seg_test_wireless CDE_IP_RANGE

# Test from guest network to CDE
nmap -sS -p- -T4 --reason -oA seg_test_guest CDE_IP_RANGE

# Validate firewall rules are enforced
# Test with specific protocol/port combinations
nmap -sU -p 53,161,162,514 --reason -oA seg_test_udp CDE_IP_RANGE

# Test ICMP traversal
nmap -sn -PE -oA seg_test_icmp CDE_IP_RANGE

# Document any unexpected open ports or connectivity
# Each finding = potential segmentation failure = scope expansion
```

### Phase 3 - External Penetration Testing (Requirement 11.4.1)

1. Enumerate external-facing CDE systems and payment interfaces
2. Perform vulnerability scanning and manual testing
3. Attempt exploitation of identified vulnerabilities
4. Test web application payment pages for OWASP Top 10

```bash
# External reconnaissance of CDE-connected systems
nmap -sS -sV -sC -p- -T4 -oA external_cde_scan EXTERNAL_CDE_IPS

# Web application scanning for payment pages
nikto -h https://payment.target.com -output nikto_payment.txt

# Burp Suite testing for payment application:
# 1. Map payment flow (product selection -> checkout -> payment -> confirmation)
# 2. Test for CHD exposure in:
#    - URL parameters
#    - Hidden form fields
#    - JavaScript variables
#    - API responses
#    - Error messages
#    - Logs accessible from web
# 3. Test payment page for:
#    - XSS (could steal CHD from payment forms)
#    - SQL injection (could extract stored CHD)
#    - IDOR (could access other customers' payment data)
#    - Insecure direct object references to transaction records

# SSL/TLS testing (PCI DSS requires TLS 1.2+)
testssl.sh --quiet --color 0 payment.target.com | tee tls_results.txt
# Flag: SSLv3, TLS 1.0, TLS 1.1, weak ciphers

# Test for known vulnerabilities in external services
nmap --script vuln -p 443 payment.target.com -oA vuln_scan_external
```

### Phase 4 - Internal Penetration Testing (Requirement 11.4.1)

1. Test from within the CDE network for lateral movement opportunities
2. Attempt privilege escalation on CDE systems
3. Test access controls between CDE components
4. Attempt to access stored cardholder data

```bash
# Internal CDE network scanning
nmap -sS -sV -sC -p- -T4 -oA internal_cde_scan CDE_INTERNAL_RANGE

# Check for default credentials on CDE systems
# POS terminals, payment applications, databases
hydra -L users.txt -P defaults.txt ssh://CDE_HOST
hydra -L users.txt -P defaults.txt mysql://CDE_DB_HOST

# Database testing - attempt to access CHD
# MySQL
mysql -h CDE_DB_HOST -u testuser -p -e "SHOW DATABASES;"
# Look for tables containing: pan, card_number, cc_number, payment

# PostgreSQL
psql -h CDE_DB_HOST -U testuser -c "\dt"

# Test file share access from CDE systems
smbclient -L //FILESERVER -U testuser
# Search for files containing CHD patterns
# grep -r "4[0-9]\{15\}" /accessible/shares/

# Test for cleartext CHD in:
# - Memory dumps
# - Swap files
# - Temporary directories
# - Log files
# - Debug output

# Check encryption at rest for stored CHD
# Verify key management practices
# Test for weak encryption algorithms (DES, 3DES with short keys)
```

### Phase 5 - Application Layer Testing (Requirement 6.4)

1. Test payment application for injection vulnerabilities
2. Verify input validation on CHD fields
3. Test authentication and session management
4. Validate that CHD is not exposed in application responses

```bash
# Payment application specific tests:

# Test PAN field validation
# - Submit PAN with Luhn check failures (should be rejected)
# - Submit excessively long PAN values (buffer overflow)
# - Submit special characters in PAN field (injection)
# - Submit PAN via different HTTP methods (method tampering)

# Test for CHD in responses:
# Intercept all responses and search for:
# - Full PAN (should never appear after initial submission)
# - CVV/CVC (should NEVER be stored)
# - Full magnetic stripe data (should NEVER be stored)
# - PAN should be masked/truncated in display (first 6, last 4 max)

# SQLMap testing on payment parameters
sqlmap -u "https://payment.target.com/process?order_id=123" \
  --cookie="session=COOKIE" --level=3 --risk=2 \
  --batch --output-dir=sqlmap_pci

# Test tokenization implementation:
# - Can tokens be reversed to obtain PAN?
# - Are tokens distinguishable from PANs?
# - Is the token vault properly secured?

# Test P2PE/E2EE implementation:
# - Is CHD encrypted at point of interaction?
# - Can decryption keys be accessed from application tier?
# - Is decryption performed in a secure environment?
```

### Phase 6 - Wireless Testing (if applicable)

1. Identify all wireless networks in and around CDE
2. Test for rogue access points
3. Validate wireless encryption and authentication
4. Confirm wireless networks are properly segmented from CDE

```bash
# Wireless network discovery
airodump-ng wlan0mon --output-format csv -w wireless_scan

# Identify rogue access points
# Compare discovered SSIDs against authorized AP list from client

# Test wireless encryption
# WPA2-Enterprise (required for CDE-connected wireless)
# WPA2-Personal (may be acceptable for non-CDE)
# WEP or Open (always a finding)

# Test wireless segmentation from CDE
# Connect to each wireless network and attempt CDE access
nmap -sS -p- CDE_IP_RANGE  # from wireless network

# Check for wireless IDS/IPS
# Attempt deauthentication to test monitoring
aireplay-ng --deauth 5 -a BSSID wlan0mon
# Note: only perform with explicit authorization
```

### Phase 7 - PCI-Specific Reporting

1. Map all findings to specific PCI DSS requirements
2. Document segmentation test results with pass/fail for each segment
3. Rate findings using PCI DSS risk ranking methodology
4. Include required PCI reporting elements

```
# PCI DSS penetration test report requirements:
#
# 1. Scope Definition
#    - CDE boundaries tested
#    - IP addresses and systems in scope
#    - Segmentation controls evaluated
#    - Testing dates and methodology
#
# 2. Segmentation Test Results
#    - Per-segment test results (pass/fail)
#    - Evidence of segmentation effectiveness
#    - Any segmentation failures discovered
#    - Impact on PCI DSS scope if segmentation fails
#
# 3. Findings Mapped to PCI DSS Requirements
#    Finding: [Description]
#    PCI DSS Requirement: [e.g., 6.5.1 - Injection flaws]
#    Severity: Critical / High / Medium / Low
#    CVSS Score: [if applicable]
#    Evidence: [screenshots, command output]
#    Remediation: [specific steps]
#    Retest Required: Yes/No
#
# 4. Methodology Statement
#    - Industry-accepted approach used (PTES, OWASP, NIST)
#    - Internal and external testing performed
#    - Application-layer testing included
#    - Segmentation testing methodology
#
# 5. Tester Qualifications
#    - Organizational independence
#    - Relevant certifications (PCI QSA, OSCP, etc.)
#    - Experience with PCI DSS testing
#
# 6. Remediation Verification
#    - Timeline for retesting
#    - Confirmation that critical/high findings were addressed
#    - Updated segmentation test results after remediation
```

## Quick Reference

| Item | Detail |
|------|--------|
| PCI DSS Version | v4.0 (effective March 2024, mandatory March 2025) |
| Pen Test Frequency | At least annually and after significant changes |
| Segmentation Test Frequency | Every 6 months (Req 11.4.5) |
| External Scope | All external-facing CDE IPs and payment URLs |
| Internal Scope | Entire CDE and connected-to systems |
| Application Testing | Required for payment applications (Req 6.4) |
| TLS Minimum | TLS 1.2 (TLS 1.0/1.1 are findings) |
| PAN Masking | Display max first 6 and last 4 digits |
| SAD Storage | CVV, full track data, PIN must NEVER be stored post-auth |
| Tester Independence | Must be organizationally independent from CDE management |
| ASV Scans | Quarterly by PCI-approved ASV (separate from pen test) |

## Constraints

- Testing must be performed by qualified personnel independent of the CDE management
- Never store actual cardholder data captured during testing longer than necessary for evidence
- Mask or redact full PANs in reports (show first 6 and last 4 maximum)
- Never store CVV/CVC values captured during testing under any circumstances
- Segmentation testing must be repeated every 6 months per PCI DSS requirements
- All findings rated critical or high must be remediated and retested before compliance
- Testing methodology must follow an industry-accepted approach (PTES, OWASP, NIST SP 800-115)
- Coordinate testing windows to avoid disruption to live payment processing
- Document and immediately report any confirmed cardholder data breach to the client
- Ensure testing does not cause denial of service to production payment systems
