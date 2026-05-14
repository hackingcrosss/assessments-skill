---
name: osstmm-methodology
description: >
  Open Source Security Testing Methodology Manual, 5 testing channels (Human,
  Physical, Wireless, Telecommunications, Data Networks), RAV scoring,
  operational security metrics, modules overview. Use when following OSSTMM
  methodology for comprehensive security assessments.
---

# OSSTMM Methodology

## Purpose

Provide a structured security testing framework based on the Open Source
Security Testing Methodology Manual (OSSTMM) v3. Unlike vulnerability-focused
frameworks, OSSTMM measures operational security through quantifiable metrics
across five channels, producing an attack surface measurement called the RAV
(Risk Assessment Value).

## Prerequisites

- OSSTMM v3 manual (available from ISECOM)
- Written authorization and scope definition
- Understanding of the target organization's operational environment
- Testing tools appropriate to each channel being assessed
- Knowledge of RAV calculation methodology
- Access to physical location (if physical channel is in scope)

## Core Workflow

### Phase 1 -- Define Scope and Channel Selection

Determine which of the five OSSTMM channels are in scope and define the
operational security boundaries.

1. Identify the audit scope and type
   - Compliance audit: verify against policy
   - Penetration test: identify exploitable weaknesses
   - Security audit: comprehensive measurement
2. Select channels to test:
   - **Human Security** -- personnel, social engineering
   - **Physical Security** -- physical access controls
   - **Wireless Security** -- RF, WiFi, Bluetooth, IR
   - **Telecommunications** -- telephony, VoIP, fax
   - **Data Networks** -- network infrastructure, services, applications
3. Identify interactions and separations between channels
4. Document the operational scope boundary

**Checklist:**
- [ ] Scope type determined (compliance, pentest, full audit)
- [ ] Channels selected and justified
- [ ] Operational boundaries documented
- [ ] Rules of engagement signed
- [ ] Testing schedule agreed upon

### Phase 2 -- Visibility Audit (Module A)

Determine what targets are visible and detectable across each channel.

1. For each in-scope channel, enumerate visible assets
   ```bash
   # Data Networks visibility
   nmap -sn 10.0.0.0/24 --reason
   arp-scan -l
   masscan 10.0.0.0/24 -p0-65535 --rate=1000

   # Wireless visibility
   airodump-ng wlan0mon
   kismet

   # Telecommunications visibility
   wardialer scan --range 555-0100-555-0200
   ```
2. Catalog all visible targets per channel
3. Document visibility controls (what is hidden or restricted)
4. Measure the visibility surface

**Checklist:**
- [ ] All visible assets cataloged per channel
- [ ] Hidden or obscured assets noted
- [ ] Visibility controls documented
- [ ] Visibility metric calculated

### Phase 3 -- Access Verification (Module B)

Test access controls and authentication mechanisms.

1. Enumerate access points per channel
2. Test authentication at each access point
   ```bash
   # Data Networks access testing
   nmap -sV -p- target_range
   hydra -L users.txt -P pass.txt target ssh

   # Wireless access testing
   aircrack-ng -w wordlist.txt capture.cap

   # Physical access testing
   # Document lock types, badge readers, tailgating opportunities
   ```
3. Test for default credentials and misconfigurations
4. Test access revocation (can access be removed promptly)
5. Measure access control effectiveness

**Checklist:**
- [ ] Access points enumerated per channel
- [ ] Authentication mechanisms tested
- [ ] Default credentials checked
- [ ] Access revocation tested
- [ ] Access metric calculated

### Phase 4 -- Trust Verification (Module C)

Assess trust relationships and their abuse potential.

1. Map trust relationships between systems and entities
2. Test trust transitivity (can trust be extended beyond intended scope)
3. Test trust decay (do privileges expire appropriately)
4. Assess delegation of trust
   ```bash
   # Data Networks trust analysis
   # Identify trust relationships
   nltest /domain_trusts
   bloodhound-python -c All -d domain.local

   # Test inter-system trust
   crackmapexec smb targets.txt -u user -p pass --shares
   ```
5. Document abusable trust relationships

**Checklist:**
- [ ] Trust relationships mapped
- [ ] Trust transitivity tested
- [ ] Trust decay verified
- [ ] Delegation abuse tested
- [ ] Trust metric calculated

### Phase 5 -- Controls Verification (Module D)

Test the effectiveness of security controls.

OSSTMM defines 10 control types in two categories:

**Class A -- Process Controls:**
- Authentication: identity verification
- Indemnification: insurance/liability coverage
- Resilience: ability to withstand failures
- Subjugation: control of interaction
- Continuity: maintaining operations

**Class B -- Interactive Controls:**
- Non-repudiation: proof of actions
- Confidentiality: information protection
- Privacy: identity and data protection
- Integrity: data accuracy assurance
- Alarm: notification of events

```bash
# Test resilience controls
# Assess service availability under load
ab -n 1000 -c 10 https://target.com/

# Test confidentiality controls
testssl.sh target.com
nmap --script ssl-enum-ciphers -p 443 target.com

# Test integrity controls
# Verify checksums, digital signatures, HMAC implementations

# Test alarm controls
# Trigger known detectable events and verify alerting
nmap -sS -T4 target.com  # Should trigger IDS
```

**Checklist:**
- [ ] All 10 control types assessed per channel
- [ ] Control gaps identified
- [ ] Control effectiveness measured
- [ ] Missing controls documented
- [ ] Controls metric calculated

### Phase 6 -- RAV Calculation

Calculate the Risk Assessment Value to quantify operational security.

1. Gather metrics from all modules:
   - **Porosity** -- number of access points found
   - **Controls** -- security controls measured
   - **Limitations** -- identified weaknesses
2. Calculate RAV score:
   ```
   RAV = (Porosity + Limitations) - Controls
   ```
   - RAV < 100: security exceeds operational needs (over-secured)
   - RAV = 100: balanced security posture
   - RAV > 100: security deficit (under-secured)
3. Break down RAV by channel for targeted remediation
4. Compare RAV across assessment periods for trend analysis

**Checklist:**
- [ ] Porosity measured per channel
- [ ] Controls cataloged and measured
- [ ] Limitations identified and quantified
- [ ] RAV calculated per channel
- [ ] Overall RAV calculated
- [ ] Trend comparison performed (if prior data exists)

### Phase 7 -- Reporting

Document findings with OSSTMM-specific metrics and recommendations.

1. Executive summary with RAV score and business impact
2. Channel-by-channel findings
3. Control gap analysis with remediation priorities
4. RAV breakdown and trend analysis
5. Specific recommendations to improve RAV score

**Report sections:**
- Scope and methodology description
- RAV score summary (overall and per-channel)
- Visibility findings
- Access control findings
- Trust relationship findings
- Control effectiveness analysis
- Prioritized recommendations
- Appendices with raw data

## Quick Reference

| Channel              | Focus Areas                           | Key Tools                     |
|----------------------|---------------------------------------|-------------------------------|
| Human Security       | Social engineering, policy adherence  | SET, Gophish, pretexting      |
| Physical Security    | Locks, badges, cameras, tailgating    | Lock picks, RFID tools        |
| Wireless Security    | WiFi, Bluetooth, RFID, RF            | Aircrack-ng, Kismet, HackRF  |
| Telecommunications   | PBX, VoIP, voicemail, fax            | SIPVicious, Owasp Owtf       |
| Data Networks        | Network, services, applications       | Nmap, Metasploit, Burp Suite  |

| OSSTMM Module    | Purpose                          | Output                  |
|-------------------|----------------------------------|-------------------------|
| Visibility (A)    | Asset discovery and enumeration  | Visibility surface map  |
| Access (B)        | Access control effectiveness     | Access point inventory  |
| Trust (C)         | Trust relationship analysis      | Trust relationship map  |
| Controls (D)      | Security control assessment      | Control gap analysis    |
| RAV Calculation   | Quantitative security measure    | RAV score per channel   |

## Constraints

- OSSTMM requires testing ALL controls, not just vulnerabilities
- RAV scoring provides quantifiable metrics; do not skip calculations
- Always test both Class A (process) and Class B (interactive) controls
- Physical and human channel testing requires additional legal authorization
- OSSTMM is channel-specific: findings must be attributed to proper channel
- Do not conflate OSSTMM testing with pure vulnerability assessment
- Results should be comparable across time periods for trend analysis
- Follow ISECOM guidelines for ethical testing practices
