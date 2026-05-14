---
name: ptes-methodology
description: >
  Penetration Testing Execution Standard 7-phase overview: pre-engagement,
  intelligence gathering, threat modeling, vulnerability analysis, exploitation,
  post-exploitation, reporting. Checklists per phase, deliverables, scoping
  guidance. Use when following PTES methodology or planning a structured
  penetration test engagement.
---

# PTES Methodology

## Purpose

Provide a structured, repeatable penetration testing process based on the
Penetration Testing Execution Standard (PTES). This skill covers all seven
phases from initial scoping through final report delivery, with actionable
checklists and tool recommendations for each phase.

## Prerequisites

- Written authorization (Rules of Engagement document signed by asset owner)
- Defined scope boundaries (IP ranges, domains, applications, exclusions)
- Emergency contact information for client and tester
- Nmap, Metasploit, Burp Suite, Nessus/OpenVAS installed
- Secure communication channel established with client

## Core Workflow

### Phase 1 -- Pre-Engagement Interactions

Define the rules, scope, and logistics before any testing begins.

1. Identify stakeholder contacts and escalation paths
2. Define scope: in-scope assets, out-of-scope systems, testing windows
3. Agree on testing type: black-box, gray-box, or white-box
4. Establish rules of engagement (DoS testing, social engineering, physical)
5. Define communication plan and status reporting cadence
6. Sign legal agreements: NDA, authorization letter, liability waiver
7. Confirm emergency stop procedures

**Checklist:**
- [ ] Scope document finalized and signed
- [ ] Authorization letter obtained (per-system if needed)
- [ ] Testing window confirmed
- [ ] VPN / access credentials received (if gray/white box)
- [ ] Emergency contacts exchanged
- [ ] Secure file-sharing method established

**Deliverables:** Scope document, signed authorization, rules of engagement

### Phase 2 -- Intelligence Gathering

Collect information about the target to identify attack surface.

1. Passive reconnaissance (no direct target interaction)
   ```bash
   # DNS enumeration
   dig +short target.com ANY
   whois target.com
   amass enum -passive -d target.com

   # OSINT
   theHarvester -d target.com -b all
   shodan search hostname:target.com
   ```
2. Active reconnaissance (direct target interaction)
   ```bash
   # Network discovery
   nmap -sn 10.0.0.0/24 -oA discovery
   nmap -sV -sC -p- -oA full-scan target.com

   # Web application fingerprinting
   whatweb target.com
   wappalyzer target.com
   ```
3. Document all findings: subdomains, IP addresses, technologies, personnel

**Checklist:**
- [ ] DNS records enumerated (A, AAAA, MX, NS, TXT, CNAME)
- [ ] WHOIS data collected
- [ ] Subdomain enumeration completed
- [ ] Network ranges identified
- [ ] Service versions fingerprinted
- [ ] Web technologies identified
- [ ] Employee/email harvesting completed (if in scope)

**Deliverables:** Asset inventory, network map, technology stack summary

### Phase 3 -- Threat Modeling

Identify the most valuable assets and likely attack paths.

1. Identify business-critical assets and data flows
2. Map trust boundaries and entry points
3. Enumerate threat actors relevant to the organization
4. Rank threats by likelihood and impact
5. Prioritize attack vectors for testing

**Approach:**
- Use STRIDE (Spoofing, Tampering, Repudiation, Info Disclosure, DoS, Elevation)
- Map data flows between components
- Identify crown jewels (databases, credentials stores, payment systems)
- Consider insider vs outsider threat models

**Checklist:**
- [ ] Critical assets identified and ranked
- [ ] Data flow diagrams created
- [ ] Entry points cataloged
- [ ] Attack trees or threat scenarios documented
- [ ] Testing priorities established

**Deliverables:** Threat model document, prioritized attack plan

### Phase 4 -- Vulnerability Analysis

Systematically identify weaknesses in target systems.

1. Automated scanning
   ```bash
   # Network vulnerability scanning
   nmap --script vuln -oA vuln-scan target.com
   openvas-cli --scan-target 10.0.0.0/24

   # Web application scanning
   nikto -h https://target.com
   nuclei -u https://target.com -t cves/
   ```
2. Manual analysis and validation
   ```bash
   # Check for known CVEs
   searchsploit apache 2.4.49
   # Banner grabbing
   nmap -sV --version-intensity 5 -p 80,443 target.com
   ```
3. Correlate findings across scanners to reduce false positives
4. Research exploit availability for confirmed vulnerabilities
5. Rank vulnerabilities by CVSS and exploitability

**Checklist:**
- [ ] Automated vulnerability scans completed
- [ ] False positives identified and removed
- [ ] Manual verification of critical findings
- [ ] CVE mapping completed
- [ ] Exploit availability assessed
- [ ] Vulnerability severity rankings assigned

**Deliverables:** Validated vulnerability list, risk ratings

### Phase 5 -- Exploitation

Attempt to exploit identified vulnerabilities to prove impact.

1. Select targets based on Phase 4 prioritization
2. Prepare exploits and verify in isolated environment when possible
3. Execute exploitation
   ```bash
   # Metasploit example
   msfconsole
   use exploit/multi/handler
   set PAYLOAD windows/meterpreter/reverse_tcp
   set LHOST <attacker_ip>
   run

   # Manual exploitation
   sqlmap -u "https://target.com/page?id=1" --batch --dbs
   ```
4. Document each exploitation attempt (success and failure)
5. Capture evidence: screenshots, command output, timestamps
6. Minimize impact on production systems

**Checklist:**
- [ ] Exploitation plan reviewed against scope
- [ ] Each exploit attempt timestamped and logged
- [ ] Successful compromises documented with evidence
- [ ] Failed attempts documented with reasons
- [ ] No unauthorized systems accessed
- [ ] Client notified of critical findings immediately

**Deliverables:** Exploitation log, evidence screenshots, compromised system list

### Phase 6 -- Post-Exploitation

Determine the real-world impact of successful compromises.

1. Assess the value of the compromised system
2. Attempt privilege escalation
   ```bash
   # Linux privilege escalation
   linpeas.sh
   sudo -l

   # Windows privilege escalation
   winpeas.exe
   whoami /priv
   ```
3. Attempt lateral movement (if in scope)
   ```bash
   # Network pivoting
   crackmapexec smb 10.0.0.0/24 -u user -p pass
   ```
4. Identify sensitive data accessible from compromised position
5. Assess persistence opportunities (document, do not deploy unless authorized)
6. Clean up artifacts

**Checklist:**
- [ ] Privilege escalation attempted and documented
- [ ] Lateral movement assessed (if scoped)
- [ ] Sensitive data exposure documented
- [ ] Persistence mechanisms identified
- [ ] All tools and artifacts removed
- [ ] System integrity verified after testing

**Deliverables:** Impact assessment, lateral movement map, sensitive data findings

### Phase 7 -- Reporting

Produce the final deliverable documenting all findings and recommendations.

1. Executive summary (business impact, risk posture, key findings)
2. Technical findings with evidence
3. Risk ratings per finding (CVSS or custom scale)
4. Remediation recommendations per finding
5. Strategic recommendations for security program improvement
6. Appendices: tool output, raw data, methodology notes

**Report Structure:**
- Executive Summary (1-2 pages)
- Scope and Methodology
- Findings Summary Table (sorted by severity)
- Detailed Findings (description, evidence, impact, remediation)
- Strategic Recommendations
- Appendices

**Checklist:**
- [ ] All findings included with evidence
- [ ] Risk ratings consistent across findings
- [ ] Remediation guidance is specific and actionable
- [ ] Executive summary is non-technical and clear
- [ ] Report reviewed for sensitive data leakage
- [ ] Draft delivered to client for review
- [ ] Final report delivered after feedback

**Deliverables:** Final penetration test report (PDF), raw data archive

## Quick Reference

| Phase                 | Key Tools                              | Primary Output              |
|-----------------------|----------------------------------------|-----------------------------|
| Pre-Engagement        | Document templates, legal forms        | Signed scope/authorization  |
| Intelligence Gathering| Nmap, amass, theHarvester, Shodan      | Asset inventory             |
| Threat Modeling       | STRIDE, attack trees                   | Prioritized attack plan     |
| Vulnerability Analysis| Nessus, OpenVAS, Nikto, Nuclei         | Validated vulnerability list|
| Exploitation          | Metasploit, SQLMap, custom exploits    | Exploitation evidence       |
| Post-Exploitation     | LinPEAS, WinPEAS, CrackMapExec        | Impact assessment           |
| Reporting             | Report templates, CVSS calculator      | Final report                |

## Constraints

- Never test systems outside the agreed scope
- Stop testing immediately if emergency stop is invoked
- Do not exfiltrate real client data; demonstrate access only
- Log all activities with timestamps for audit trail
- Notify the client immediately of any critical/actively-exploited findings
- Comply with all applicable laws and regulations
- Remove all tools, shells, and artifacts after testing
- Store all engagement data encrypted and destroy per retention policy
