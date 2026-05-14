---
name: mitre-attack-framework
description: >
  MITRE ATT&CK tactics overview (Reconnaissance through Impact), mapping
  pentest activities to ATT&CK techniques, using ATT&CK Navigator, reporting
  findings with ATT&CK references, detection coverage analysis. Use when
  mapping penetration test activities to MITRE ATT&CK framework.
---

# MITRE ATT&CK Framework

## Purpose

Map penetration testing activities to the MITRE ATT&CK knowledge base for
standardized technique identification, detection gap analysis, and structured
reporting. This skill covers all 14 Enterprise ATT&CK tactics, technique
mapping workflows, ATT&CK Navigator usage, and integration of ATT&CK
references into pentest deliverables.

## Prerequisites

- Familiarity with ATT&CK matrix structure (tactics, techniques, sub-techniques)
- ATT&CK Navigator (https://mitre-attack.github.io/attack-navigator/)
- Access to ATT&CK STIX data or the ATT&CK website
- Python 3 with `mitreattack-python` library (optional, for automation)
- Penetration test findings to map

## Core Workflow

### Phase 1 -- Understand ATT&CK Structure

The Enterprise ATT&CK matrix contains 14 tactics representing adversary goals.

| ID    | Tactic                  | Description                                    |
|-------|-------------------------|------------------------------------------------|
| TA0043| Reconnaissance          | Gathering information for planning              |
| TA0042| Resource Development    | Establishing resources for operations           |
| TA0001| Initial Access          | Getting into the network                        |
| TA0002| Execution               | Running malicious code                          |
| TA0003| Persistence             | Maintaining foothold                            |
| TA0004| Privilege Escalation    | Gaining higher-level permissions                |
| TA0005| Defense Evasion         | Avoiding detection                              |
| TA0006| Credential Access       | Stealing credentials                            |
| TA0007| Discovery               | Understanding the environment                   |
| TA0008| Lateral Movement        | Moving through the network                      |
| TA0009| Collection              | Gathering data of interest                      |
| TA0011| Command and Control     | Communicating with compromised systems          |
| TA0010| Exfiltration            | Stealing data out of the network                |
| TA0040| Impact                  | Manipulating, interrupting, or destroying       |

Each tactic contains techniques (e.g., T1566 Phishing under Initial Access)
and sub-techniques (e.g., T1566.001 Spearphishing Attachment).

### Phase 2 -- Map Pentest Activities to ATT&CK

During or after testing, map each activity to the appropriate technique.

**Common pentest-to-ATT&CK mappings:**

```
Reconnaissance Phase:
  Port scanning         -> T1046 Network Service Discovery
  OSINT gathering       -> T1593 Search Open Websites/Domains
  DNS enumeration       -> T1596 Search Open Technical Databases

Initial Access:
  Phishing (if scoped)  -> T1566 Phishing
  Exploiting public app -> T1190 Exploit Public-Facing Application
  Valid credentials      -> T1078 Valid Accounts

Execution:
  PowerShell usage      -> T1059.001 PowerShell
  Python scripts        -> T1059.006 Python
  Command line          -> T1059 Command and Scripting Interpreter

Privilege Escalation:
  Sudo misconfiguration -> T1548.003 Sudo and Sudo Caching
  Token impersonation   -> T1134 Access Token Manipulation
  Kernel exploit        -> T1068 Exploitation for Privilege Escalation

Credential Access:
  Kerberoasting         -> T1558.003 Kerberoasting
  LSASS dumping         -> T1003.001 LSASS Memory
  Password spraying     -> T1110.003 Password Spraying

Lateral Movement:
  Pass-the-Hash         -> T1550.002 Pass the Hash
  RDP                   -> T1021.001 Remote Desktop Protocol
  PSExec                -> T1569.002 Service Execution
  SMB/Windows Admin     -> T1021.002 SMB/Windows Admin Shares
```

### Phase 3 -- Use ATT&CK Navigator for Visualization

1. Open ATT&CK Navigator (web or local instance)
2. Create a new layer for the engagement
3. Color-code techniques based on testing results:
   ```
   Red     = Successfully exploited
   Orange  = Attempted but failed
   Yellow  = Identified but not tested
   Green   = Tested and properly defended
   Blue    = Detection confirmed
   ```
4. Export the layer as JSON for reproducibility
   ```json
   {
     "name": "Pentest Engagement 2024-Q1",
     "versions": { "attack": "14", "navigator": "4.9" },
     "domain": "enterprise-attack",
     "techniques": [
       {
         "techniqueID": "T1190",
         "color": "#ff0000",
         "comment": "Exploited CVE-2024-XXXX on web server",
         "enabled": true
       },
       {
         "techniqueID": "T1110.003",
         "color": "#ff6600",
         "comment": "Password spraying blocked by account lockout",
         "enabled": true
       }
     ]
   }
   ```

### Phase 4 -- Detection Coverage Analysis

Compare tested techniques against the organization's detection capabilities.

1. Obtain the organization's detection coverage layer (if available)
2. Overlay pentest activity layer with detection layer
   ```bash
   # Using mitreattack-python for programmatic analysis
   pip install mitreattack-python

   python3 << 'PYEOF'
   from mitreattack.navlayers import Layer

   # Load layers
   pentest_layer = Layer()
   pentest_layer.from_file("pentest-layer.json")

   detection_layer = Layer()
   detection_layer.from_file("detection-layer.json")

   # Identify gaps: techniques we exploited that were not detected
   pentest_techs = {t.techniqueID for t in pentest_layer.layer.techniques}
   detected_techs = {t.techniqueID for t in detection_layer.layer.techniques}

   gaps = pentest_techs - detected_techs
   print(f"Detection gaps: {len(gaps)} techniques")
   for gap in sorted(gaps):
       print(f"  - {gap}")
   PYEOF
   ```
3. Document detection gaps per tactic
4. Recommend detection improvements using ATT&CK data sources

### Phase 5 -- Integrate ATT&CK into Reporting

Structure pentest findings with ATT&CK references.

**Finding template with ATT&CK mapping:**
```markdown
### Finding: Kerberoasting Attack Successful

**ATT&CK Reference:** T1558.003 - Kerberoasting
**Tactic:** Credential Access (TA0006)
**Platform:** Windows
**Data Sources:** Active Directory, Network Traffic

**Description:**
Service accounts with SPNs were identified and their TGS tickets were
requested and cracked offline, yielding plaintext passwords.

**Tools Used:**
- GetUserSPNs.py (Impacket)
- hashcat

**Commands:**
GetUserSPNs.py domain/user:pass -dc-ip 10.0.0.1 -request
hashcat -m 13100 hashes.txt wordlist.txt

**Detection Recommendations:**
- Monitor for anomalous TGS-REQ requests (Event ID 4769)
- Alert on high volume of service ticket requests from single source
- Implement AES encryption for service accounts

**ATT&CK Mitigations:**
- M1027: Password Policies (strong service account passwords)
- M1041: Encrypt Sensitive Information (use AES, not RC4)
```

### Phase 6 -- Campaign-Level ATT&CK Analysis

Assess the complete attack chain using ATT&CK.

1. Plot the full attack path through ATT&CK tactics
2. Identify the most critical technique in each chain
3. Determine where detection could have broken the chain
4. Recommend controls at the earliest feasible detection point

**Example attack chain:**
```
T1593 (Recon: Search Open Websites)
  -> T1190 (Initial Access: Exploit Public-Facing App)
    -> T1059.001 (Execution: PowerShell)
      -> T1068 (Priv Esc: Exploitation for Priv Esc)
        -> T1003.001 (Credential Access: LSASS Memory)
          -> T1550.002 (Lateral Movement: Pass the Hash)
            -> T1078 (Domain Admin via Valid Accounts)
```

## Quick Reference

| Pentest Activity             | ATT&CK Technique         | Tactic              |
|------------------------------|--------------------------|---------------------|
| Port scanning                | T1046                    | Discovery           |
| Web app exploitation         | T1190                    | Initial Access      |
| Phishing emails              | T1566                    | Initial Access      |
| PowerShell execution         | T1059.001                | Execution           |
| Scheduled task persistence   | T1053.005                | Persistence         |
| Sudo abuse                   | T1548.003                | Privilege Escalation|
| AMSI bypass                  | T1562.001                | Defense Evasion     |
| Credential dumping           | T1003                    | Credential Access   |
| AD enumeration               | T1087.002                | Discovery           |
| Pass-the-Hash                | T1550.002                | Lateral Movement    |
| Data staging                 | T1074                    | Collection          |
| DNS tunneling C2             | T1071.004                | Command and Control |
| Data exfiltration over HTTPS | T1048.002                | Exfiltration        |
| Ransomware simulation        | T1486                    | Impact              |

## Constraints

- ATT&CK is updated regularly; always reference the version used
- Not all pentest activities map cleanly to a single technique
- Sub-techniques provide more precision; prefer them over parent techniques
- ATT&CK covers what adversaries do, not how well you test
- Use ATT&CK for communication, not as a testing checklist
- Detection coverage analysis requires organization's detection data
- Navigator layers should be exported and included with deliverables
- ATT&CK IDs are not severity ratings; pair with CVSS or risk ratings
