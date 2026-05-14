---
name: domain-trust-enumeration
description: >
  Forest/domain trust relationship mapping, trust direction analysis
  (one-way/two-way/transitive), cross-trust access testing, nltest/dsquery
  for trust enumeration, BloodHound trust visualization. Use when mapping
  Active Directory trust relationships or testing cross-domain access.
---

# Domain Trust Enumeration

## Purpose

Map and analyze Active Directory trust relationships between domains and forests
to identify cross-domain attack paths, transitive trust exploitation opportunities,
and privilege escalation vectors across trust boundaries. Trust relationships define
how authentication and authorization flow between AD domains, and misconfigurations
or overly permissive trusts frequently enable attackers to move from a compromised
domain to additional domains or forests.

## Prerequisites

- Network access to domain controllers across trusted domains (TCP 88, 389, 445,
  135, 3268)
- Tools installed: ldapsearch, netexec (formerly CrackMapExec), impacket suite,
  BloodHound with bloodhound-python, rpcclient, nmap, adidnsdump
- At least one set of valid domain credentials in the compromised domain
- Knowledge of the primary domain name and DC addresses
- Understanding of AD trust types (parent-child, tree-root, external, forest,
  shortcut, realm)
- Understanding of trust properties (transitive, non-transitive, SID filtering,
  selective authentication)

## Core Workflow

### Phase 1: Trust Discovery

Identify trust relationships from the current domain.

1. Enumerate trusts via LDAP:
   ```
   ldapsearch -x -H ldap://<dc-ip> -D '<domain>\<username>' -w '<password>' \
     -b '<base-dn>' "(objectclass=trustedDomain)" \
     cn trustDirection trustType trustAttributes flatName \
     securityIdentifier trustPartner
   ```

2. Enumerate trusts with rpcclient:
   ```
   rpcclient -U '<domain>\<username>%<password>' <dc-ip> \
     -c "enumtrusts"
   ```

3. Get detailed trust information with rpcclient:
   ```
   rpcclient -U '<domain>\<username>%<password>' <dc-ip> \
     -c "getdompwinfo"
   rpcclient -U '<domain>\<username>%<password>' <dc-ip> \
     -c "dsroledominfo"
   ```

4. Enumerate trusts with NetExec:
   ```
   netexec smb <dc-ip> -u <username> -p <password> --trusts
   ```

5. BloodHound trust data collection:
   ```
   bloodhound-python -d <domain> -u <username> -p <password> \
     -dc <dc-hostname> -c Trusts -ns <dc-ip> --zip
   ```

6. LDAP Global Catalog trust enumeration (cross-forest):
   ```
   ldapsearch -x -H ldap://<dc-ip>:3268 -D '<domain>\<username>' -w '<password>' \
     -b "" "(objectclass=trustedDomain)" cn trustPartner trustDirection
   ```

7. Discover trust partner domain controllers:
   ```
   dig SRV _ldap._tcp.dc._msdcs.<trusted-domain>
   dig SRV _kerberos._tcp.<trusted-domain>
   ```

### Phase 2: Trust Direction and Type Analysis

Classify each trust relationship by direction, type, and properties.

1. Interpret trustDirection values:
   - 0: Disabled
   - 1: Inbound (trusted domain trusts current domain)
   - 2: Outbound (current domain trusts the other domain)
   - 3: Bidirectional (two-way trust)

2. Interpret trustType values:
   - 1: Windows NT (downlevel)
   - 2: Active Directory (uplevel)
   - 3: MIT Kerberos realm
   - 4: DCE

3. Key trustAttributes bit flags:
   - 0x00000001: Non-transitive
   - 0x00000004: SID filtering (quarantined)
   - 0x00000008: Forest transitive
   - 0x00000020: Within forest
   - 0x00000040: Treat as external

4. Parse trust details from LDAP output:
   ```
   ldapsearch -x -H ldap://<dc-ip> -D '<domain>\<username>' -w '<password>' \
     -b '<base-dn>' "(objectclass=trustedDomain)" \
     cn trustDirection trustType trustAttributes | \
     python3 -c "
   import sys
   directions = {0:'Disabled', 1:'Inbound', 2:'Outbound', 3:'Bidirectional'}
   types = {1:'Downlevel', 2:'Active Directory', 3:'MIT Kerberos', 4:'DCE'}
   for line in sys.stdin:
     line = line.strip()
     if line.startswith('cn:'):
       print(f'\nTrust: {line.split(\":\")[1].strip()}')
     elif line.startswith('trustDirection:'):
       val = int(line.split(':')[1].strip())
       print(f'  Direction: {directions.get(val, \"Unknown\")} ({val})')
     elif line.startswith('trustType:'):
       val = int(line.split(':')[1].strip())
       print(f'  Type: {types.get(val, \"Unknown\")} ({val})')
     elif line.startswith('trustAttributes:'):
       val = int(line.split(':')[1].strip())
       print(f'  Attributes: {val} (hex: {hex(val)})')
   "
   ```

5. Identify trusts without SID filtering (SID history attack surface):
   ```
   ldapsearch -x -H ldap://<dc-ip> -D '<domain>\<username>' -w '<password>' \
     -b '<base-dn>' "(&(objectclass=trustedDomain)(!(trustAttributes:1.2.840.113556.1.4.803:=4)))" \
     cn trustPartner trustDirection
   ```

6. Identify forest trusts (cross-forest attack surface):
   ```
   ldapsearch -x -H ldap://<dc-ip> -D '<domain>\<username>' -w '<password>' \
     -b '<base-dn>' "(&(objectclass=trustedDomain)(trustAttributes:1.2.840.113556.1.4.803:=8))" \
     cn trustPartner
   ```

### Phase 3: Cross-Trust Access Testing

Test authentication and access across trust boundaries.

1. Test cross-trust authentication:
   ```
   netexec smb <trusted-dc-ip> -u <username> -p <password> -d <current-domain>
   ```

2. Enumerate users in trusted domain:
   ```
   netexec smb <trusted-dc-ip> -u <username> -p <password> -d <current-domain> --users
   ```

3. Enumerate shares in trusted domain:
   ```
   netexec smb <trusted-dc-ip> -u <username> -p <password> -d <current-domain> --shares
   ```

4. Test Kerberos authentication across trust:
   ```
   impacket-getTGT <current-domain>/<username>:<password> -dc-ip <current-dc>
   export KRB5CCNAME=<username>.ccache
   impacket-getST -spn cifs/<trusted-dc-hostname> -dc-ip <current-dc> \
     <current-domain>/<username> -k -no-pass
   ```

5. LDAP query against trusted domain:
   ```
   ldapsearch -x -H ldap://<trusted-dc-ip> -D '<current-domain>\<username>' -w '<password>' \
     -b '<trusted-base-dn>' "(objectclass=user)" sAMAccountName -LLL | head -50
   ```

6. Test cross-trust RPC access:
   ```
   rpcclient -U '<current-domain>\<username>%<password>' <trusted-dc-ip> \
     -c "enumdomusers"
   ```

7. Enumerate foreign security principals (cross-domain group members):
   ```
   ldapsearch -x -H ldap://<dc-ip> -D '<domain>\<username>' -w '<password>' \
     -b 'CN=ForeignSecurityPrincipals,<base-dn>' "(objectclass=foreignSecurityPrincipal)" \
     cn distinguishedName
   ```

### Phase 4: BloodHound Trust Analysis

Visualize and analyze trust relationships with BloodHound.

1. Collect trust data with bloodhound-python:
   ```
   bloodhound-python -d <domain> -u <username> -p <password> \
     -dc <dc-hostname> -c All -ns <dc-ip> --zip
   ```

2. Collect data from trusted domain (if access exists):
   ```
   bloodhound-python -d <trusted-domain> -u <username>@<current-domain> \
     -p <password> -dc <trusted-dc-hostname> -c All -ns <trusted-dc-ip> --zip
   ```

3. BloodHound Cypher queries for trust analysis:
   ```
   // Find all domain trusts
   MATCH p=(:Domain)-[:TrustedBy]->(:Domain) RETURN p

   // Find bidirectional trusts
   MATCH (d1:Domain)-[:TrustedBy]->(d2:Domain)-[:TrustedBy]->(d1) RETURN d1.name, d2.name

   // Find cross-domain group memberships
   MATCH p=(u:User)-[:MemberOf*1..]->(g:Group) WHERE u.domain <> g.domain RETURN p

   // Find users with cross-domain admin rights
   MATCH p=shortestPath((u:User)-[*1..]->(c:Computer))
   WHERE u.domain <> c.domain AND u.domain = '<current-domain>'
   RETURN p LIMIT 50

   // Find cross-trust attack paths to Domain Admins
   MATCH p=shortestPath((u:User {domain:'<current-domain>'})-[*1..]->
     (g:Group {name:'DOMAIN ADMINS@<trusted-domain>'}))
   RETURN p
   ```

4. Identify SID history abuse opportunities:
   ```
   // Find users with SID history
   MATCH (u:User) WHERE u.sidhistory IS NOT NULL AND size(u.sidhistory) > 0
   RETURN u.name, u.sidhistory
   ```

5. Analyze foreign group memberships:
   ```
   // Find groups containing foreign members
   MATCH (u)-[:MemberOf]->(g:Group) WHERE u.domain <> g.domain
   RETURN g.name, g.domain, collect(u.name)
   ```

### Phase 5: SID History and Golden Ticket Cross-Trust Attacks

Assess conditions for cross-trust privilege escalation.

1. Check for SID history on user accounts:
   ```
   ldapsearch -x -H ldap://<dc-ip> -D '<domain>\<username>' -w '<password>' \
     -b '<base-dn>' "(sIDHistory=*)" sAMAccountName sIDHistory
   ```

2. Identify the SID of the trusted domain's Domain Admins group:
   ```
   rpcclient -U '<domain>\<username>%<password>' <trusted-dc-ip> \
     -c "lookupnames 'Domain Admins'"
   ```

3. Check if SID filtering is enabled (prevents SID history attacks):
   ```
   ldapsearch -x -H ldap://<dc-ip> -D '<domain>\<username>' -w '<password>' \
     -b '<base-dn>' "(&(objectclass=trustedDomain)(cn=<trusted-domain-name>))" \
     trustAttributes
   # If trustAttributes includes 0x4, SID filtering is enabled
   ```

4. Identify trust key for inter-realm TGT:
   ```
   # The trust key is stored in the trustedDomain object
   # Requires Domain Admin access to extract
   impacket-secretsdump <domain>/<admin>:<password>@<dc-ip> -just-dc-user '<trusted-domain>$'
   ```

5. Test selective authentication configuration:
   ```
   # Check if "Allowed to Authenticate" permission is required
   ldapsearch -x -H ldap://<dc-ip> -D '<domain>\<username>' -w '<password>' \
     -b '<base-dn>' "(&(objectclass=trustedDomain)(cn=<trust>))" \
     trustAttributes
   # Bit 0x00000010 (16) indicates cross-organization / selective auth
   ```

6. Enumerate parent-child trust relationships:
   ```
   ldapsearch -x -H ldap://<dc-ip> -D '<domain>\<username>' -w '<password>' \
     -b '<base-dn>' "(&(objectclass=trustedDomain)(trustAttributes:1.2.840.113556.1.4.803:=32))" \
     cn trustPartner
   # Bit 0x20 (32) = WITHIN_FOREST, indicating parent-child or tree-root trust
   ```

### Phase 6: Trust Enumeration from Windows (PowerView/nltest)

Commands for when a Windows host is available.

1. nltest trust enumeration:
   ```
   nltest /domain_trusts /all_trusts /v
   nltest /dsgetdc:<trusted-domain>
   ```

2. PowerView and AD Module trust enumeration:
   ```
   Get-DomainTrust
   Get-DomainTrust -Domain <trusted-domain>
   Get-ForestTrust
   Get-ADTrust -Filter *
   ```

3. Enumerate cross-domain group memberships:
   ```
   Get-DomainForeignGroupMember -Domain <trusted-domain>
   Get-DomainForeignUser -Domain <trusted-domain>
   ```

## Quick Reference

| Task                          | Command                                                 |
|-------------------------------|---------------------------------------------------------|
| Enumerate trusts (LDAP)       | `ldapsearch -b "<dn>" "(objectclass=trustedDomain)"`    |
| Enumerate trusts (NetExec)    | `netexec smb <dc> -u USER -p PASS --trusts`             |
| Enumerate trusts (rpcclient)  | `rpcclient <dc> -c "enumtrusts"`                        |
| BloodHound trust collection   | `bloodhound-python -c Trusts -d DOM`                    |
| Cross-trust auth test         | `netexec smb <trusted-dc> -u USER -p PASS -d DOM`       |
| SID history check             | `ldapsearch "(sIDHistory=*)" sAMAccountName sIDHistory`  |
| SID filtering check           | Check trustAttributes for bit 0x4                       |
| Foreign principals            | `ldapsearch -b "CN=ForeignSecurityPrincipals,<dn>"`     |
| nltest (Windows)              | `nltest /domain_trusts /all_trusts /v`                  |
| PowerView (Windows)           | `Get-DomainTrust`                                       |

## Constraints

- Always operate within the authorized scope of engagement; cross-trust access
  may extend into domains not included in the scope.
- Verify with the client that enumeration of trusted domains is authorized
  before performing cross-trust access testing.
- SID history attacks require Domain Admin access in the compromised domain
  and may not be possible if SID filtering is enabled.
- Cross-forest golden ticket attacks are limited by SID filtering on forest
  trusts; only intra-forest trusts lack SID filtering by default.
- Trust enumeration generates LDAP and Kerberos traffic to multiple domain
  controllers; advanced monitoring may detect this.
- BloodHound data across multiple domains is sensitive; secure appropriately.
- Selective authentication trusts restrict which accounts can authenticate
  across the trust boundary.
- Parent-child trusts within the same forest are always transitive and
  bidirectional; this cannot be changed.
- Document all discovered trust relationships, directions, types, and
  cross-trust access paths for the engagement report.
