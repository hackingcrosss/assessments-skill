---
name: bloodhound-guide
description: BloodHound CE setup and usage, SharpHound/AzureHound data collection, Cypher queries for attack path analysis, identifying shortest paths to Domain Admin, ACL abuse paths, Kerberoastable users, AS-REP roastable accounts, custom queries. Use when using BloodHound for Active Directory attack path analysis.
---

# BloodHound Guide

## Purpose

Provide comprehensive guidance for using BloodHound Community Edition for Active Directory attack path analysis during penetration testing engagements. Covers data collection with SharpHound and AzureHound, Cypher query writing for custom analysis, identifying privilege escalation paths, ACL abuse opportunities, Kerberos attack surfaces, and custom query development for targeted assessments.

## Prerequisites

- BloodHound CE installed (Docker deployment recommended)
- SharpHound collector (latest version from BloodHound GitHub releases)
- AzureHound for Azure AD/Entra ID environments (if applicable)
- Domain-joined Windows system or valid domain credentials for collection
- Network access to domain controllers and LDAP services
- Written authorization for Active Directory enumeration
- Neo4j database knowledge for advanced Cypher queries (helpful but not required)

## Core Workflow

### Phase 1 - BloodHound CE Setup and Configuration

1. Deploy BloodHound CE using Docker Compose
2. Configure initial admin credentials and API access
3. Prepare the environment for data ingestion
4. Verify connectivity and service health

```bash
# BloodHound CE Docker deployment
curl -L https://ghst.ly/getbhce | docker compose -f - up -d

# Default access:
# URL: http://localhost:8080
# Initial password: check docker logs for generated password
docker logs bloodhound-bloodhound-1 2>&1 | grep "Initial Password"

# Verify services are running
docker compose ps

# Alternative: manual Docker Compose setup
# Create docker-compose.yml:
# version: '3'
# services:
#   bloodhound:
#     image: specterops/bloodhound:latest
#     ports:
#       - "8080:8080"
#     environment:
#       - bhe_disable_cypher_qc=false
#   neo4j:
#     image: neo4j:4.4
#     ports:
#       - "7474:7474"
#       - "7687:7687"

# API key generation for automation
# Navigate to Settings > API Keys in BloodHound CE UI
# Generate key for programmatic data upload

# Health check
curl -s http://localhost:8080/api/health | python3 -m json.tool
```

### Phase 2 - Data Collection with SharpHound

1. Select appropriate collection method based on access level
2. Configure collection scope and stealth options
3. Execute collection and verify output
4. Transfer data securely for ingestion

```powershell
# SharpHound collection methods:

# Default collection (recommended starting point)
.\SharpHound.exe -c Default

# All collection methods (comprehensive but noisy)
.\SharpHound.exe -c All

# Specific collection methods:
# Group          - Group membership information
# LocalAdmin     - Local admin rights
# Session        - Active sessions
# Trusts         - Domain trust information
# ACL            - ACL/ACE information
# Container      - Container (OU/GPO) information
# RDP            - Remote Desktop Users
# DCOM           - DCOM rights
# PSRemote       - PowerShell Remoting rights
# ObjectProps    - Object properties
# SPNTargets     - SPN targets
# DCOnly         - Data from DC only (stealth)

.\SharpHound.exe -c Group,LocalAdmin,Session,ACL,Trusts

# Stealth collection (DC-only, no touching workstations)
.\SharpHound.exe -c DCOnly --stealth

# Loop collection (collect sessions over time)
.\SharpHound.exe -c Session --loop --loopduration 02:00:00 --loopinterval 00:05:00

# Target specific domain
.\SharpHound.exe -c All -d target.local

# Target specific domain controller
.\SharpHound.exe -c All --domaincontroller dc01.target.local

# Exclude specific domain controllers
.\SharpHound.exe -c All --excludedcs dc02.target.local

# Output to specific directory
.\SharpHound.exe -c All --outputdirectory C:\Temp\bh_data

# Use LDAP filter for targeted collection
.\SharpHound.exe -c All --ldapfilter "(adminCount=1)"

# Run with alternate credentials (from non-domain-joined machine)
runas /netonly /user:DOMAIN\user "SharpHound.exe -c All"
```

```bash
# Linux collection with bloodhound-python
pip install bloodhound
bloodhound-python -u user -p 'password' -d target.local -ns DC_IP -c All

# Specific collection
bloodhound-python -u user -p 'password' -d target.local \
  -ns DC_IP -c Group,LocalAdmin,Session,ACL,Trusts

# With NTLM hash
bloodhound-python -u user --hashes LMHASH:NTHASH -d target.local \
  -ns DC_IP -c All

# AzureHound for Azure AD/Entra ID
# Install AzureHound
# Download from GitHub releases

# Collect Azure AD data
azurehound -u user@target.com -p 'password' list \
  --tenant TENANT_ID -o azure_data.json

# Collect with device code auth
azurehound list --tenant TENANT_ID -o azure_data.json
```

### Phase 3 - Data Ingestion and Initial Analysis

1. Upload collected data to BloodHound CE
2. Run initial built-in queries for quick wins
3. Identify high-value targets and attack paths
4. Map the domain trust relationships

```bash
# Upload data via BloodHound CE UI:
# 1. Navigate to Upload Data
# 2. Select SharpHound ZIP file
# 3. Wait for ingestion to complete

# Upload via API
curl -X POST http://localhost:8080/api/v2/file-upload \
  -H "Authorization: Bearer API_KEY" \
  -F "file=@bloodhound_data.zip"

# Built-in queries to run first (BloodHound CE UI):
#
# 1. "Find all Domain Admins"
#    - Identifies current Domain Admin group members
#
# 2. "Find Shortest Paths to Domain Admins"
#    - Shows quickest privilege escalation paths
#
# 3. "Find Principals with DCSync Rights"
#    - Users who can perform DCSync attacks
#
# 4. "Find Computers with Unsupported Operating Systems"
#    - Legacy systems that may be vulnerable
#
# 5. "Find All Kerberoastable Users"
#    - Service accounts vulnerable to Kerberoasting
#
# 6. "Find All AS-REP Roastable Users"
#    - Accounts with pre-auth disabled
#
# 7. "List All Owned Principals"
#    - Track compromised accounts (mark as owned)
#
# 8. "Shortest Paths from Owned Principals to Domain Admins"
#    - Attack paths from current position

# Mark compromised users as "Owned" in the UI
# Right-click node > Mark as Owned
# This enables path queries from owned principals
```

### Phase 4 - Cypher Queries for Attack Path Analysis

1. Write custom Cypher queries for targeted analysis
2. Identify ACL abuse paths and delegation issues
3. Find lateral movement opportunities
4. Discover Kerberos attack surfaces

```cypher
-- Find shortest path from owned users to Domain Admin
MATCH p=shortestPath((n {owned:true})-[*1..]->(m:Group {name:"DOMAIN ADMINS@TARGET.LOCAL"}))
RETURN p

-- Find all users with DCSync rights
MATCH (n)-[:MemberOf|GetChanges|GetChangesAll*1..]->(d:Domain)
WHERE n:User OR n:Group
RETURN n.name, d.name

-- Find Kerberoastable users with admin privileges
MATCH (u:User {hasspn:true})-[:MemberOf*1..]->(g:Group)
WHERE g.name CONTAINS "ADMIN"
RETURN u.name, u.serviceprincipalnames, g.name

-- Find AS-REP roastable users
MATCH (u:User {dontreqpreauth:true})
RETURN u.name, u.displayname, u.enabled

-- Find users with constrained delegation
MATCH (u:User {allowedtodelegate: true})
RETURN u.name, u.allowedtodelegate

-- Find computers with unconstrained delegation
MATCH (c:Computer {unconstraineddelegation:true})
WHERE NOT c.name STARTS WITH "DC"
RETURN c.name

-- Find all ACL abuse paths (GenericAll, GenericWrite, WriteDACL, etc.)
MATCH p=(n)-[:GenericAll|GenericWrite|WriteDacl|WriteOwner|ForceChangePassword|AddMember]->(m)
WHERE n <> m
RETURN p LIMIT 100

-- Find users who can reset passwords of other users
MATCH (u:User)-[:ForceChangePassword]->(t:User)
RETURN u.name AS CanReset, t.name AS TargetUser

-- Find paths through Group Policy Objects
MATCH p=(g:GPO)-[:GpLink]->(ou:OU)-[:Contains*1..]->(c:Computer)
RETURN g.name, ou.name, c.name

-- Find users with local admin on multiple computers
MATCH (u:User)-[:AdminTo]->(c:Computer)
WITH u, count(c) AS adminCount
WHERE adminCount > 5
RETURN u.name, adminCount ORDER BY adminCount DESC

-- Find computers where Domain Users have local admin
MATCH (g:Group {name:"DOMAIN USERS@TARGET.LOCAL"})-[:AdminTo]->(c:Computer)
RETURN c.name

-- Find sessions for high-value targets
MATCH (c:Computer)-[:HasSession]->(u:User)-[:MemberOf*1..]->(g:Group {name:"DOMAIN ADMINS@TARGET.LOCAL"})
RETURN c.name, u.name

-- Find all GPO enforcement paths
MATCH p=(g:GPO)-[:GpLink {enforced:true}]->(ou:OU)
RETURN g.name, ou.name

-- Find cross-domain trust paths
MATCH p=(d1:Domain)-[:TrustedBy]->(d2:Domain)
RETURN d1.name, d2.name, p
```

### Phase 5 - ACL Abuse Path Identification

1. Enumerate dangerous ACL configurations
2. Identify writable attributes on sensitive objects
3. Map delegation abuse opportunities
4. Plan ACL-based privilege escalation chains

```cypher
-- Find WriteDACL abuse paths to Domain Admins
MATCH p=shortestPath((n)-[:WriteDacl|WriteOwner*1..]->(g:Group {name:"DOMAIN ADMINS@TARGET.LOCAL"}))
WHERE NOT n = g
RETURN p

-- Find users who can add members to privileged groups
MATCH (n)-[:AddMember]->(g:Group)
WHERE g.name CONTAINS "ADMIN" OR g.name CONTAINS "OPERATOR"
RETURN n.name, g.name

-- Find GenericAll on user objects (full control)
MATCH (n)-[:GenericAll]->(u:User)
WHERE n <> u
RETURN n.name, u.name

-- Find GenericWrite on computer objects
MATCH (n)-[:GenericWrite]->(c:Computer)
RETURN n.name, c.name

-- Find paths through certificate templates (ESC1-ESC8)
MATCH (n)-[:Enroll|AutoEnroll]->(ct:CertTemplate)-[:PublishedTo]->(ca:EnterpriseCA)
WHERE ct.enrolleesuppliessubject = true AND ct.requiresmanagerapproval = false
RETURN n.name, ct.name, ca.name

-- Find Shadow Admin paths (indirect admin access)
MATCH p=shortestPath((n:User)-[*1..6]->(m:Group {name:"DOMAIN ADMINS@TARGET.LOCAL"}))
WHERE NOT (n)-[:MemberOf*1..]->(m)
AND n.enabled = true
RETURN n.name, length(p) AS pathLength
ORDER BY pathLength ASC

-- Find accounts with SPN that have admin paths
MATCH (u:User {hasspn:true})
MATCH p=shortestPath((u)-[*1..]->(g:Group {name:"DOMAIN ADMINS@TARGET.LOCAL"}))
RETURN u.name, u.serviceprincipalnames, length(p) AS pathLength

-- Identify LAPS readers (who can read local admin passwords)
MATCH (n)-[:ReadLAPSPassword]->(c:Computer)
RETURN n.name, c.name
```

### Phase 6 - Reporting and Attack Path Documentation

1. Export attack paths as visual diagrams
2. Document each step in the attack chain
3. Provide remediation guidance for each path
4. Prioritize findings by path length and impact

```
# Attack path documentation format:
#
# Path ID: AP-001
# Description: Shortest path from compromised user to Domain Admin
# Start Node: jsmith@target.local (owned)
# End Node: Domain Admins@target.local
# Path Length: 4 hops
#
# Step 1: jsmith is member of IT-Support group
#   Relationship: MemberOf
#   Risk: None (normal group membership)
#
# Step 2: IT-Support has GenericAll on SVC-SQL account
#   Relationship: GenericAll
#   Risk: HIGH - Full control over service account
#   Attack: Reset password or set SPN for Kerberoasting
#
# Step 3: SVC-SQL has AdminTo on SQL-SERVER-01
#   Relationship: AdminTo
#   Risk: HIGH - Local admin on SQL server
#   Attack: Authenticate and extract credentials from memory
#
# Step 4: Domain Admin session on SQL-SERVER-01
#   Relationship: HasSession
#   Risk: CRITICAL - Domain Admin token available
#   Attack: Token impersonation or credential extraction
#
# Remediation:
# 1. Remove GenericAll ACE from IT-Support on SVC-SQL
# 2. Implement tiered admin model (DA only on DCs)
# 3. Configure LAPS for local admin password rotation
# 4. Enable Protected Users group for DA accounts
# 5. Implement credential guard on servers

# BloodHound CE export options:
# - Screenshot attack paths from the graph view
# - Export Cypher query results as CSV
# - Generate path reports from the UI
# - Use API to extract data programmatically

# Custom report queries for executive summary:
# Total users:
MATCH (u:User) RETURN count(u)
# Total computers:
MATCH (c:Computer) RETURN count(c)
# Users with path to DA:
MATCH p=shortestPath((u:User)-[*1..]->(g:Group {name:"DOMAIN ADMINS@TARGET.LOCAL"}))
WHERE u.enabled = true
RETURN count(DISTINCT u)
# Average path length to DA:
MATCH p=shortestPath((u:User)-[*1..]->(g:Group {name:"DOMAIN ADMINS@TARGET.LOCAL"}))
WHERE u.enabled = true
RETURN avg(length(p))
```

## Quick Reference

| Item | Detail |
|------|--------|
| BloodHound CE Deploy | `curl -L https://ghst.ly/getbhce \| docker compose -f - up -d` |
| BloodHound CE URL | `http://localhost:8080` (default) |
| SharpHound Default | `.\SharpHound.exe -c Default` |
| SharpHound All | `.\SharpHound.exe -c All` |
| SharpHound Stealth | `.\SharpHound.exe -c DCOnly --stealth` |
| Linux Collector | `bloodhound-python -u user -p pass -d domain -c All` |
| AzureHound | `azurehound list --tenant TENANT_ID -o output.json` |
| Mark Owned | Right-click node in UI > Mark as Owned |
| DA Group Pattern | `DOMAIN ADMINS@DOMAIN.LOCAL` (uppercase) |
| Session Loop | `--loop --loopduration 02:00:00 --loopinterval 00:05:00` |
| Key Relationships | MemberOf, AdminTo, HasSession, GenericAll, WriteDacl |
| Data Upload | UI drag-and-drop or API POST to `/api/v2/file-upload` |

## Constraints

- SharpHound collection generates significant LDAP traffic; coordinate with blue team
- Session collection (`-c Session`) requires local admin or specific privileges on targets
- Running SharpHound with `-c All` is noisy and likely to trigger security alerts
- Always use the `--stealth` flag when detection avoidance is required
- BloodHound data contains sensitive AD structure information; protect collection files
- Cypher queries against large datasets may be slow; add LIMIT clauses for initial exploration
- Mark nodes as owned only for actually compromised accounts to maintain accurate paths
- AzureHound requires appropriate Azure AD permissions for complete data collection
- Data becomes stale quickly; recollect periodically during extended engagements
- Delete all BloodHound data and collection files after engagement completion
