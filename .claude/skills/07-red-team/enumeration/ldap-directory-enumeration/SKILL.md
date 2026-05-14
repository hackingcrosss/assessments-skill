---
name: ldap-directory-enumeration
description: >
  LDAP anonymous bind testing, ldapsearch queries, base DN discovery,
  user/group enumeration, schema extraction, password policy retrieval,
  LDAP injection for information gathering. Use when enumerating LDAP
  directory services or extracting directory information.
---

# LDAP Directory Enumeration

## Purpose

Enumerate Lightweight Directory Access Protocol (LDAP) services to discover
directory structure, extract user accounts, group memberships, organizational
units, password policies, and other sensitive directory information. LDAP
directories (particularly Active Directory) are central to enterprise identity
management, and thorough enumeration reveals attack paths including privilege
escalation targets, password policy weaknesses, and service accounts.

## Prerequisites

- Network access to target LDAP ports (TCP 389 for LDAP, TCP 636 for LDAPS,
  TCP 3268 for Global Catalog, TCP 3269 for Global Catalog over SSL)
- Tools installed: ldapsearch, nmap, ldapdomaindump, windapsearch, python-ldap,
  ad-ldap-enum, jxplorer (optional GUI), impacket suite
- Knowledge of target domain name (for base DN construction)
- Optional: valid domain credentials for authenticated enumeration
- Understanding of LDAP query syntax and filter operators

## Core Workflow

### Phase 1: LDAP Service Discovery and Fingerprinting

Identify LDAP services and determine server characteristics.

1. Scan for LDAP services:
   ```
   nmap -p 389,636,3268,3269 --open -sV -oA ldap-discovery <target-range>
   ```

2. Nmap LDAP root DSE enumeration:
   ```
   nmap -p 389 --script ldap-rootdse -oN ldap-rootdse.txt <target>
   ```

3. Extract naming contexts and base DN:
   ```
   ldapsearch -x -H ldap://<target> -s base namingContexts
   ```

4. Query root DSE for server capabilities:
   ```
   ldapsearch -x -H ldap://<target> -s base "(objectclass=*)" \
     namingContexts defaultNamingContext rootDomainNamingContext \
     configurationNamingContext schemaNamingContext supportedLDAPVersion \
     supportedSASLMechanisms dnsHostName
   ```

5. Test LDAPS connectivity:
   ```
   ldapsearch -x -H ldaps://<target>:636 -s base namingContexts
   ```

6. Nmap LDAP service info script:
   ```
   nmap -p 389 --script ldap-search -oN ldap-search.txt <target>
   ```

### Phase 2: Anonymous Bind Testing

Determine if the LDAP server allows unauthenticated queries.

1. Test anonymous bind with base search:
   ```
   ldapsearch -x -H ldap://<target> -b "<base-dn>" "(objectclass=*)" -LLL
   ```

2. Test anonymous bind for user enumeration:
   ```
   ldapsearch -x -H ldap://<target> -b "<base-dn>" \
     "(objectclass=user)" sAMAccountName cn mail -LLL
   ```

3. Anonymous bind with nmap:
   ```
   nmap -p 389 --script ldap-search \
     --script-args 'ldap.base="<base-dn>"' <target>
   ```

4. Test anonymous enumeration of domain controllers:
   ```
   ldapsearch -x -H ldap://<target> -b "<base-dn>" \
     "(&(objectCategory=computer)(userAccountControl:1.2.840.113556.1.4.803:=8192))" \
     cn dNSHostName -LLL
   ```

5. Check if anonymous bind returns useful attributes:
   ```
   ldapsearch -x -H ldap://<target> -b "<base-dn>" \
     "(objectclass=*)" -LLL | head -100
   ```

### Phase 3: User and Group Enumeration

Extract user accounts, groups, and organizational structure.

1. Enumerate all users:
   ```
   ldapsearch -x -H ldap://<target> -D "<bind-dn>" -w "<password>" \
     -b "<base-dn>" "(objectclass=user)" \
     sAMAccountName cn mail description memberOf userAccountControl -LLL
   ```

2. Enumerate all groups and their members:
   ```
   ldapsearch -x -H ldap://<target> -D "<bind-dn>" -w "<password>" \
     -b "<base-dn>" "(objectclass=group)" \
     cn member description -LLL
   ```

3. Find Domain Admins group members:
   ```
   ldapsearch -x -H ldap://<target> -D "<bind-dn>" -w "<password>" \
     -b "<base-dn>" "(&(objectclass=group)(cn=Domain Admins))" member -LLL
   ```

4. Enumerate organizational units:
   ```
   ldapsearch -x -H ldap://<target> -D "<bind-dn>" -w "<password>" \
     -b "<base-dn>" "(objectclass=organizationalUnit)" ou description -LLL
   ```

5. Find disabled accounts:
   ```
   ldapsearch -x -H ldap://<target> -D "<bind-dn>" -w "<password>" \
     -b "<base-dn>" "(&(objectclass=user)(userAccountControl:1.2.840.113556.1.4.803:=2))" \
     sAMAccountName -LLL
   ```

6. Find accounts with no password required:
   ```
   ldapsearch -x -H ldap://<target> -D "<bind-dn>" -w "<password>" \
     -b "<base-dn>" "(&(objectclass=user)(userAccountControl:1.2.840.113556.1.4.803:=32))" \
     sAMAccountName -LLL
   ```

7. Find accounts with password never expires:
   ```
   ldapsearch -x -H ldap://<target> -D "<bind-dn>" -w "<password>" \
     -b "<base-dn>" "(&(objectclass=user)(userAccountControl:1.2.840.113556.1.4.803:=65536))" \
     sAMAccountName -LLL
   ```

8. Automated enumeration with ldapdomaindump:
   ```
   ldapdomaindump -u '<domain>\<username>' -p '<password>' <target> -o ldap-dump/
   ```

### Phase 4: Service Account and SPN Discovery

Identify service accounts and Kerberos Service Principal Names.

1. Find accounts with SPNs (Kerberoastable):
   ```
   ldapsearch -x -H ldap://<target> -D "<bind-dn>" -w "<password>" \
     -b "<base-dn>" "(&(objectclass=user)(servicePrincipalName=*))" \
     sAMAccountName servicePrincipalName -LLL
   ```

2. Find computer accounts:
   ```
   ldapsearch -x -H ldap://<target> -D "<bind-dn>" -w "<password>" \
     -b "<base-dn>" "(objectclass=computer)" \
     cn dNSHostName operatingSystem operatingSystemVersion -LLL
   ```

3. Find managed service accounts:
   ```
   ldapsearch -x -H ldap://<target> -D "<bind-dn>" -w "<password>" \
     -b "<base-dn>" "(objectclass=msDS-ManagedServiceAccount)" \
     sAMAccountName -LLL
   ```

4. Find accounts with delegation enabled:
   ```
   ldapsearch -x -H ldap://<target> -D "<bind-dn>" -w "<password>" \
     -b "<base-dn>" "(&(objectclass=user)(userAccountControl:1.2.840.113556.1.4.803:=524288))" \
     sAMAccountName -LLL
   ```

5. Windapsearch for automated SPN discovery:
   ```
   windapsearch -d <domain> --dc <target> -u <username> -p <password> \
     --custom "(&(objectclass=user)(servicePrincipalName=*))" \
     --attrs sAMAccountName,servicePrincipalName
   ```

### Phase 5: Password Policy and Security Configuration

Extract password policies and security-relevant configurations.

1. Retrieve default domain password policy:
   ```
   ldapsearch -x -H ldap://<target> -D "<bind-dn>" -w "<password>" \
     -b "<base-dn>" "(objectclass=domain)" \
     minPwdLength maxPwdAge minPwdAge pwdHistoryLength lockoutThreshold \
     lockoutDuration lockoutObservationWindow -LLL
   ```

2. Retrieve fine-grained password policies (Windows 2008+):
   ```
   ldapsearch -x -H ldap://<target> -D "<bind-dn>" -w "<password>" \
     -b "CN=Password Settings Container,CN=System,<base-dn>" \
     "(objectclass=msDS-PasswordSettings)" -LLL
   ```

3. Enumerate Group Policy Objects:
   ```
   ldapsearch -x -H ldap://<target> -D "<bind-dn>" -w "<password>" \
     -b "<base-dn>" "(objectclass=groupPolicyContainer)" \
     displayName gPCFileSysPath -LLL
   ```

4. Extract LAPS password attribute (if authorized):
   ```
   ldapsearch -x -H ldap://<target> -D "<bind-dn>" -w "<password>" \
     -b "<base-dn>" "(objectclass=computer)" \
     cn ms-Mcs-AdmPwd ms-Mcs-AdmPwdExpirationTime -LLL
   ```

5. Check for AS-REP roastable accounts (no pre-auth):
   ```
   ldapsearch -x -H ldap://<target> -D "<bind-dn>" -w "<password>" \
     -b "<base-dn>" "(&(objectclass=user)(userAccountControl:1.2.840.113556.1.4.803:=4194304))" \
     sAMAccountName -LLL
   ```

### Phase 6: Schema and Advanced Enumeration

Extract directory schema and perform specialized queries.

1. Enumerate the LDAP schema:
   ```
   ldapsearch -x -H ldap://<target> -D "<bind-dn>" -w "<password>" \
     -b "CN=Schema,CN=Configuration,<base-dn>" "(objectclass=attributeSchema)" \
     cn lDAPDisplayName -LLL | head -200
   ```

2. Enumerate trust relationships:
   ```
   ldapsearch -x -H ldap://<target> -D "<bind-dn>" -w "<password>" \
     -b "<base-dn>" "(objectclass=trustedDomain)" \
     cn trustDirection trustType trustAttributes flatName -LLL
   ```

3. Enumerate DNS zones stored in AD:
   ```
   ldapsearch -x -H ldap://<target> -D "<bind-dn>" -w "<password>" \
     -b "DC=DomainDnsZones,<base-dn>" "(objectclass=dnsZone)" dc -LLL
   ```

4. Search for plaintext passwords in description fields:
   ```
   ldapsearch -x -H ldap://<target> -D "<bind-dn>" -w "<password>" \
     -b "<base-dn>" "(description=*pass*)" sAMAccountName description -LLL
   ```

5. Enumerate recently created accounts:
   ```
   ldapsearch -x -H ldap://<target> -D "<bind-dn>" -w "<password>" \
     -b "<base-dn>" "(&(objectclass=user)(whenCreated>=20240101000000.0Z))" \
     sAMAccountName whenCreated -LLL
   ```

## Quick Reference

| Task                              | Command                                               |
|-----------------------------------|-------------------------------------------------------|
| Root DSE / Base DN discovery      | `ldapsearch -x -H ldap://<target> -s base namingContexts` |
| Anonymous bind test               | `ldapsearch -x -H ldap://<target> -b "<dn>" "(objectclass=*)"` |
| Enumerate all users               | `ldapsearch -b "<dn>" "(objectclass=user)" sAMAccountName` |
| Enumerate all groups              | `ldapsearch -b "<dn>" "(objectclass=group)" cn member` |
| Find Domain Admins                | `ldapsearch -b "<dn>" "(cn=Domain Admins)" member` |
| Find Kerberoastable accounts      | `ldapsearch -b "<dn>" "(servicePrincipalName=*)" sAMAccountName` |
| Password policy                   | `ldapsearch -b "<dn>" "(objectclass=domain)" minPwdLength` |
| Automated dump                    | `ldapdomaindump -u 'DOM\user' -p 'pass' <target>` |
| Nmap root DSE                     | `nmap -p389 --script ldap-rootdse <target>` |

## Constraints

- Always operate within the authorized scope of engagement.
- Anonymous bind is disabled by default on modern Active Directory; test but do
  not assume it will work.
- LDAP queries against large directories can return thousands of results; use
  paging controls or result limits to avoid timeouts.
- LDAPS (port 636) may require accepting self-signed certificates; use
  LDAPTLS_REQCERT=never for testing.
- Account lockout policies apply to LDAP bind attempts; do not brute-force
  credentials through LDAP binds.
- Some attributes (like ms-Mcs-AdmPwd for LAPS) require specific ACL permissions.
- Large LDAP queries may be logged and trigger security monitoring.
- Base DN must be correctly formatted (e.g., DC=corp,DC=example,DC=com).
- LDAP injection testing should only target information gathering, not modification.
- Document all extracted directory data and query filters for the engagement report.
