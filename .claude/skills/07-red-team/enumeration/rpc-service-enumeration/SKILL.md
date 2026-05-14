---
name: rpc-service-enumeration
description: >
  rpcinfo for service listing, RPCBind enumeration, NIS/NIS+ enumeration,
  rpcbind nmap scripts, identifying RPC-based services (NFS, NIS, rstatd),
  exploiting exposed RPC services. Use when enumerating RPC services or
  identifying RPC-based attack vectors.
---

# RPC Service Enumeration

## Purpose

Enumerate Remote Procedure Call (RPC) services to identify registered programs,
discover NFS, NIS, and other RPC-based services, map dynamic port assignments,
and identify exploitable service exposures. RPC services are foundational to
Unix/Linux networking and frequently expose NFS shares, NIS domains, rstatd,
rusersd, and other services that provide valuable information or attack surface
during penetration tests.

## Prerequisites

- Network access to target RPCBind/Portmapper port (TCP/UDP 111) and dynamically
  assigned RPC service ports
- Tools installed: rpcinfo, nmap, rpcclient (for MS-RPC), showmount,
  ypwhich, ypcat (for NIS), rusers, rstat, metasploit framework
- Understanding of ONC RPC (Sun RPC) and MS-RPC protocols
- Knowledge of common RPC program numbers and their associated services
- Target IP addresses or ranges

## Core Workflow

### Phase 1: RPCBind/Portmapper Discovery

Identify hosts running RPCBind and enumerate registered services.

1. Scan for RPCBind service:
   ```
   nmap -p 111 --open -sV -oA rpcbind-discovery <target-range>
   ```

2. Scan for both TCP and UDP RPCBind:
   ```
   nmap -p 111 -sT -sU --open -oA rpcbind-both <target-range>
   ```

3. Query RPCBind for all registered programs:
   ```
   rpcinfo -p <target>
   ```

4. Detailed RPC service listing:
   ```
   rpcinfo -s <target>
   ```

5. Nmap RPCBind enumeration script:
   ```
   nmap -p 111 --script rpcinfo -oN rpcinfo-nmap.txt <target>
   ```

6. Query specific RPC program availability:
   ```
   rpcinfo -t <target> nfs
   rpcinfo -t <target> mountd
   rpcinfo -t <target> ypserv
   rpcinfo -t <target> rusersd
   ```

7. List all registered RPC services with version info:
   ```
   rpcinfo -p <target> | sort -t' ' -k5
   ```

### Phase 2: Identifying RPC-Based Services

Categorize discovered RPC services by function and security impact.

1. Identify NFS-related RPC services:
   ```
   rpcinfo -p <target> | grep -E "nfs|mountd|nlockmgr|status"
   ```

2. Identify NIS-related RPC services:
   ```
   rpcinfo -p <target> | grep -E "ypserv|ypbind|yppasswdd|ypxfrd"
   ```

3. Identify user information services:
   ```
   rpcinfo -p <target> | grep -E "rusersd|rstatd|rwalld|sprayd"
   ```

4. Identify potentially dangerous services:
   ```
   rpcinfo -p <target> | grep -E "rexd|ttdbserver|cmsd|sadmind|cachefsd"
   ```

5. Map RPC program numbers to service names:
   - 100000: portmapper/rpcbind
   - 100003: nfs
   - 100005: mountd
   - 100004: ypserv (NIS)
   - 100007: ypbind (NIS)
   - 100001: rstatd
   - 100002: rusersd
   - 100008: walld
   - 100011: rquotad
   - 100012: sprayd
   - 100017: rexd (remote execution)
   - 100024: status
   - 100021: nlockmgr
   - 100068: cmsd (Calendar Manager)
   - 100083: ttdbserver (ToolTalk)
   - 100232: sadmind (Solaris Admin)

6. Check for high-risk services specifically:
   ```
   rpcinfo -t <target> 100017    # rexd - remote execution
   rpcinfo -t <target> 100232    # sadmind
   rpcinfo -t <target> 100083    # ttdbserver
   ```

### Phase 3: NIS/NIS+ Enumeration

Enumerate Network Information Service (NIS/Yellow Pages) domains.

1. Check if target is a NIS server:
   ```
   rpcinfo -p <target> | grep ypserv
   ```

2. Discover NIS domain name:
   ```
   ypwhich -d <target>
   ```

3. Determine NIS domain name with nmap:
   ```
   nmap -p 111 --script nis-domain -oN nis-domain.txt <target>
   ```

4. List NIS maps available:
   ```
   ypwhich -m -d <nis-domain> <target>
   ```

5. Dump NIS passwd map (user accounts):
   ```
   ypcat -d <nis-domain> -h <target> passwd
   ```

6. Dump NIS group map:
   ```
   ypcat -d <nis-domain> -h <target> group
   ```

7. Dump NIS hosts map:
   ```
   ypcat -d <nis-domain> -h <target> hosts
   ```

8. Dump NIS mail aliases:
   ```
   ypcat -d <nis-domain> -h <target> mail.aliases
   ```

9. Dump NIS netgroup map:
   ```
   ypcat -d <nis-domain> -h <target> netgroup
   ```

10. Attempt NIS map transfer:
    ```
    ypcat -d <nis-domain> -h <target> passwd.byname
    ypcat -d <nis-domain> -h <target> passwd.byuid
    ```

### Phase 4: User and System Information via RPC

Extract user sessions, system statistics, and other data.

1. List logged-in users via rusersd:
   ```
   rusers -l <target>
   ```

2. Query system statistics via rstatd:
   ```
   rstat <target>
   ```

3. Nmap rusersd enumeration:
   ```
   nmap -p 111 --script rpc-grind -oN rpc-grind.txt <target>
   ```

4. Broadcast for rusersd information:
   ```
   rusers -a <target-range>
   ```

5. Metasploit RPC enumeration modules:
   ```
   msfconsole -q -x "use auxiliary/scanner/misc/sunrpc_portmapper; \
     set RHOSTS <target>; run; exit"
   ```

6. Query rwalld for wall message capability:
   ```
   rpcinfo -t <target> walld
   ```

7. Check for rquotad (disk quota information):
   ```
   rpcinfo -t <target> rquotad
   ```

### Phase 5: MS-RPC Enumeration (Windows)

Enumerate Microsoft RPC services on Windows targets.

1. Scan for MS-RPC endpoint mapper:
   ```
   nmap -p 135,593 --open -sV -oA msrpc-discovery <target-range>
   ```

2. Enumerate MS-RPC endpoints with rpcclient:
   ```
   rpcclient -U "" -N <target> -c "lsaquery"
   ```

3. Enumerate domain SID:
   ```
   rpcclient -U "" -N <target> -c "lookupnames administrator"
   ```

4. Enumerate MS-RPC interfaces with nmap:
   ```
   nmap -p 135 --script msrpc-enum -oN msrpc-enum.txt <target>
   ```

5. Impacket RPC endpoint enumeration:
   ```
   impacket-rpcdump <target>
   ```

6. Impacket RPC endpoint mapping with credentials:
   ```
   impacket-rpcdump <domain>/<username>:<password>@<target>
   ```

7. Enumerate specific MS-RPC interfaces:
   ```
   rpcclient -U '<username>%<password>' <target> -c "enumdomusers"
   rpcclient -U '<username>%<password>' <target> -c "enumdomgroups"
   rpcclient -U '<username>%<password>' <target> -c "querydominfo"
   rpcclient -U '<username>%<password>' <target> -c "enumprinters"
   ```

8. IOXIDResolver for network interface enumeration:
   ```
   impacket-IOXIDResolver -t <target>
   ```

### Phase 6: Exploitation of Exposed RPC Services

Identify and exploit vulnerable or misconfigured RPC services.

1. Test for rexd remote execution:
   ```
   rpcinfo -t <target> 100017
   # If available, rexd allows unauthenticated remote command execution
   ```

2. Check for vulnerable sadmind (Solaris):
   ```
   rpcinfo -t <target> 100232
   ```

3. Check for vulnerable ttdbserver:
   ```
   rpcinfo -t <target> 100083
   ```

4. Metasploit exploits for RPC services:
   ```
   msfconsole -q -x "search type:exploit rpc; exit"
   ```

5. Test NFS-related RPC for share access:
   ```
   showmount -e <target>
   ```

6. Check for cachefsd vulnerability:
   ```
   rpcinfo -t <target> 100235
   ```

7. Enumerate all dynamic ports used by RPC services:
   ```
   rpcinfo -p <target> | awk '{print $4}' | sort -un
   ```

8. Verify firewall filtering on dynamic RPC ports:
   ```
   PORTS=$(rpcinfo -p <target> | awk 'NR>1 {print $4}' | sort -un | tr '\n' ',')
   nmap -p ${PORTS%,} <target>
   ```

## Quick Reference

| Task                          | Command                                              |
|-------------------------------|------------------------------------------------------|
| List all RPC services         | `rpcinfo -p <target>`                                |
| Detailed RPC listing          | `rpcinfo -s <target>`                                |
| Check specific RPC program    | `rpcinfo -t <target> <program>`                      |
| Nmap RPC enumeration          | `nmap -p111 --script rpcinfo <target>`               |
| NIS domain discovery          | `ypwhich -d <target>`                                |
| NIS passwd dump               | `ypcat -d <domain> -h <target> passwd`               |
| Logged-in users (rusersd)     | `rusers -l <target>`                                 |
| MS-RPC endpoint dump          | `impacket-rpcdump <target>`                          |
| MS-RPC null session           | `rpcclient -U "" -N <target>`                        |
| NFS export listing            | `showmount -e <target>`                              |
| IOXID interface enum          | `impacket-IOXIDResolver -t <target>`                 |

## Constraints

- Always operate within the authorized scope of engagement.
- RPC services often use dynamic ports; ensure firewall rules allow access to
  enumerated high ports during testing.
- NIS passwd maps may contain password hashes; handle extracted data according
  to engagement rules for credential material.
- rexd service is extremely dangerous if accessible; document and report
  immediately but do not execute commands without explicit authorization.
- MS-RPC null session testing may trigger account lockout monitoring.
- UDP-based RPC queries can be unreliable; retry failed queries.
- Some RPC services (rstatd, rusersd) may reveal internal hostnames and
  user session information that should be protected in reports.
- NIS+ uses a different security model than NIS; do not assume the same
  enumeration techniques will work for both.
- Clean up any NIS client configuration changes made during testing.
- Document all discovered RPC services and their security implications.
