---
name: database-service-recon
description: >
  Exposed MySQL (3306), PostgreSQL (5432), MSSQL (1433), Oracle (1521), MongoDB (27017),
  Redis (6379), CouchDB (5984) discovery, default credential testing, Nmap database scripts.
  Use when discovering exposed database services or testing default database credentials.
---

# Database Service Reconnaissance

## Purpose

Discover and enumerate exposed database services across target infrastructure. Databases
frequently contain the most sensitive data in an organization, and exposed instances with
default or weak credentials represent critical findings. This skill covers discovery,
version fingerprinting, authentication testing, and initial enumeration for MySQL,
PostgreSQL, MSSQL, Oracle, MongoDB, Redis, and CouchDB.

## Prerequisites

- **Nmap**: With database NSE scripts
  - Install: `apt install nmap`
- **mysql-client**: MySQL/MariaDB command-line client
  - Install: `apt install default-mysql-client`
- **psql**: PostgreSQL command-line client
  - Install: `apt install postgresql-client`
- **impacket-mssqlclient**: MSSQL client from Impacket
  - Install: `pip3 install impacket`
- **sqlplus**: Oracle client (optional, requires Oracle Instant Client)
- **mongosh**: MongoDB Shell
  - Install: Per MongoDB documentation
- **redis-cli**: Redis command-line client
  - Install: `apt install redis-tools`
- **curl**: For CouchDB HTTP API
- **Hydra**: For database credential brute-forcing
  - Install: `apt install hydra`
- **NetExec**: For MSSQL enumeration
  - Install: `pip3 install netexec`
- Authorization to test target database services

## Core Workflow

### Phase 1 -- Database Service Discovery

Identify exposed database services across the target network.

1. Scan for all common database ports:
   ```bash
   nmap -sV -p 1433,1434,3306,5432,5433,1521,1630,27017,27018,6379,6380,5984,9200,9300 \
     --open -oA db-discovery TARGET_RANGE
   ```

2. Focused scan per database type:
   ```bash
   # MySQL/MariaDB
   nmap -sV -p 3306 --open TARGET_RANGE -oG mysql-hosts.gnmap

   # PostgreSQL
   nmap -sV -p 5432 --open TARGET_RANGE -oG postgres-hosts.gnmap

   # MSSQL (including browser service on UDP 1434)
   nmap -sV -p 1433 --open TARGET_RANGE -oG mssql-hosts.gnmap
   nmap -sU -p 1434 --open TARGET_RANGE -oG mssql-browser.gnmap

   # MongoDB
   nmap -sV -p 27017 --open TARGET_RANGE -oG mongo-hosts.gnmap

   # Redis
   nmap -sV -p 6379 --open TARGET_RANGE -oG redis-hosts.gnmap

   # CouchDB
   nmap -sV -p 5984 --open TARGET_RANGE -oG couchdb-hosts.gnmap
   ```

3. Fast database port discovery with masscan:
   ```bash
   masscan TARGET_RANGE -p 1433,3306,5432,27017,6379,5984 \
     --rate 10000 -oG db-masscan.gnmap
   ```

4. Extract hosts per database type:
   ```bash
   grep "3306/open" mysql-hosts.gnmap | awk '{print $2}' > mysql-targets.txt
   grep "5432/open" postgres-hosts.gnmap | awk '{print $2}' > postgres-targets.txt
   grep "1433/open" mssql-hosts.gnmap | awk '{print $2}' > mssql-targets.txt
   grep "27017/open" mongo-hosts.gnmap | awk '{print $2}' > mongo-targets.txt
   grep "6379/open" redis-hosts.gnmap | awk '{print $2}' > redis-targets.txt
   grep "5984/open" couchdb-hosts.gnmap | awk '{print $2}' > couchdb-targets.txt
   ```

### Phase 2 -- MySQL / MariaDB Enumeration

Enumerate MySQL and MariaDB instances.

1. Nmap MySQL enumeration scripts:
   ```bash
   nmap -p 3306 --script mysql-info,mysql-enum,mysql-empty-password TARGET
   ```

2. Test for anonymous/empty password access:
   ```bash
   mysql -h TARGET -u root --connect-timeout=5 -e "SELECT version();"
   mysql -h TARGET -u root -p'' --connect-timeout=5 -e "SELECT version();"
   ```

3. Test common default credentials:
   ```bash
   hydra -L mysql-users.txt -P mysql-passwords.txt mysql://TARGET -t 4 -V
   ```
   Common defaults: root/(empty), root/root, root/mysql, root/toor,
   admin/admin, mysql/mysql, dbadmin/dbadmin.

4. If authenticated, enumerate databases and tables:
   ```bash
   mysql -h TARGET -u root -p'PASSWORD' -e "
   SHOW DATABASES;
   SELECT user, host, authentication_string FROM mysql.user;
   SHOW VARIABLES LIKE 'version%';
   SHOW VARIABLES LIKE 'secure_file_priv';
   "
   ```

5. Nmap MySQL brute-force:
   ```bash
   nmap -p 3306 --script mysql-brute \
     --script-args "userdb=users.txt,passdb=pass.txt" TARGET
   ```

6. Check for MySQL UDF exploitation potential:
   ```bash
   mysql -h TARGET -u root -p'PASSWORD' -e "
   SELECT @@plugin_dir;
   SELECT @@secure_file_priv;
   SHOW VARIABLES LIKE 'local_infile';
   "
   ```

### Phase 3 -- PostgreSQL Enumeration

Enumerate PostgreSQL instances.

1. Nmap PostgreSQL enumeration:
   ```bash
   nmap -p 5432 --script pgsql-brute TARGET
   ```

2. Test for default trust authentication:
   ```bash
   psql -h TARGET -U postgres -c "SELECT version();"
   ```

3. Test common default credentials:
   ```bash
   hydra -L pg-users.txt -P pg-passwords.txt postgres://TARGET -t 4 -V
   ```
   Common defaults: postgres/postgres, postgres/(empty), admin/admin.

4. If authenticated, enumerate databases:
   ```bash
   psql -h TARGET -U postgres -c "
   SELECT datname FROM pg_database;
   SELECT usename, passwd FROM pg_shadow;
   SELECT current_setting('is_superuser');
   SHOW server_version;
   "
   ```

5. Check for command execution capability:
   ```bash
   psql -h TARGET -U postgres -c "COPY (SELECT '') TO PROGRAM 'id';"
   ```

6. List extensions and check for dangerous ones:
   ```bash
   psql -h TARGET -U postgres -c "SELECT * FROM pg_available_extensions WHERE installed_version IS NOT NULL;"
   ```

### Phase 4 -- MSSQL Enumeration

Enumerate Microsoft SQL Server instances.

1. Nmap MSSQL enumeration:
   ```bash
   nmap -p 1433 --script ms-sql-info,ms-sql-ntlm-info,ms-sql-empty-password TARGET
   ```

2. Discover MSSQL instances via browser service:
   ```bash
   nmap -sU -p 1434 --script ms-sql-info TARGET
   ```

3. Test default SA credentials:
   ```bash
   impacket-mssqlclient sa:''@TARGET
   impacket-mssqlclient sa:sa@TARGET
   impacket-mssqlclient sa:'Password123!'@TARGET
   ```

4. NetExec MSSQL enumeration:
   ```bash
   netexec mssql TARGET -u 'sa' -p 'password'
   netexec mssql TARGET -u users.txt -p passwords.txt
   ```

5. If authenticated, enumerate with Nmap:
   ```bash
   nmap -p 1433 --script ms-sql-tables,ms-sql-hasdbaccess,ms-sql-xp-cmdshell \
     --script-args "mssql.username=sa,mssql.password=PASSWORD" TARGET
   ```

6. Brute-force MSSQL credentials:
   ```bash
   hydra -L users.txt -P passwords.txt mssql://TARGET -t 4 -V
   ```

7. Check for xp_cmdshell capability:
   ```bash
   impacket-mssqlclient sa:PASSWORD@TARGET -q "
   EXEC sp_configure 'show advanced options', 1;
   RECONFIGURE;
   EXEC sp_configure 'xp_cmdshell';
   "
   ```

8. Extract NTLM info via MSSQL NTLM authentication:
   ```bash
   nmap -p 1433 --script ms-sql-ntlm-info TARGET
   ```

### Phase 5 -- NoSQL and Key-Value Store Enumeration

Enumerate MongoDB, Redis, and CouchDB instances.

1. MongoDB unauthenticated access test:
   ```bash
   mongosh --host TARGET --eval "db.adminCommand({listDatabases:1})"
   ```

2. Nmap MongoDB enumeration:
   ```bash
   nmap -p 27017 --script mongodb-info,mongodb-databases TARGET
   ```

3. MongoDB brute-force:
   ```bash
   nmap -p 27017 --script mongodb-brute TARGET
   ```

4. If MongoDB is accessible, enumerate:
   ```bash
   mongosh --host TARGET --eval "
   db.adminCommand({listDatabases:1});
   db.getCollectionNames();
   db.system.users.find();
   "
   ```

5. Redis unauthenticated access test:
   ```bash
   redis-cli -h TARGET INFO
   redis-cli -h TARGET CONFIG GET *
   ```

6. Redis enumeration if accessible:
   ```bash
   redis-cli -h TARGET <<EOF
   INFO server
   INFO keyspace
   DBSIZE
   CONFIG GET requirepass
   CONFIG GET dir
   CONFIG GET dbfilename
   KEYS *
   EOF
   ```

7. Redis authentication brute-force:
   ```bash
   hydra -P passwords.txt redis://TARGET -t 4 -V
   nmap -p 6379 --script redis-brute TARGET
   ```

8. CouchDB unauthenticated access test:
   ```bash
   curl -s http://TARGET:5984/
   curl -s http://TARGET:5984/_all_dbs
   curl -s http://TARGET:5984/_users/_all_docs
   ```

9. CouchDB enumeration:
   ```bash
   curl -s http://TARGET:5984/_config 2>/dev/null | python3 -m json.tool
   curl -s http://TARGET:5984/_membership
   curl -s http://TARGET:5984/_active_tasks
   ```

10. Elasticsearch unauthenticated access test:
    ```bash
    curl -s http://TARGET:9200/
    curl -s http://TARGET:9200/_cat/indices?v
    curl -s http://TARGET:9200/_cluster/health
    curl -s http://TARGET:9200/_search?pretty
    ```

### Phase 6 -- Oracle Database Enumeration

Enumerate Oracle Database instances.

1. Nmap Oracle enumeration:
   ```bash
   nmap -p 1521 --script oracle-sid-brute,oracle-tns-version TARGET
   ```

2. SID brute-force with odat:
   ```bash
   odat sidguesser -s TARGET -p 1521
   ```

3. Test default Oracle credentials:
   ```bash
   odat passwordguesser -s TARGET -p 1521 -d SID \
     --accounts-file accounts/default-accounts.txt
   ```

4. Common Oracle defaults: SYS/CHANGE_ON_INSTALL, SYSTEM/MANAGER,
   SCOTT/TIGER, DBSNMP/DBSNMP.

5. TNS listener enumeration:
   ```bash
   nmap -p 1521 --script oracle-tns-version TARGET
   ```

## Quick Reference

| Task                       | Command / Tool                                          |
|----------------------------|---------------------------------------------------------|
| Multi-DB port scan         | `nmap -sV -p 1433,3306,5432,27017,6379 TARGET`        |
| MySQL empty password       | `nmap --script mysql-empty-password -p 3306 TARGET`    |
| PostgreSQL brute           | `hydra -L users.txt -P pass.txt postgres://TARGET`     |
| MSSQL info                 | `nmap --script ms-sql-info -p 1433 TARGET`             |
| MongoDB no-auth check      | `mongosh --host TARGET --eval "db.listDatabases()"`    |
| Redis no-auth check        | `redis-cli -h TARGET INFO`                             |
| CouchDB no-auth check      | `curl http://TARGET:5984/_all_dbs`                     |
| Oracle SID brute           | `nmap --script oracle-sid-brute -p 1521 TARGET`        |
| MSSQL NetExec              | `netexec mssql TARGET -u sa -p pass`                   |
| Elasticsearch check        | `curl http://TARGET:9200/`                              |

## Constraints

- Database brute-forcing may trigger account lockouts; test conservatively.
- Default credential testing should cover only known default accounts, not full brute-force.
- Exposed databases on the Internet are often honeypots; verify findings carefully.
- MongoDB, Redis, and CouchDB frequently lack authentication by default; treat access as critical.
- MSSQL xp_cmdshell is an exploitation technique; only assess its availability during recon.
- Oracle enumeration requires specific tools (odat) that may not be pre-installed.
- Database connections are logged; expect detection during active testing.
- Redis CONFIG GET may be disabled in newer versions or restricted deployments.
- Large database enumeration may generate significant network traffic.
- Never modify, delete, or exfiltrate production data; read access is sufficient for evidence.
- Document all successful authentications and accessible data categories for the report.
- Ensure testing does not disrupt database performance or availability.
