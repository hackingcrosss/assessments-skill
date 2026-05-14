---
name: thick-client-recon
description: >
  Desktop application analysis, traffic interception with Burp/Wireshark, DLL
  listing, .NET decompilation (dnSpy/ILSpy), Java decompilation (JD-GUI),
  configuration file analysis, embedded credential discovery. Use when performing
  reconnaissance on desktop/thick client applications.
---

# Thick Client Reconnaissance

## Purpose

Analyze desktop and thick client applications to discover backend infrastructure,
API endpoints, embedded credentials, communication protocols, and security
weaknesses. Thick clients often contain hardcoded secrets, use insecure protocols,
and expose internal infrastructure details that are not visible through standard
web application testing.

## Prerequisites

- **Tools**: Wireshark, Burp Suite, Fiddler, dnSpy, ILSpy, JD-GUI, Procmon,
  Process Explorer, strings, PEiD, Detect It Easy (DIE), Ghidra, x64dbg
- **Environment**: Windows VM (preferred), .NET Framework/SDK, Java JDK,
  Python 3.8+, administrative access on analysis machine
- **Access**: Target application installer or binaries
- **Scope**: Written authorization covering thick client application testing

## Core Workflow

### Phase 1 - Application Profiling

Identify the technology stack, architecture, and runtime dependencies of the target.

```bash
# Identify file type and architecture
file target-app.exe

# Check for .NET assemblies
strings target-app.exe | grep -i "\.net\|mscorlib\|System\.\|mscoree"

# Check for Java applications
strings target-app.exe | grep -i "java\|\.jar\|\.class\|jvm"

# Check for Electron/Node.js apps
strings target-app.exe | grep -i "electron\|node\.js\|chromium\|v8"

# Detect packer/obfuscation with Detect It Easy (command line)
diec target-app.exe

# List DLLs and dependencies (Windows)
# Using dumpbin (Visual Studio tool)
dumpbin /dependents target-app.exe

# List loaded DLLs at runtime with Process Explorer (Sysinternals)
# Or via command line using listdlls
listdlls.exe target-app.exe

# Extract PE header information
python3 -c "
import pefile
pe = pefile.PE('target-app.exe')
print(f'Compiled: {pe.FILE_HEADER.TimeDateStamp}')
print(f'Subsystem: {pe.OPTIONAL_HEADER.Subsystem}')
for entry in pe.DIRECTORY_ENTRY_IMPORT:
    print(f'Import: {entry.dll.decode()}')
"

# Check for digital signatures
sigcheck.exe -a target-app.exe

# Identify the application framework
strings target-app.exe | grep -iE "(wpf|winforms|qt|gtk|wxwidgets|javafx|swing|electron)" | head -10
```

### Phase 2 - .NET Application Decompilation

Decompile .NET assemblies to recover source code and discover secrets.

```bash
# Decompile with ILSpy (command line)
ilspycmd target-app.exe -o decompiled-source/

# Or use dnSpy GUI for interactive analysis
# dnSpy target-app.exe

# Search decompiled source for API endpoints
grep -rnE 'https?://[^\s"]+' decompiled-source/ | sort -u

# Search for connection strings
grep -rnE '(connectionString|Data Source|Server=|Initial Catalog)' decompiled-source/

# Search for hardcoded credentials
grep -rnE '(password|passwd|pwd|secret|apikey|api_key)\s*[:=]\s*"[^"]+"' decompiled-source/

# Search for cryptographic keys and constants
grep -rnE '(AES|DES|RSA|SHA|MD5|HMAC|IV|Key|Salt)\s*[:=]' decompiled-source/

# Search for certificate validation bypass
grep -rn "ServerCertificateValidationCallback\|RemoteCertificateValidationCallback" decompiled-source/

# Search for WCF service endpoints
grep -rn "ServiceHost\|ChannelFactory\|BasicHttpBinding\|NetTcpBinding" decompiled-source/

# List embedded resources
strings target-app.exe | grep -E "\.config$|\.xml$|\.json$|\.settings$"

# Extract .NET assembly metadata
python3 -c "
import subprocess
result = subprocess.run(['monodis', '--assembly', 'target-app.exe'], capture_output=True, text=True)
print(result.stdout)
"

# Check for .NET Remoting or serialization usage
grep -rn "BinaryFormatter\|SoapFormatter\|NetDataContractSerializer\|ObjectStateFormatter" decompiled-source/
```

### Phase 3 - Java Application Decompilation

Decompile Java applications including JAR files and Java Web Start apps.

```bash
# Extract JAR file contents
jar tf target-app.jar | head -50

# Decompile JAR with CFR
java -jar cfr.jar target-app.jar --outputdir decompiled-java/

# Decompile with Procyon
java -jar procyon-decompiler.jar -o decompiled-java/ target-app.jar

# Search for API endpoints in decompiled Java
grep -rnE 'https?://[^\s"]+' decompiled-java/ | sort -u

# Search for JDBC connection strings
grep -rnE '(jdbc:|DriverManager\.getConnection)' decompiled-java/

# Search for hardcoded credentials
grep -rnE '(password|secret|apiKey|token)\s*=\s*"[^"]+"' decompiled-java/

# Search for serialization entry points
grep -rn "ObjectInputStream\|readObject\|Serializable\|Externalizable" decompiled-java/

# Search for RMI registry usage
grep -rn "LocateRegistry\|UnicastRemoteObject\|rmi://" decompiled-java/

# Extract MANIFEST.MF for metadata
unzip -p target-app.jar META-INF/MANIFEST.MF

# Look for embedded property files
jar tf target-app.jar | grep -E "\.properties$|\.xml$|\.yml$|\.yaml$"
unzip -p target-app.jar "*.properties" 2>/dev/null
```

### Phase 4 - Network Traffic Interception

Capture and analyze network communications from the thick client.

```bash
# Start Wireshark capture filtered for the application
tshark -i eth0 -f "host ${BACKEND_SERVER}" -w thick-client-capture.pcap

# Proxy HTTP/HTTPS traffic through Burp Suite
# Configure system proxy: 127.0.0.1:8080
# For Java apps, use:
java -Dhttp.proxyHost=127.0.0.1 -Dhttp.proxyPort=8080 \
     -Dhttps.proxyHost=127.0.0.1 -Dhttps.proxyPort=8080 \
     -jar target-app.jar

# For .NET apps that ignore system proxy, use Proxifier or similar
# Or set environment variables:
export HTTP_PROXY=http://127.0.0.1:8080
export HTTPS_PROXY=http://127.0.0.1:8080

# Analyze captured traffic for protocols
tshark -r thick-client-capture.pcap -q -z io,phs

# Extract HTTP requests from capture
tshark -r thick-client-capture.pcap -Y http.request -T fields \
  -e http.request.method -e http.host -e http.request.uri

# Extract DNS queries
tshark -r thick-client-capture.pcap -Y dns.qry.name -T fields \
  -e dns.qry.name | sort -u

# Search for credentials in cleartext traffic
tshark -r thick-client-capture.pcap -Y "http contains password or http contains token" \
  -V 2>/dev/null | head -100

# Check for non-HTTP protocols (raw TCP, custom binary protocols)
tshark -r thick-client-capture.pcap -q -z conv,tcp

# Extract TLS Server Name Indication values
tshark -r thick-client-capture.pcap -Y tls.handshake.type==1 -T fields \
  -e tls.handshake.extensions_server_name | sort -u
```

### Phase 5 - Configuration and File System Analysis

Examine application configuration, registry entries, and local storage.

```bash
# Search installation directory for configuration files
find /opt/target-app/ -name "*.config" -o -name "*.xml" -o -name "*.json" \
  -o -name "*.ini" -o -name "*.properties" -o -name "*.yml" 2>/dev/null

# Search config files for credentials and endpoints
grep -rnE '(password|secret|token|connectionString|server|endpoint)' /opt/target-app/*.config

# On Windows: Check registry entries created by the application
# reg query "HKCU\Software\TargetApp" /s
# reg query "HKLM\Software\TargetApp" /s

# Check for local SQLite databases
find /opt/target-app/ -name "*.db" -o -name "*.sqlite" -o -name "*.sqlite3" 2>/dev/null
# Query discovered databases
sqlite3 /opt/target-app/data.db ".tables"
sqlite3 /opt/target-app/data.db "SELECT * FROM settings;"

# Search for stored credentials in user profile directories
find ~/.target-app/ -type f -exec grep -l -iE "(password|token|key)" {} \;

# Check for log files containing sensitive data
find /opt/target-app/ -name "*.log" -exec grep -l -iE "(password|token|error|exception)" {} \;

# Monitor file system activity during application startup (Linux)
inotifywait -r -m /opt/target-app/ &
# Then launch the application and observe file access patterns

# On Windows: Use Procmon to capture file and registry activity
# Procmon.exe /AcceptEula /Quiet /Minimized /BackingFile procmon-log.pml
```

### Phase 6 - Electron and Browser-Based Desktop Apps

Analyze Electron, CEF, and NW.js-based desktop applications.

```bash
# Extract Electron ASAR archive
npx asar extract app.asar extracted-asar/

# Search extracted source for secrets
grep -rnE '(apiKey|secret|password|token)\s*[:=]\s*["\x27][^"\x27]+' extracted-asar/

# Search for API endpoints
grep -rhoP 'https?://[^\s"<>{}\\]+' extracted-asar/ | sort -u

# Check for Node.js dependencies with known vulnerabilities
cat extracted-asar/package.json | jq '.dependencies'
cd extracted-asar && npx audit-ci --config /dev/null 2>/dev/null; cd -

# Look for IPC handlers (potential command injection)
grep -rn "ipcMain\.on\|ipcMain\.handle\|shell\.openExternal" extracted-asar/

# Check for disabled security features
grep -rn "nodeIntegration\|contextIsolation\|webSecurity\|allowRunningInsecureContent" extracted-asar/

# Check Chromium DevTools availability (F12 or --remote-debugging-port)
grep -rn "openDevTools\|remote-debugging-port" extracted-asar/

# Check for preload scripts
grep -rn "preload" extracted-asar/package.json extracted-asar/main.js 2>/dev/null
```

### Phase 7 - Binary String Analysis and Credential Extraction

Extract intelligence from application binaries using string analysis.

```bash
# Extract ASCII strings
strings -a target-app.exe > strings-ascii.txt

# Extract Unicode strings
strings -el target-app.exe > strings-unicode.txt

# Search for URLs in strings
grep -oP 'https?://[^\s]+' strings-ascii.txt strings-unicode.txt | sort -u

# Search for email addresses
grep -oP '[a-zA-Z0-9._%+-]+@[a-zA-Z0-9.-]+\.[a-zA-Z]{2,}' strings-ascii.txt | sort -u

# Search for file paths that reveal infrastructure
grep -oP '\\\\[a-zA-Z0-9._-]+\\[a-zA-Z0-9._\\/-]+' strings-unicode.txt | sort -u

# Search for SQL statements
grep -iE '(SELECT|INSERT|UPDATE|DELETE|CREATE)\s' strings-ascii.txt | head -20

# Search for base64-encoded data
grep -oP '[A-Za-z0-9+/]{20,}={0,2}' strings-ascii.txt | while read b; do
  decoded=$(echo "$b" | base64 -d 2>/dev/null)
  if [ $? -eq 0 ] && echo "$decoded" | file - | grep -q "text"; then
    echo "[+] $b -> $decoded"
  fi
done

# Search for PEM-encoded keys or certificates
grep -A20 "BEGIN.*PRIVATE KEY\|BEGIN CERTIFICATE" strings-ascii.txt
```

## Quick Reference

| Technology     | Decompiler     | Key Files to Analyze               |
|----------------|----------------|-------------------------------------|
| .NET (C#/VB)   | dnSpy, ILSpy   | `*.exe`, `*.dll`, `*.config`       |
| Java           | JD-GUI, CFR    | `*.jar`, `*.class`, `*.properties` |
| Electron       | asar extract   | `app.asar`, `package.json`         |
| C/C++ Native   | Ghidra, IDA    | PE headers, import table           |
| Delphi         | IDR, DeDe      | `*.exe`, embedded forms            |

| Interception Tool | Protocol        | Configuration                    |
|-------------------|-----------------|----------------------------------|
| Burp Suite        | HTTP/HTTPS      | System proxy 127.0.0.1:8080     |
| Wireshark         | All protocols   | Interface capture filter         |
| Fiddler           | HTTP/HTTPS      | System proxy auto-config         |
| Proxifier         | All TCP/UDP     | Force proxy for specific apps    |
| Echo Mirage       | TCP (raw)       | DLL injection-based interception |

## Constraints

- Only analyze applications explicitly included in the engagement scope
- Do not distribute decompiled proprietary source code
- Perform analysis in isolated VMs to prevent accidental data leakage
- Binary analysis and reverse engineering must comply with applicable laws
- Report all discovered credentials through secure channels immediately
- Avoid modifying production application binaries or configurations
- Do not use discovered credentials for unauthorized access beyond scope
- Document all backend systems and APIs discovered for scope expansion requests
