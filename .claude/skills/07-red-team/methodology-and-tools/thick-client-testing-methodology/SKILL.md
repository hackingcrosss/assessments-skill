---
name: thick-client-testing-methodology
description: >
  Desktop application security testing methodology, traffic interception,
  local storage analysis, DLL hijacking testing, reverse engineering approach,
  memory analysis, IPC testing, client-side validation bypass, .NET/Java
  decompilation workflow. Use when performing thick client or desktop
  application security testing.
---

# Thick Client Testing Methodology

## Purpose

Provide a structured methodology for security testing desktop (thick client)
applications. Covers traffic interception for non-HTTP protocols, local
data storage analysis, DLL hijacking, reverse engineering of .NET and Java
applications, memory analysis, inter-process communication testing, and
client-side validation bypass techniques.

## Prerequisites

- Target application installed on a test workstation
- Administrative access to the test workstation
- Testing tools:
  - Network: Burp Suite, Wireshark, Echo Mirage, Fiddler
  - .NET: dnSpy, ILSpy, dotPeek, de4dot (deobfuscation)
  - Java: JD-GUI, CFR, Procyon, JADX
  - Native: Ghidra, IDA Free/Pro, x64dbg, OllyDbg
  - Memory: Process Hacker, HxD, Cheat Engine
  - File system: Process Monitor (ProcMon), Strings, Regshot
  - DLL: DLL Export Viewer, Dependency Walker
- Isolated test environment (VM recommended)
- Written authorization for testing
- Application documentation and test accounts

## Core Workflow

### Phase 1 -- Application Profiling

Understand the application architecture before testing.

```
Profiling checklist:
1. Identify the technology stack:
   - .NET (C#, VB.NET) -> dnSpy, ILSpy
   - Java -> JD-GUI, CFR
   - C/C++ native -> Ghidra, IDA, x64dbg
   - Electron/CEF -> Chromium-based (treat as web app + Node.js)
   - Delphi -> IDR (Interactive Delphi Reconstructor)

2. Identify the architecture:
   - Two-tier (client <-> database directly)
   - Three-tier (client <-> server API <-> database)
   - Hybrid (some direct DB, some API calls)

3. Identify communication protocols:
   - HTTP/HTTPS (use Burp Suite)
   - Raw TCP/UDP sockets (use Wireshark, Echo Mirage)
   - Named pipes (use Process Monitor)
   - COM/DCOM (use Process Monitor)
   - Database protocols (ODBC, JDBC, TDS)

4. Map the application's file system footprint:
   - Installation directory
   - Configuration files
   - Log files
   - Temporary files
   - Registry entries
```

```bash
# Identify file types and technologies
file application.exe
strings application.exe | head -100
# Look for: .NET CLR references, Java class paths, library names

# Check for .NET
strings application.exe | grep -i "mscorlib\|System.Runtime\|\.NET"

# Check for Java
file application.jar
jar tf application.jar | head -20

# Monitor file system activity during startup
# Use ProcMon with filter: Process Name = application.exe
# Capture: file reads, writes, registry access, network activity

# Snapshot registry before and after install
# Use Regshot to compare
```

### Phase 2 -- Network Traffic Interception

Capture and analyze all network communications.

**HTTP/HTTPS traffic:**
```bash
# Configure system proxy to Burp Suite
# Windows: Settings -> Network -> Proxy -> Manual proxy
# Or application-specific proxy settings

# If application ignores system proxy:
# Use Proxifier to force traffic through Burp Suite
# Proxifier rule: application.exe -> 127.0.0.1:8080

# If application uses certificate pinning:
# Patch the binary to disable certificate validation
# Or use Frida to hook SSL functions
frida -l ssl-bypass.js -f application.exe
```

**Non-HTTP traffic (raw TCP/UDP):**
```bash
# Capture all traffic with Wireshark
# Filter: ip.addr == SERVER_IP

# For TCP socket interception, use Echo Mirage
# Inject into the running process
# Intercept, view, and modify raw TCP/UDP data

# Alternative: use mitmproxy in TCP mode
mitmproxy --mode tcp --listen-port 1234

# For database protocol interception:
# TDS (MSSQL): Use Wireshark TDS dissector
# MySQL: Use Wireshark MySQL dissector
# Oracle: Use Wireshark TNS dissector

# DNS analysis - identify all endpoints
# Monitor DNS queries during application usage
# Wireshark filter: dns and ip.src == WORKSTATION_IP
```

**Test for insecure communications:**
- [ ] All traffic encrypted (no plaintext credentials or data)
- [ ] Certificate validation enforced
- [ ] No sensitive data in URL parameters
- [ ] API keys or tokens properly secured in transit
- [ ] No hardcoded server endpoints bypassing proxies

### Phase 3 -- Local Storage Analysis

Examine how the application stores data locally.

```bash
# Monitor file operations during app usage
# ProcMon filter: Process Name = application.exe, Operation = WriteFile

# Common locations to check:
# %APPDATA%\ApplicationName\
# %LOCALAPPDATA%\ApplicationName\
# %TEMP%\ApplicationName\
# %PROGRAMDATA%\ApplicationName\
# C:\Program Files\ApplicationName\
# Registry: HKCU\Software\ApplicationName

# Search for sensitive data in files
strings "%APPDATA%\ApplicationName\config.xml"
# Look for: passwords, tokens, connection strings, API keys

# Check SQLite databases
sqlite3 "%APPDATA%\ApplicationName\data.db" ".tables"
sqlite3 "%APPDATA%\ApplicationName\data.db" "SELECT * FROM users;"

# Check configuration files
type "%APPDATA%\ApplicationName\settings.ini"
type "%APPDATA%\ApplicationName\app.config"
# Look for: database connection strings, API URLs, credentials

# Check log files for sensitive data
findstr /si "password token secret key" "%APPDATA%\ApplicationName\*.log"

# Registry analysis
reg query "HKCU\Software\ApplicationName" /s
# Look for: saved credentials, license keys, server information

# Check Windows Credential Manager
cmdkey /list
# Look for entries related to the application

# Compare file system before and after operations
# Use Regshot for registry differences
# Use file comparison for directory changes
```

### Phase 4 -- DLL Hijacking Testing

Test for DLL search order hijacking vulnerabilities.

```bash
# Identify DLLs loaded by the application
# Use Process Monitor with filters:
# Process Name = application.exe
# Operation = CreateFile
# Result = NAME NOT FOUND
# Path ends with .dll

# This reveals DLLs the application tries to load from
# directories where they do not exist (hijacking opportunities)

# Check the DLL search order:
# 1. Application directory
# 2. System directory (C:\Windows\System32)
# 3. 16-bit system directory
# 4. Windows directory
# 5. Current directory
# 6. PATH directories

# Generate a test DLL
# Use msfvenom for PoC (or a benign DLL that logs execution)
msfvenom -p windows/x64/exec CMD="calc.exe" -f dll -o hijack.dll

# For benign PoC (preferred):
# Create a DLL that writes to a file when loaded
# Place in the application directory or current directory
# Restart application and check if DLL was loaded

# Check for unquoted service paths
wmic service get name,displayname,pathname,startmode | findstr /i "auto" | findstr /i /v "c:\windows\\"

# Check for writable directories in PATH
icacls "C:\Program Files\ApplicationName" /t
# If application directory is writable by non-admin users,
# DLL hijacking can lead to privilege escalation

# DLL sideloading
# Identify signed executables that load DLLs from current directory
# Use DLL Export Viewer to see expected exports
# Create proxy DLL that forwards calls to legitimate DLL
```

### Phase 5 -- Reverse Engineering

Decompile and analyze the application code.

**.NET Application Decompilation:**
```bash
# Check for obfuscation
# Obfuscated: unreadable names, control flow flattening
# Not obfuscated: readable method and class names

# Deobfuscate if needed
de4dot application.exe -o application-clean.exe

# Decompile with dnSpy (GUI) or ILSpy
# dnSpy allows live debugging and patching

# Key areas to analyze:
# - Authentication logic (password validation, token generation)
# - Authorization checks (role verification, feature gating)
# - Cryptographic operations (encryption keys, algorithms)
# - Database queries (SQL injection in client-side queries)
# - API calls (endpoints, authentication headers)
# - License validation logic
# - Hardcoded credentials or API keys

# Patch .NET assembly to bypass checks
# In dnSpy: Edit Method Body -> modify IL instructions
# Change: if (isAuthorized) -> if (true)
# Save patched assembly
```

**Java Application Decompilation:**
```bash
# Decompile JAR file
jd-gui application.jar
# Or command-line decompiler
cfr application.jar --outputdir decompiled/

# If obfuscated, use:
procyon application.jar -o decompiled/

# Analyze decompiled source for same issues as .NET
grep -rn "password\|secret\|api_key\|jdbc:" decompiled/

# Modify and recompile
# Extract JAR
jar xf application.jar
# Modify class file (recompile with javac or edit bytecode)
# Repackage
jar cf modified.jar -C extracted/ .
```

**Native Application (C/C++) Analysis:**
```bash
# Open in Ghidra
# Create new project, import binary
# Run auto-analysis
# Focus on:
# - String references (passwords, URLs, SQL queries)
# - Import table (interesting API calls: WinHTTP, crypto, registry)
# - Authentication functions
# - Network communication functions

# Dynamic analysis with x64dbg
# Set breakpoints on:
# - strcmp/wcscmp (password comparison)
# - send/recv (network communication)
# - CreateFile/ReadFile (file operations)
# - CryptEncrypt/CryptDecrypt (crypto operations)
```

### Phase 6 -- Memory Analysis

Examine application memory for sensitive data.

```bash
# Use Process Hacker to inspect memory
# Right-click process -> Properties -> Memory
# Search memory for strings: password, token, secret, key

# Dump process memory
# Process Hacker -> right-click -> Miscellaneous -> Create Dump File
# Analyze with strings
strings -n 8 application.dmp | grep -iE "password|token|secret|key|SELECT|INSERT"

# Test if credentials persist in memory after logout
# 1. Login to application
# 2. Search memory for password string -> should be found
# 3. Logout of application
# 4. Search memory again -> password should be cleared

# Use Cheat Engine for runtime value modification
# Scan for known values (e.g., account balance: 100)
# Modify value in memory and observe application behavior

# Check for sensitive data in crash dumps
# If application creates crash dumps, check for credentials
strings "%LOCALAPPDATA%\CrashDumps\application.exe.*.dmp" | grep -i password
```

### Phase 7 -- Client-Side Validation Bypass

Bypass validation enforced only on the client.

```bash
# Common bypass targets:
# - Input length restrictions
# - Character set restrictions
# - Role-based UI element hiding
# - License/feature validation
# - Price/quantity validation

# Method 1: Intercept and modify traffic
# Use Burp Suite to modify requests after client-side validation
# Change parameter values, add/remove fields

# Method 2: Binary patching
# Use dnSpy/x64dbg to modify validation logic
# NOP out validation checks or change conditional jumps

# Method 3: Memory modification
# Use Cheat Engine to modify runtime values
# Change role flags, feature flags, balances

# Method 4: DLL injection
# Inject custom DLL to hook and modify function behavior
# Override validation functions to always return true

# IPC (Inter-Process Communication) testing
# If application uses named pipes, test for:
# - Unauthenticated access to named pipes
# - Injection through pipe data
# - Privilege escalation via pipe impersonation

# Use pipelist.exe to enumerate named pipes
pipelist.exe | findstr -i application

# Test pipe access
# powershell: [System.IO.Pipes.NamedPipeClientStream]::new(".", "PipeName")
```

## Quick Reference

| Test Area              | Windows Tools                    | Findings to Look For          |
|------------------------|----------------------------------|-------------------------------|
| Traffic Interception   | Burp Suite, Wireshark, Echo Mirage| Plaintext credentials, APIs  |
| Local Storage          | ProcMon, strings, Regshot        | Stored passwords, tokens      |
| DLL Hijacking          | ProcMon, DLL Export Viewer       | Missing DLLs, writable dirs   |
| .NET Reverse Eng.      | dnSpy, ILSpy, de4dot            | Hardcoded secrets, auth bypass|
| Java Reverse Eng.      | JD-GUI, CFR, Procyon            | Hardcoded secrets, SQL queries|
| Native Reverse Eng.    | Ghidra, x64dbg, IDA             | Crypto flaws, buffer overflows|
| Memory Analysis        | Process Hacker, Cheat Engine     | Creds in memory, value tamper |
| Client-Side Bypass     | Burp Suite, dnSpy, x64dbg       | Validation bypass, role abuse |

| Technology | Decompiler         | Debugger      | Obfuscation Tool  |
|------------|--------------------|---------------|-------------------|
| .NET       | dnSpy, ILSpy       | dnSpy, VS     | ConfuserEx, Dotfuscator|
| Java       | JD-GUI, CFR        | IntelliJ, Eclipse | ProGuard, Zelix |
| C/C++      | Ghidra, IDA        | x64dbg, WinDbg| VMProtect, Themida|
| Electron   | asar extract       | Chrome DevTools| obfuscator-io     |
| Delphi     | IDR                | x64dbg        | Code Virtualizer  |

## Constraints

- Test on isolated VMs; thick client exploits may compromise the host
- Do not distribute decompiled source code or modified binaries
- DLL hijacking PoCs should use benign payloads (calc.exe or log files)
- Memory analysis may expose data from other applications on the same host
- Binary patching voids application signatures; document all modifications
- Some applications detect debugging; use anti-anti-debug techniques
- Obfuscated applications take significantly longer to analyze
- Focus testing on security-relevant logic, not full code review
- Test both online and offline modes (if application supports offline)
- Document the exact version and build of the application tested
