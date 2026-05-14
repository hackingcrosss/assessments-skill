---
name: mobile-testing-methodology
description: >
  OWASP MASTG/MASVS methodology, Android and iOS testing approaches, static
  analysis, dynamic analysis, network testing, platform-specific tests, MASVS
  control categories (STORAGE, CRYPTO, AUTH, NETWORK, PLATFORM). Use when
  performing mobile application security testing.
---

# Mobile Testing Methodology

## Purpose

Provide a structured methodology for mobile application security testing
based on the OWASP Mobile Application Security Testing Guide (MASTG) and
Mobile Application Security Verification Standard (MASVS). Covers both
Android and iOS platforms with practical tool usage, platform-specific
test cases, and MASVS control category mapping.

## Prerequisites

- Test device or emulator for target platform:
  - Android: rooted device or emulator (Genymotion, Android Studio AVD)
  - iOS: jailbroken device or Corellium cloud instance
- Testing tools installed:
  - Burp Suite or OWASP ZAP (network interception)
  - Frida (dynamic instrumentation)
  - jadx, apktool (Android static analysis)
  - class-dump, Hopper (iOS static analysis)
  - MobSF (automated analysis)
  - adb (Android Debug Bridge)
  - ideviceinstaller, ios-deploy (iOS)
- APK or IPA file for the target application
- Written authorization for testing

## Core Workflow

### Phase 1 -- MASVS Control Categories

The OWASP MASVS defines security requirements in these categories:

| Category  | Code       | Focus Area                              |
|-----------|------------|-----------------------------------------|
| Storage   | MASVS-STORAGE | Secure data storage on device         |
| Crypto    | MASVS-CRYPTO  | Cryptographic implementations         |
| Auth      | MASVS-AUTH    | Authentication and session management |
| Network   | MASVS-NETWORK | Network communication security        |
| Platform  | MASVS-PLATFORM| Platform interaction security         |
| Code      | MASVS-CODE    | Code quality and security             |
| Resilience| MASVS-RESILIENCE| Anti-tampering and reverse engineering|

Each category has Level 1 (standard) and Level 2 (defense-in-depth) controls.

### Phase 2 -- Static Analysis

Analyze the application binary without executing it.

**Android Static Analysis:**
```bash
# Decompile APK
apktool d target.apk -o target-decompiled/
jadx target.apk -d target-jadx/

# Automated scanning
mobsfscan target.apk

# Review AndroidManifest.xml
cat target-decompiled/AndroidManifest.xml
# Check for:
# - Exported components (activities, services, receivers, providers)
# - Excessive permissions
# - Debuggable flag (android:debuggable="true")
# - Backup flag (android:allowBackup="true")
# - Network security config

# Search for hardcoded secrets
grep -rn "api[_-]key\|secret\|password\|token" target-jadx/
grep -rn "https\?://" target-jadx/ | grep -v ".class"
grep -rn "BEGIN.*PRIVATE KEY" target-jadx/

# Check for insecure storage patterns
grep -rn "SharedPreferences\|getSharedPreferences" target-jadx/
grep -rn "SQLiteDatabase\|openOrCreateDatabase" target-jadx/
grep -rn "MODE_WORLD_READABLE\|MODE_WORLD_WRITEABLE" target-jadx/

# Analyze native libraries
find target-decompiled/lib/ -name "*.so" -exec file {} \;
strings target-decompiled/lib/arm64-v8a/libnative.so | grep -i key
```

**iOS Static Analysis:**
```bash
# Extract IPA contents
unzip target.ipa -d target-extracted/

# Binary analysis
class-dump target-extracted/Payload/App.app/App > headers.h

# Check Info.plist
plutil -p target-extracted/Payload/App.app/Info.plist
# Check for:
# - App Transport Security exceptions (NSAppTransportSecurity)
# - Custom URL schemes (CFBundleURLSchemes)
# - Exported UTIs
# - Queried URL schemes (LSApplicationQueriesSchemes)

# Search for hardcoded values
strings target-extracted/Payload/App.app/App | grep -iE "api|key|secret|http"

# Check for insecure APIs in binary
otool -oV target-extracted/Payload/App.app/App | grep -i "NSUserDefaults\|Keychain"
```

### Phase 3 -- Dynamic Analysis

Test the running application for runtime vulnerabilities.

**Setup Frida for instrumentation:**
```bash
# Android: start Frida server on device
adb push frida-server /data/local/tmp/
adb shell "chmod 755 /data/local/tmp/frida-server"
adb shell "/data/local/tmp/frida-server &"

# iOS: Frida should be installed via Cydia on jailbroken device

# Verify Frida connectivity
frida-ps -U  # List processes on USB device
```

**Runtime testing with Frida:**
```bash
# Bypass SSL pinning (Android)
frida -U -f com.target.app -l ssl-pinning-bypass.js --no-pause

# Bypass SSL pinning (iOS)
frida -U -f com.target.app -l ios-ssl-bypass.js --no-pause

# Bypass root/jailbreak detection
frida -U -f com.target.app -l root-detection-bypass.js --no-pause

# Hook crypto functions to observe encryption/decryption
frida-trace -U -f com.target.app -i "CCCrypt*"
frida-trace -U -f com.target.app -i "SecKeyEncrypt*"

# Dump runtime method calls
frida -U com.target.app -e "ObjC.classes.forEach(function(c){
    ObjC.classes[c].$ownMethods.forEach(function(m){console.log(c+' '+m)})
})"
```

**Android-specific dynamic tests:**
```bash
# Check local storage after using the app
adb shell "run-as com.target.app ls /data/data/com.target.app/shared_prefs/"
adb shell "run-as com.target.app cat /data/data/com.target.app/shared_prefs/*.xml"

# Check databases
adb shell "run-as com.target.app ls /data/data/com.target.app/databases/"
adb pull /data/data/com.target.app/databases/app.db
sqlite3 app.db ".tables"
sqlite3 app.db "SELECT * FROM credentials;"

# Test exported components
adb shell am start -n com.target.app/.ExportedActivity
adb shell am broadcast -a com.target.app.ACTION
adb shell content query --uri content://com.target.app.provider/data

# Check logging output
adb logcat | grep -i "com.target.app"
```

**iOS-specific dynamic tests:**
```bash
# Check Keychain items
objection -g com.target.app explore
# Within objection:
# ios keychain dump
# ios cookies get
# ios plist cat Info.plist

# Check local files
find /var/mobile/Containers/Data/Application/APP_UUID/ -type f
# Look for: plist files, sqlite databases, cached data, screenshots
```

### Phase 4 -- Network Testing

Intercept and analyze network communications.

```bash
# Configure Burp Suite proxy on device
# Android: install Burp CA in system trust store (requires root)
adb push burp-ca.der /sdcard/
# Install via Settings > Security > Install from storage

# iOS: install Burp CA profile
# Navigate to Burp proxy IP in Safari, download and trust profile

# With proxy configured, test:
# 1. All API endpoints for authentication and authorization flaws
# 2. SSL/TLS configuration
# 3. Certificate pinning implementation
# 4. Sensitive data in transit (tokens, passwords, PII)
# 5. API versioning and deprecated endpoint access
```

**Network test checklist:**
- [ ] All traffic uses HTTPS (no HTTP fallback)
- [ ] Certificate pinning implemented and functional
- [ ] No sensitive data in URL parameters
- [ ] Authentication tokens properly secured
- [ ] API responses do not leak excessive data
- [ ] WebSocket connections (if any) are secure

### Phase 5 -- Platform-Specific Security Tests

**MASVS-STORAGE tests:**
- [ ] No sensitive data in SharedPreferences/NSUserDefaults (plaintext)
- [ ] No sensitive data in SQLite databases (unencrypted)
- [ ] No sensitive data in application logs
- [ ] No sensitive data in clipboard buffer
- [ ] Keyboard cache cleared for sensitive inputs
- [ ] Screenshot prevention for sensitive screens
- [ ] Backups do not contain sensitive data

**MASVS-CRYPTO tests:**
- [ ] No hardcoded cryptographic keys
- [ ] No deprecated algorithms (MD5, SHA1, DES, RC4)
- [ ] Proper key storage (Android Keystore / iOS Keychain)
- [ ] Random number generation uses secure PRNG
- [ ] Proper IV/nonce usage (no reuse)

**MASVS-AUTH tests:**
- [ ] Session tokens have appropriate expiration
- [ ] Biometric authentication properly implemented
- [ ] Step-up authentication for sensitive operations
- [ ] Account lockout after failed attempts
- [ ] Logout properly invalidates server-side sessions

**MASVS-PLATFORM tests:**
- [ ] WebViews restrict JavaScript execution where possible
- [ ] Deep links / URL schemes validate input
- [ ] Inter-process communication (IPC) is secured
- [ ] Custom permissions defined for sensitive operations
- [ ] No sensitive data exposed via intent extras

### Phase 6 -- Reporting with MASVS Mapping

Map every finding to the appropriate MASVS category and test case.

**Finding template:**
```markdown
### Finding: Sensitive Data Stored in Plaintext SharedPreferences

**MASVS:** MASVS-STORAGE-1
**MASTG Test:** MSTG-STORAGE-001
**Platform:** Android
**Severity:** High

**Description:**
User authentication tokens and personal data are stored in plaintext
in SharedPreferences files accessible on rooted devices.

**Steps to Reproduce:**
1. Install app and authenticate
2. adb shell "run-as com.target.app cat /data/data/com.target.app/shared_prefs/user_prefs.xml"
3. Observe plaintext auth_token and user_email values

**Remediation:**
Use Android Keystore for sensitive credentials. Use EncryptedSharedPreferences
from the AndroidX Security library for other sensitive data.
```

## Quick Reference

| Test Area         | Android Tools                     | iOS Tools                      |
|-------------------|-----------------------------------|--------------------------------|
| Static Analysis   | jadx, apktool, MobSF             | class-dump, Hopper, MobSF     |
| Dynamic Analysis  | Frida, objection, drozer          | Frida, objection, Cycript      |
| Network Testing   | Burp Suite, mitmproxy             | Burp Suite, mitmproxy          |
| Storage Analysis  | adb, sqlite3                      | iExplorer, objection           |
| Binary Analysis   | radare2, Ghidra                   | radare2, Ghidra, otool         |
| Automation        | MobSF, QARK                      | MobSF, idb                    |

| MASVS Category | Key Tests                              | Common Findings              |
|----------------|----------------------------------------|------------------------------|
| STORAGE        | Local file analysis, log review        | Plaintext credentials        |
| CRYPTO         | Algorithm review, key storage check    | Hardcoded keys               |
| AUTH           | Session management, biometrics         | Weak session handling        |
| NETWORK        | Traffic interception, pinning test     | Missing certificate pinning  |
| PLATFORM       | IPC testing, WebView security          | Exported components          |
| CODE           | Binary protections, memory analysis    | Debug build in production    |
| RESILIENCE     | Root detection, tampering checks       | Weak root detection          |

## Constraints

- Test only on authorized applications with written permission
- Use test accounts; never access real user data
- Jailbreaking/rooting test devices is acceptable; never modify production devices
- SSL pinning bypass is a valid test; document the bypass method used
- Do not submit modified applications to app stores
- Be cautious with Frida scripts that may crash the application
- iOS testing is significantly limited without a jailbroken device
- Always use the latest MASTG test cases (updated regularly)
- Report findings with both MASVS reference and practical remediation
