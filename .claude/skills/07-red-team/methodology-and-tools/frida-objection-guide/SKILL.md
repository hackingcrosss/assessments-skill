---
name: frida-objection-guide
description: Frida scripting for dynamic instrumentation, Objection runtime analysis, SSL pinning bypass, root/jailbreak detection bypass, hooking functions, tracing method calls, dumping memory, modifying return values, Android/iOS specific techniques. Use when using Frida or Objection for mobile application dynamic analysis.
---

# Frida and Objection Guide

## Purpose

Provide comprehensive guidance for using Frida and Objection for dynamic instrumentation and runtime analysis of mobile applications during penetration testing. Covers Frida scripting for function hooking, SSL pinning bypass, root/jailbreak detection bypass, memory dumping, method tracing, and return value modification. Includes platform-specific techniques for both Android and iOS applications.

## Prerequisites

- Frida tools installed (`pip install frida-tools`)
- Objection installed (`pip install objection`)
- Frida server binary for target device architecture
- Rooted Android device or jailbroken iOS device (or use Frida gadget for non-rooted)
- ADB (Android Debug Bridge) for Android targets
- USB connection to target device
- Target application installed on the device
- Python 3.x and Node.js (for Frida script development)
- Written authorization for mobile application security testing

## Core Workflow

### Phase 1 - Frida Server Setup

1. Determine target device architecture and platform
2. Deploy Frida server to the target device
3. Verify connectivity and process enumeration
4. Configure Frida for the target application

```bash
# Check Frida version (must match server version)
frida --version

# Android setup:

# Determine device architecture
adb shell getprop ro.product.cpu.abi
# Common: arm64-v8a, armeabi-v7a, x86_64, x86

# Download matching Frida server
# https://github.com/frida/frida/releases
# Example: frida-server-16.x.x-android-arm64.xz

# Push Frida server to device
adb push frida-server /data/local/tmp/
adb shell chmod 755 /data/local/tmp/frida-server

# Start Frida server on device
adb shell /data/local/tmp/frida-server &

# Or start with specific listen address
adb shell /data/local/tmp/frida-server -l 0.0.0.0:27042 &

# iOS setup (jailbroken device):
# Install Frida from Cydia/Sileo repository
# Add repo: https://build.frida.re
# Install frida package

# Verify connection
frida-ls-devices                    # List connected devices
frida-ps -U                         # List processes on USB device
frida-ps -Ua                        # List running applications
frida-ps -Uai                       # List all installed applications

# Find target application
frida-ps -Uai | grep -i "target"

# For non-rooted devices: Frida Gadget injection
# 1. Decompile APK with apktool
apktool d target.apk -o target_decompiled
# 2. Copy frida-gadget.so to lib directory
# 3. Add System.loadLibrary("frida-gadget") to main activity
# 4. Repackage and sign APK
apktool b target_decompiled -o target_patched.apk
# 5. Sign with jarsigner or apksigner
```

### Phase 2 - Objection Runtime Analysis

1. Launch Objection against the target application
2. Explore the application runtime environment
3. Enumerate classes, methods, and activities
4. Perform common security bypasses

```bash
# Launch Objection (attaches to running app)
objection -g com.target.app explore

# Launch and spawn the app fresh
objection -g com.target.app explore --startup-command "android sslpinning disable"

# Objection commands - Android:

# Environment info
com.target.app on (Android: 13) [usb] # env

# File system exploration
com.target.app on (Android: 13) [usb] # ls /data/data/com.target.app/
com.target.app on (Android: 13) [usb] # file download /data/data/com.target.app/shared_prefs/prefs.xml /tmp/prefs.xml

# SSL Pinning bypass
com.target.app on (Android: 13) [usb] # android sslpinning disable

# Root detection bypass
com.target.app on (Android: 13) [usb] # android root disable

# List activities
com.target.app on (Android: 13) [usb] # android hooking list activities

# List services
com.target.app on (Android: 13) [usb] # android hooking list services

# List receivers
com.target.app on (Android: 13) [usb] # android hooking list receivers

# List classes
com.target.app on (Android: 13) [usb] # android hooking list classes
com.target.app on (Android: 13) [usb] # android hooking search classes login

# List methods of a class
com.target.app on (Android: 13) [usb] # android hooking list class_methods com.target.app.auth.LoginActivity

# Hook a method and watch calls
com.target.app on (Android: 13) [usb] # android hooking watch class_method com.target.app.auth.LoginActivity.validateCredentials --dump-args --dump-return --dump-backtrace

# Enumerate keystore
com.target.app on (Android: 13) [usb] # android keystore list

# Dump clipboard
com.target.app on (Android: 13) [usb] # android clipboard monitor

# Objection commands - iOS:

# SSL Pinning bypass
com.target.app on (iPhone: 16.0) [usb] # ios sslpinning disable

# Jailbreak detection bypass
com.target.app on (iPhone: 16.0) [usb] # ios jailbreak disable

# List classes
com.target.app on (iPhone: 16.0) [usb] # ios hooking list classes
com.target.app on (iPhone: 16.0) [usb] # ios hooking search classes Auth

# List methods
com.target.app on (iPhone: 16.0) [usb] # ios hooking list class_methods AuthViewController

# Watch method
com.target.app on (iPhone: 16.0) [usb] # ios hooking watch method "+[AuthManager validateToken:]" --dump-args --dump-return

# Keychain dump
com.target.app on (iPhone: 16.0) [usb] # ios keychain dump

# Cookies
com.target.app on (iPhone: 16.0) [usb] # ios cookies get

# NSUserDefaults
com.target.app on (iPhone: 16.0) [usb] # ios nsuserdefaults get

# Plist dump
com.target.app on (iPhone: 16.0) [usb] # ios plist cat /path/to/file.plist
```

### Phase 3 - Frida Scripting Fundamentals

1. Write Frida scripts for custom instrumentation
2. Hook Java methods on Android and Objective-C methods on iOS
3. Modify function arguments and return values
4. Implement logging and data extraction

```javascript
// Android: Hook a Java method
Java.perform(function() {
    var LoginActivity = Java.use("com.target.app.auth.LoginActivity");

    // Hook the validateCredentials method
    LoginActivity.validateCredentials.implementation = function(username, password) {
        console.log("[*] validateCredentials called");
        console.log("[*] Username: " + username);
        console.log("[*] Password: " + password);

        // Call original method
        var result = this.validateCredentials(username, password);
        console.log("[*] Result: " + result);

        return result;
    };
});

// Save as: hook_login.js
// Run with: frida -U -f com.target.app -l hook_login.js --no-pause
```

```javascript
// Android: Hook overloaded method (specify parameter types)
Java.perform(function() {
    var Crypto = Java.use("com.target.app.crypto.CryptoUtils");

    // Hook overloaded encrypt method
    Crypto.encrypt.overload('java.lang.String', 'java.lang.String')
        .implementation = function(data, key) {
            console.log("[*] encrypt() called");
            console.log("[*] Data: " + data);
            console.log("[*] Key: " + key);

            var result = this.encrypt(data, key);
            console.log("[*] Encrypted: " + result);
            return result;
        };
});
```

```javascript
// Android: Modify return value (bypass root detection)
Java.perform(function() {
    var RootCheck = Java.use("com.target.app.security.RootDetection");

    RootCheck.isRooted.implementation = function() {
        console.log("[*] isRooted() called - returning false");
        return false;
    };

    RootCheck.checkSuperUser.implementation = function() {
        console.log("[*] checkSuperUser() called - returning false");
        return false;
    };

    RootCheck.checkBusyBox.implementation = function() {
        console.log("[*] checkBusyBox() called - returning false");
        return false;
    };
});
```

```javascript
// iOS: Hook Objective-C method
var hook = ObjC.classes.AuthManager["+ validateToken:"];
Interceptor.attach(hook.implementation, {
    onEnter: function(args) {
        // args[0] = self, args[1] = selector, args[2] = first parameter
        console.log("[*] validateToken called");
        console.log("[*] Token: " + ObjC.Object(args[2]).toString());
    },
    onLeave: function(retval) {
        console.log("[*] Return value: " + retval);
        // Modify return value
        // retval.replace(0x1);  // Force return true
    }
});
```

```javascript
// iOS: Hook Swift method (name mangled)
var targetModule = Process.findModuleByName("TargetApp");
var symbols = targetModule.enumerateSymbols();
symbols.forEach(function(symbol) {
    if (symbol.name.indexOf("isJailbroken") !== -1) {
        console.log("[*] Found: " + symbol.name + " at " + symbol.address);
        Interceptor.attach(symbol.address, {
            onLeave: function(retval) {
                console.log("[*] isJailbroken returning false");
                retval.replace(0x0);
            }
        });
    }
});
```

### Phase 4 - SSL Pinning Bypass

1. Identify SSL pinning implementation method
2. Apply appropriate bypass technique
3. Verify bypass with proxy interception
4. Handle multiple pinning implementations

```javascript
// Universal Android SSL Pinning Bypass
Java.perform(function() {
    // Bypass TrustManagerImpl (Android 7+)
    try {
        var TrustManagerImpl = Java.use("com.android.org.conscrypt.TrustManagerImpl");
        TrustManagerImpl.verifyChain.implementation = function(untrustedChain, trustAnchorChain,
            host, clientAuth, ocspData, tlsSctData) {
            console.log("[*] TrustManagerImpl.verifyChain bypassed for: " + host);
            return untrustedChain;
        };
    } catch(e) { console.log("[-] TrustManagerImpl not found"); }

    // Bypass OkHttp3 CertificatePinner
    try {
        var CertificatePinner = Java.use("okhttp3.CertificatePinner");
        CertificatePinner.check.overload('java.lang.String', 'java.util.List')
            .implementation = function(hostname, peerCertificates) {
                console.log("[*] OkHttp3 CertificatePinner bypassed for: " + hostname);
                return;
            };
    } catch(e) { console.log("[-] OkHttp3 CertificatePinner not found"); }

    // Bypass custom X509TrustManager
    try {
        var X509TrustManager = Java.use("javax.net.ssl.X509TrustManager");
        var TrustManager = Java.registerClass({
            name: "com.custom.TrustManager",
            implements: [X509TrustManager],
            methods: {
                checkClientTrusted: function(chain, authType) {},
                checkServerTrusted: function(chain, authType) {},
                getAcceptedIssuers: function() { return []; }
            }
        });
    } catch(e) { console.log("[-] Custom TrustManager bypass failed"); }

    // Bypass SSLContext
    try {
        var SSLContext = Java.use("javax.net.ssl.SSLContext");
        SSLContext.init.overload('[Ljavax.net.ssl.KeyManager;',
            '[Ljavax.net.ssl.TrustManager;', 'java.security.SecureRandom')
            .implementation = function(keyManager, trustManager, secureRandom) {
                console.log("[*] SSLContext.init bypassed");
                var TrustManagers = [TrustManager.$new()];
                this.init(keyManager, TrustManagers, secureRandom);
            };
    } catch(e) { console.log("[-] SSLContext bypass failed"); }

    // Bypass WebViewClient for WebView SSL errors
    try {
        var WebViewClient = Java.use("android.webkit.WebViewClient");
        WebViewClient.onReceivedSslError.implementation = function(view, handler, error) {
            console.log("[*] WebView SSL error bypassed");
            handler.proceed();
        };
    } catch(e) { console.log("[-] WebViewClient not found"); }
});
```

```javascript
// iOS SSL Pinning Bypass
if (ObjC.available) {
    // Bypass NSURLSession delegate
    try {
        var NSURLSessionConfiguration = ObjC.classes.NSURLSessionConfiguration;
        Interceptor.attach(
            NSURLSessionConfiguration["- setTLSMinimumSupportedProtocol:"].implementation, {
            onEnter: function(args) {
                console.log("[*] TLS minimum protocol modified");
            }
        });
    } catch(e) {}

    // Bypass AFNetworking
    try {
        var AFSecurityPolicy = ObjC.classes.AFSecurityPolicy;
        AFSecurityPolicy["- setSSLPinningMode:"].implementation =
            ObjC.implement(AFSecurityPolicy["- setSSLPinningMode:"], function(self, sel, mode) {
                console.log("[*] AFNetworking pinning disabled");
                return self.init();
            });
    } catch(e) { console.log("[-] AFNetworking not found"); }

    // Bypass ATS (App Transport Security)
    try {
        var NSBundle = ObjC.classes.NSBundle;
        var info = NSBundle.mainBundle().infoDictionary();
        console.log("[*] ATS settings: " + info.objectForKey_("NSAppTransportSecurity"));
    } catch(e) {}
}
```

### Phase 5 - Memory Analysis and Data Extraction

1. Dump application memory for sensitive data
2. Search memory for credentials and tokens
3. Extract encryption keys from runtime
4. Analyze in-memory data structures

```javascript
// Memory scanning for patterns
function scanMemory(pattern) {
    Process.enumerateRanges('r--', {
        onMatch: function(range) {
            Memory.scan(range.base, range.size, pattern, {
                onMatch: function(address, size) {
                    console.log("[*] Found at: " + address +
                        " Data: " + Memory.readUtf8String(address, 100));
                },
                onComplete: function() {}
            });
        },
        onComplete: function() {
            console.log("[*] Memory scan complete");
        }
    });
}

// Search for string patterns
function searchString(str) {
    var pattern = "";
    for (var i = 0; i < str.length; i++) {
        pattern += str.charCodeAt(i).toString(16) + " ";
    }
    scanMemory(pattern.trim());
}

// Usage: searchString("password");
// Usage: searchString("Bearer ");
// Usage: searchString("eyJ");  // JWT token prefix
```

```javascript
// Dump shared preferences (Android)
Java.perform(function() {
    var SharedPreferences = Java.use("android.app.SharedPreferencesImpl");
    SharedPreferences.getString.overload('java.lang.String', 'java.lang.String')
        .implementation = function(key, defValue) {
            var result = this.getString(key, defValue);
            console.log("[SharedPrefs] " + key + " = " + result);
            return result;
        };
});
```

```javascript
// Dump encryption/decryption operations (Android)
Java.perform(function() {
    var Cipher = Java.use("javax.crypto.Cipher");

    Cipher.doFinal.overload('[B').implementation = function(input) {
        console.log("[*] Cipher.doFinal called");
        console.log("[*] Mode: " + (this.getMode ? this.getMode() : "unknown"));
        console.log("[*] Algorithm: " + this.getAlgorithm());
        console.log("[*] Input: " + bytesToHex(input));

        var result = this.doFinal(input);
        console.log("[*] Output: " + bytesToHex(result));
        console.log("[*] Output (string): " + bytesToString(result));
        return result;
    };
});

function bytesToHex(bytes) {
    var hex = [];
    for (var i = 0; i < bytes.length; i++) {
        hex.push(('0' + (bytes[i] & 0xFF).toString(16)).slice(-2));
    }
    return hex.join('');
}

function bytesToString(bytes) {
    var str = "";
    for (var i = 0; i < bytes.length; i++) {
        str += String.fromCharCode(bytes[i] & 0xFF);
    }
    return str;
}
```

### Phase 6 - Method Tracing and Call Analysis

1. Trace all method calls in target classes
2. Monitor API calls for sensitive operations
3. Build call graphs for critical functionality
4. Identify logic flaws through runtime analysis

```javascript
// Trace all methods of a class (Android)
Java.perform(function() {
    var targetClass = Java.use("com.target.app.api.ApiClient");
    var methods = targetClass.class.getDeclaredMethods();

    methods.forEach(function(method) {
        var methodName = method.getName();
        var overloads = targetClass[methodName].overloads;

        overloads.forEach(function(overload) {
            overload.implementation = function() {
                console.log("[TRACE] " + methodName + "(" +
                    Array.prototype.slice.call(arguments).join(", ") + ")");
                var retval = this[methodName].apply(this, arguments);
                console.log("[TRACE] " + methodName + " => " + retval);
                return retval;
            };
        });
    });
});
```

```javascript
// Monitor filesystem access (Android)
Java.perform(function() {
    var File = Java.use("java.io.File");
    File.$init.overload('java.lang.String').implementation = function(path) {
        console.log("[FS] File access: " + path);
        return this.$init(path);
    };

    var FileInputStream = Java.use("java.io.FileInputStream");
    FileInputStream.$init.overload('java.lang.String').implementation = function(path) {
        console.log("[FS] FileInputStream: " + path);
        return this.$init(path);
    };
});

// Monitor network requests (Android)
Java.perform(function() {
    var URL = Java.use("java.net.URL");
    URL.openConnection.overload().implementation = function() {
        console.log("[NET] URL: " + this.toString());
        return this.openConnection();
    };
});

// Monitor SQLite queries (Android)
Java.perform(function() {
    var SQLiteDatabase = Java.use("android.database.sqlite.SQLiteDatabase");
    SQLiteDatabase.rawQuery.overload('java.lang.String', '[Ljava.lang.String;')
        .implementation = function(query, selectionArgs) {
            console.log("[SQL] Query: " + query);
            if (selectionArgs) {
                console.log("[SQL] Args: " + selectionArgs);
            }
            return this.rawQuery(query, selectionArgs);
        };
});
```

```bash
# Run Frida scripts

# Attach to running process
frida -U -n "Target App" -l script.js

# Spawn fresh process and inject
frida -U -f com.target.app -l script.js --no-pause

# Multiple scripts
frida -U -f com.target.app -l bypass_ssl.js -l hook_crypto.js --no-pause

# Interactive REPL mode
frida -U -n "Target App"
# Then type JavaScript directly in the REPL

# frida-trace for quick tracing
frida-trace -U -n "Target App" -i "SSL_*"
frida-trace -U -n "Target App" -m "-[NSURL *]"
frida-trace -U -f com.target.app -j "com.target.app.auth.*"

# Dump loaded classes
frida -U -n "Target App" -e "Java.perform(function(){Java.enumerateLoadedClasses({onMatch:function(c){console.log(c)},onComplete:function(){}})})"
```

### Phase 7 - Platform-Specific Techniques

1. Apply Android-specific hooking strategies
2. Apply iOS-specific runtime manipulation
3. Handle anti-tampering and integrity checks
4. Extract application-specific secrets

```javascript
// Android: Bypass biometric authentication
Java.perform(function() {
    var BiometricPrompt = Java.use("androidx.biometric.BiometricPrompt");
    var AuthResult = Java.use("androidx.biometric.BiometricPrompt$AuthenticationResult");

    BiometricPrompt.authenticate.overload(
        'androidx.biometric.BiometricPrompt$PromptInfo')
        .implementation = function(promptInfo) {
            console.log("[*] Biometric prompt intercepted");
            // Trigger success callback directly
            var callback = this.mAuthenticationCallback.value;
            var result = AuthResult.$new(null, null);
            callback.onAuthenticationSucceeded(result);
        };
});

// Android: Bypass integrity/tamper detection
Java.perform(function() {
    // Bypass signature verification
    var PackageManager = Java.use("android.app.ApplicationPackageManager");
    var GET_SIGNATURES = 64;

    PackageManager.getPackageInfo.overload('java.lang.String', 'int')
        .implementation = function(packageName, flags) {
            console.log("[*] getPackageInfo called for: " + packageName);
            // Return original package info but with original signature
            return this.getPackageInfo(packageName, flags);
        };
});
```

```javascript
// iOS: Dump Keychain items
if (ObjC.available) {
    var query = ObjC.classes.NSMutableDictionary.alloc().init();
    query.setObject_forKey_(ObjC.classes.kSecClassGenericPassword, "kSecClass");
    query.setObject_forKey_(ObjC.classes.kSecMatchLimitAll, "kSecMatchLimit");
    query.setObject_forKey_(true, "kSecReturnAttributes");
    query.setObject_forKey_(true, "kSecReturnData");

    var result = ObjC.classes.NSMutableArray.alloc().init();
    var status = ObjC.classes.Security.SecItemCopyMatching_(query, result);
    console.log("[*] Keychain dump status: " + status);
    console.log("[*] Items: " + result.toString());
}
```

## Quick Reference

| Item | Detail |
|------|--------|
| Install Frida | `pip install frida-tools` |
| Install Objection | `pip install objection` |
| List Processes | `frida-ps -Uai` (all installed apps) |
| Attach to App | `frida -U -n "App Name" -l script.js` |
| Spawn App | `frida -U -f com.package.name -l script.js --no-pause` |
| Objection Launch | `objection -g com.package.name explore` |
| SSL Bypass (Android) | `android sslpinning disable` (in Objection) |
| SSL Bypass (iOS) | `ios sslpinning disable` (in Objection) |
| Root Bypass | `android root disable` (in Objection) |
| Jailbreak Bypass | `ios jailbreak disable` (in Objection) |
| Trace Methods | `frida-trace -U -f app -j "class.pattern.*"` |
| Hook Method | `Class.method.implementation = function() {...}` |
| Frida Server Path | `/data/local/tmp/frida-server` (Android) |
| Keychain Dump (iOS) | `ios keychain dump` (in Objection) |

## Constraints

- Frida server version must match frida-tools version on the host machine
- Rooted/jailbroken device is required for most Frida operations (or use Gadget injection)
- SSL pinning bypass may not work with all pinning implementations; custom scripts may be needed
- Memory scanning on large applications can be slow; target specific memory ranges when possible
- Hooking methods in obfuscated applications requires reverse engineering to find correct class/method names
- Frida scripts run in the application process; crashes in scripts crash the application
- Some anti-tampering solutions detect Frida; may need to rename or hide Frida artifacts
- Never modify application behavior in production environments
- All captured credentials and tokens must be handled according to engagement data handling policies
- Test Frida scripts on development builds before running against production applications
