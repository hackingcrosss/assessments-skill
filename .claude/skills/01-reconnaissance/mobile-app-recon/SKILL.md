---
name: mobile-app-recon
description: >
  APK/IPA download and extraction, MobSF static analysis, API endpoint extraction
  from mobile apps, certificate pinning detection, hardcoded secrets discovery,
  mobile app store intelligence. Use when performing reconnaissance on mobile
  applications or extracting API endpoints from mobile apps.
---

# Mobile App Reconnaissance

## Purpose

Extract intelligence from mobile applications including API endpoints, hardcoded
credentials, certificate pinning implementations, backend infrastructure details,
and third-party SDK integrations. Mobile apps are rich sources of reconnaissance
data as they often contain embedded secrets, internal API URLs, and configuration
details not available through web-based testing alone.

## Prerequisites

- **Tools**: apktool, jadx, dex2jar, jd-gui, MobSF, apkleaks, frida, objection,
  aapt2, ipa-analyzer, class-dump, strings, grep, curl
- **Environment**: Java JDK 11+, Python 3.8+, Android SDK (adb), Node.js (for frida)
- **Access**: Target app APK/IPA files, Google Play / Apple App Store access
- **Scope**: Written authorization covering mobile application analysis

## Core Workflow

### Phase 1 - App Discovery and Download

Locate and obtain mobile application packages for analysis.

```bash
# Search Google Play for target organization apps
# Use google play unofficial API or manual search
# https://play.google.com/store/search?q=TARGET_ORG&c=apps

# Download APK using gplaycli (requires Google credentials)
gplaycli -d com.target.app -p .

# Download APK using apkeep
apkeep -a com.target.app .

# Alternative: pull APK from a connected Android device
adb shell pm list packages | grep -i target
adb shell pm path com.target.app
adb pull /data/app/com.target.app-1/base.apk ./target-app.apk

# For iOS: obtain IPA from connected device (jailbroken)
# Use iproxy and scp, or tools like frida-ios-dump
frida-ios-dump -l | grep -i target
frida-ios-dump com.target.app

# Gather app metadata from store listing
curl -s "https://itunes.apple.com/lookup?bundleId=com.target.app" | jq .

# Check for multiple app versions and variants
# Review APKMirror or similar for historical versions
curl -s "https://www.apkmirror.com/?s=TARGET_ORG" -o apkmirror-results.html
```

### Phase 2 - APK Static Analysis

Decompile and analyze Android application packages.

```bash
# Basic APK information extraction
aapt2 dump badging target-app.apk | head -30

# Extract APK metadata
aapt2 dump permissions target-app.apk

# Decompile APK with apktool (resources + smali)
apktool d target-app.apk -o target-app-decompiled/

# Decompile to Java source with jadx
jadx -d target-app-jadx/ target-app.apk

# Convert DEX to JAR for JD-GUI analysis
d2j-dex2jar target-app.apk -o target-app.jar

# Extract AndroidManifest.xml details
cat target-app-decompiled/AndroidManifest.xml

# List declared activities, services, receivers, providers
grep -E "<activity|<service|<receiver|<provider" target-app-decompiled/AndroidManifest.xml

# Check for exported components (attack surface)
grep -B1 'android:exported="true"' target-app-decompiled/AndroidManifest.xml

# Identify deep links and URL schemes
grep -oP 'android:scheme="\K[^"]+' target-app-decompiled/AndroidManifest.xml
grep -oP 'android:host="\K[^"]+' target-app-decompiled/AndroidManifest.xml

# Check minimum SDK and target SDK
grep -E "minSdkVersion|targetSdkVersion" target-app-decompiled/AndroidManifest.xml

# Check for backup allowance
grep "android:allowBackup" target-app-decompiled/AndroidManifest.xml

# Check for debuggable flag
grep "android:debuggable" target-app-decompiled/AndroidManifest.xml
```

### Phase 3 - Secret and Endpoint Extraction

Mine decompiled source code for API endpoints, credentials, and secrets.

```bash
# Extract URLs and API endpoints
grep -rhoP 'https?://[^\s"<>{}\\]+' target-app-jadx/ | sort -u > extracted-urls.txt

# Find hardcoded API keys and secrets
grep -rnE '(api[_-]?key|api[_-]?secret|apikey|apiSecret)\s*[:=]\s*"[^"]+"' target-app-jadx/

# Search for AWS credentials
grep -rnE 'AKIA[0-9A-Z]{16}' target-app-jadx/
grep -rnE '(aws_secret|aws_access|AWS_SECRET|AWS_ACCESS)' target-app-jadx/

# Search for Firebase configuration
grep -rn "firebaseio\.com\|firebase\.google\.com\|AIza" target-app-jadx/

# Search for Google Maps API keys
grep -rn "AIzaSy" target-app-jadx/

# Search for OAuth client IDs and secrets
grep -rnE '(client_id|client_secret|oauth)\s*[:=]\s*"[^"]+"' target-app-jadx/

# Search for database connection strings
grep -rnE '(jdbc:|mongodb://|postgres://|mysql://|sqlite)' target-app-jadx/

# Use APKLeaks for automated secret extraction
apkleaks -f target-app.apk -o apkleaks-output.txt

# Search for Base64-encoded secrets
grep -rhoP '[A-Za-z0-9+/]{40,}={0,2}' target-app-jadx/ | while read b64; do
  decoded=$(echo "$b64" | base64 -d 2>/dev/null)
  if echo "$decoded" | grep -qiE '(password|secret|key|token)'; then
    echo "[+] Potential encoded secret: $b64 -> $decoded"
  fi
done

# Extract IP addresses
grep -rhoP '(?<![0-9])(?:[0-9]{1,3}\.){3}[0-9]{1,3}(?![0-9])' target-app-jadx/ | \
  grep -vE '^(0\.|127\.|255\.)' | sort -u

# Search for internal hostnames
grep -rhoP '[a-zA-Z0-9-]+\.(internal|corp|local|dev|staging|test)\.[a-zA-Z]+' target-app-jadx/ | sort -u
```

### Phase 4 - Certificate Pinning Detection

Identify certificate pinning implementations that affect dynamic testing.

```bash
# Search for OkHttp certificate pinner
grep -rn "CertificatePinner\|certificatePinner\|sha256/" target-app-jadx/

# Search for TrustManager implementations
grep -rn "TrustManager\|X509TrustManager\|checkServerTrusted" target-app-jadx/

# Search for network security config
cat target-app-decompiled/res/xml/network_security_config.xml 2>/dev/null

# Search for pinned certificates in resources
find target-app-decompiled/ -name "*.cer" -o -name "*.pem" -o -name "*.der" -o -name "*.crt"

# Check for SSL pinning libraries
grep -rn "TrustKit\|ssl[_-]?pin\|public[_-]?key[_-]?pin" target-app-jadx/

# Look for Retrofit/OkHttp configuration
grep -rn "OkHttpClient\|Retrofit\.Builder\|Interceptor" target-app-jadx/ | head -20
```

### Phase 5 - MobSF Automated Analysis

Run Mobile Security Framework for comprehensive automated scanning.

```bash
# Start MobSF Docker container
docker run -it --rm -p 8000:8000 opensecurity/mobile-security-framework-mobsf

# Upload APK via MobSF REST API
curl -F "file=@target-app.apk" http://localhost:8000/api/v1/upload \
  -H "Authorization: ${MOBSF_API_KEY}"

# Trigger static analysis
curl -X POST http://localhost:8000/api/v1/scan \
  -H "Authorization: ${MOBSF_API_KEY}" \
  -d "scan_type=apk&file_name=target-app.apk&hash=${FILE_HASH}"

# Download analysis report as JSON
curl http://localhost:8000/api/v1/report_json \
  -H "Authorization: ${MOBSF_API_KEY}" \
  -d "hash=${FILE_HASH}" -o mobsf-report.json

# Download PDF report
curl http://localhost:8000/api/v1/download_pdf \
  -H "Authorization: ${MOBSF_API_KEY}" \
  -d "hash=${FILE_HASH}" -o mobsf-report.pdf

# Extract key findings from JSON report
jq '.security_score, .trackers, .exported_activities, .browsable_activities' mobsf-report.json
```

### Phase 6 - iOS Application Analysis

Analyze iOS IPA files for reconnaissance data.

```bash
# Unzip IPA file
unzip target-app.ipa -d target-app-ipa/

# Extract Info.plist
plutil -p target-app-ipa/Payload/*.app/Info.plist

# Extract URL schemes
plutil -p target-app-ipa/Payload/*.app/Info.plist | grep -A5 "CFBundleURLSchemes"

# Extract App Transport Security exceptions
plutil -p target-app-ipa/Payload/*.app/Info.plist | grep -A20 "NSAppTransportSecurity"

# Search binary for strings
strings target-app-ipa/Payload/*.app/* | grep -iE 'https?://' | sort -u

# Search for hardcoded secrets in binary
strings target-app-ipa/Payload/*.app/* | grep -iE '(api.key|secret|token|password)' | sort -u

# Class dump for Objective-C classes
class-dump target-app-ipa/Payload/*.app/* > class-dump-output.txt 2>/dev/null

# Check for embedded provisioning profile
security cms -D -i target-app-ipa/Payload/*.app/embedded.mobileprovision 2>/dev/null

# Search embedded frameworks for endpoints
find target-app-ipa/ -name "*.framework" -exec strings {} \; | grep -i 'https://' | sort -u
```

### Phase 7 - Third-Party SDK and Tracker Identification

Identify analytics, advertising, and third-party SDKs embedded in the app.

```bash
# Search for common analytics SDKs
grep -rl "firebase\|crashlytics\|appsflyer\|adjust\|amplitude\|mixpanel\|segment" target-app-jadx/

# Identify ad networks
grep -rl "admob\|facebook.*ads\|mopub\|applovin\|unity.*ads\|ironsource" target-app-jadx/

# Check for tracking libraries
grep -rn "Tracker\|Analytics\|EventLog" target-app-jadx/ | \
  grep -v "\.smali" | head -30

# List third-party libraries from build files
find target-app-decompiled/ -name "*.gradle" -exec grep "implementation\|compile" {} \;

# Check for native libraries
find target-app-decompiled/lib/ -name "*.so" -exec basename {} \; 2>/dev/null | sort -u

# Identify push notification services
grep -rn "FCM\|GCM\|OneSignal\|Pusher\|PushNotification" target-app-jadx/ | head -20
```

## Quick Reference

| Tool       | Purpose                          | Command                           |
|------------|----------------------------------|-----------------------------------|
| apktool    | APK decompilation (resources)    | `apktool d app.apk`              |
| jadx       | APK to Java decompilation        | `jadx -d out/ app.apk`           |
| apkleaks   | Automated secret extraction      | `apkleaks -f app.apk`            |
| MobSF      | Comprehensive static analysis    | Docker + REST API                 |
| strings    | Binary string extraction         | `strings binary \| grep http`     |
| class-dump | iOS class enumeration            | `class-dump app_binary`           |
| frida      | Dynamic instrumentation          | `frida -U -f com.target.app`     |
| adb        | Android device interaction       | `adb pull /path/to/app.apk`      |

| Secret Pattern       | Regex                                        |
|----------------------|----------------------------------------------|
| AWS Access Key       | `AKIA[0-9A-Z]{16}`                           |
| Google API Key       | `AIzaSy[0-9A-Za-z_-]{33}`                    |
| Firebase URL         | `[a-z0-9-]+\.firebaseio\.com`                |
| Generic API Key      | `api[_-]?key\s*[:=]\s*"[^"]+"`              |
| Private Key          | `-----BEGIN (RSA )?PRIVATE KEY-----`         |

## Constraints

- Only analyze apps that are in scope and authorized for testing
- Do not redistribute or publish decompiled source code
- Respect intellectual property; analysis is for security testing only
- Report discovered API keys and secrets through secure channels immediately
- Avoid submitting sensitive app binaries to public analysis services
- Do not bypass DRM or licensing mechanisms outside of authorized scope
- Rate-limit any API endpoint testing discovered through app analysis
- Document all extracted endpoints for inclusion in the web application test scope
