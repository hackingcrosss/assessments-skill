---
name: web-api-key-leakage-recon
description: >
  API key exposure scanning in JS bundles, HTML source, public GitHub repos,
  environment variable leaks, hardcoded tokens in mobile app binaries, and
  Postman collection leaks.
  Use when searching for exposed API keys and secrets in web application assets.
---

# Web API Key Leakage Reconnaissance

## Purpose

Systematically locate API keys, secrets, tokens, and credentials that have been
inadvertently exposed in web application assets, public repositories, documentation,
and mobile applications. Leaked API keys can provide unauthorized access to cloud
services, third-party APIs, payment systems, and internal infrastructure, often with
significant blast radius.

## Prerequisites

- **trufflehog** — Secret scanning across multiple sources (`pip install trufflehog`)
- **gitleaks** — Git repository secret scanner (`go install github.com/gitleaks/gitleaks/v8/cmd/gitleaks@latest`)
- **nuclei** — Template-based vulnerability scanner (`go install github.com/projectdiscovery/nuclei/v3/cmd/nuclei@latest`)
- **curl** — Web asset retrieval
- **jq** — JSON parsing
- **grep / ripgrep** — Pattern matching (`apt install ripgrep`)
- **apktool** — Android APK decompilation (`apt install apktool`)
- **strings** — Binary string extraction
- **GitHub search** — Manual and API-based repository search
- **Postman API** — Public workspace searching

## Core Workflow

### Phase 1 — Web Application Source Scanning

Scan the target's HTML source, inline scripts, and visible configuration for leaked keys.

```bash
TARGET="https://target.example.com"
mkdir -p recon_output

# Fetch main page and all linked pages
curl -sk "${TARGET}/" -o recon_output/index.html

# Extract and download all JS files
grep -oP 'src="[^"]*\.js[^"]*"' recon_output/index.html | \
  sed 's/src="//;s/"//' | while read -r url; do
  FULL="${url}"
  [[ "$url" != http* ]] && FULL="${TARGET}${url}"
  curl -sk "$FULL" -o "recon_output/$(echo "$url" | sed 's/[\/:]/_/g')"
done

# Comprehensive regex patterns for API keys and secrets
PATTERNS=(
  # AWS
  'AKIA[0-9A-Z]{16}'
  '[0-9a-zA-Z/+]{40}'  # AWS Secret Key (context-dependent)
  # Google
  'AIza[0-9A-Za-z_-]{35}'
  '[0-9]+-[0-9A-Za-z_]{32}\.apps\.googleusercontent\.com'
  # Stripe
  'sk_live_[0-9a-zA-Z]{24,}'
  'pk_live_[0-9a-zA-Z]{24,}'
  'rk_live_[0-9a-zA-Z]{24,}'
  # GitHub
  'gh[ps]_[0-9a-zA-Z]{36}'
  'github_pat_[0-9a-zA-Z_]{82}'
  # Slack
  'xox[bpors]-[0-9a-zA-Z-]+'
  # Twilio
  'SK[0-9a-fA-F]{32}'
  # SendGrid
  'SG\.[0-9A-Za-z_-]+\.[0-9A-Za-z_-]+'
  # Generic patterns
  'api[_-]?key["\x27:\s=]+[0-9a-zA-Z_\-]{16,}'
  'api[_-]?secret["\x27:\s=]+[0-9a-zA-Z_\-]{16,}'
  'access[_-]?token["\x27:\s=]+[0-9a-zA-Z_\-]{16,}'
  'auth[_-]?token["\x27:\s=]+[0-9a-zA-Z_\-]{16,}'
  'client[_-]?secret["\x27:\s=]+[0-9a-zA-Z_\-]{16,}'
  'private[_-]?key["\x27:\s=]+[0-9a-zA-Z_\-]{16,}'
  # Firebase
  'firebase[a-zA-Z]*["\x27:\s=]+[0-9a-zA-Z_\-]{20,}'
  # JWT
  'eyJ[A-Za-z0-9_-]+\.eyJ[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+'
  # Database connection strings
  '(mongodb|postgres|mysql|redis|amqp)://[^\s"<]+'
)

# Run patterns against all downloaded files
for pattern in "${PATTERNS[@]}"; do
  rg -oP "$pattern" recon_output/ 2>/dev/null | while read -r match; do
    echo "[HIT] ${match}"
  done
done | sort -u > recon_output/key_findings.txt
```

### Phase 2 — JavaScript Bundle Deep Analysis

Perform deeper analysis of JS bundles for embedded secrets and configuration.

```bash
# Use nuclei with exposure templates
nuclei -target "${TARGET}" \
  -t exposures/ \
  -t http/exposures/tokens/ \
  -t http/exposures/configs/ \
  -o recon_output/nuclei_exposure.txt

# Search for environment variable patterns in JS bundles
rg -oP '(?:process\.env\.\w+|REACT_APP_\w+|VUE_APP_\w+|NEXT_PUBLIC_\w+|VITE_\w+)\s*[:=]\s*["\x27][^"\x27]+["\x27]' \
  recon_output/ 2>/dev/null | sort -u

# Look for configuration objects with API details
rg -oP '(?:apiKey|apiSecret|accessToken|authToken|clientId|clientSecret|databaseURL|projectId)\s*:\s*["\x27][^"\x27]+["\x27]' \
  recon_output/ 2>/dev/null | sort -u

# Firebase configuration extraction
rg -A5 'firebaseConfig\s*=' recon_output/ 2>/dev/null
rg -oP 'apiKey:\s*"[^"]+"' recon_output/ 2>/dev/null

# Check for Google Maps API keys (commonly exposed, can incur cost)
rg -oP 'key=AIza[0-9A-Za-z_-]{35}' recon_output/ 2>/dev/null

# AWS Cognito pool IDs (can lead to user enumeration)
rg -oP '(?:us|eu|ap)-\w+-\d+_[A-Za-z0-9]+' recon_output/ 2>/dev/null
rg -oP 'UserPoolId["\x27:\s]+["\x27](?:us|eu|ap)-\w+-\d+_[A-Za-z0-9]+' recon_output/ 2>/dev/null
```

### Phase 3 — Public Repository Scanning

Search public code repositories for leaked keys associated with the target.

```bash
ORG="targetcorp"
DOMAIN="targetcorp.com"

# GitHub code search (requires GITHUB_TOKEN)
# Search for organization's secrets in public repos
SEARCH_TERMS=(
  "\"${DOMAIN}\" api_key"
  "\"${DOMAIN}\" apikey"
  "\"${DOMAIN}\" secret"
  "\"${DOMAIN}\" password"
  "\"${ORG}\" AWS_ACCESS_KEY"
  "\"${ORG}\" AKIA"
  "\"${ORG}\" sk_live"
  "\"${ORG}\" database_url"
)

for term in "${SEARCH_TERMS[@]}"; do
  echo "=== Searching: ${term} ==="
  gh search code "${term}" --limit 10 2>/dev/null || \
    curl -sk -H "Authorization: token ${GITHUB_TOKEN}" \
      "https://api.github.com/search/code?q=$(python3 -c "import urllib.parse; print(urllib.parse.quote('${term}'))")" | \
    jq '.items[] | {repo: .repository.full_name, path: .path, url: .html_url}' 2>/dev/null
  sleep 2  # Rate limiting
done

# Use trufflehog to scan organization's public repos
trufflehog github --org="${ORG}" --only-verified --json 2>/dev/null | \
  jq '{detector: .DetectorName, verified: .Verified, raw: .Raw, source: .SourceMetadata}' | \
  tee recon_output/trufflehog_results.json

# Use gitleaks on specific repos
gitleaks detect --source="https://github.com/${ORG}/main-app" --report-path=recon_output/gitleaks.json
```

### Phase 4 — Postman Collection and API Documentation Leaks

Search for leaked Postman collections and API documentation containing secrets.

```bash
# Search Postman public workspaces
# Via Postman API
curl -sk "https://www.postman.com/_api/ws/proxy" \
  -H "Content-Type: application/json" \
  -d "{\"service\":\"search\",\"method\":\"POST\",\"path\":\"/search-all\",\"body\":{\"queryIndices\":[\"runtime.collection\",\"runtime.workspace\"],\"queryText\":\"${ORG}\"}}" | \
  jq '.data.collection // .data.workspace' 2>/dev/null

# Check for exposed Swagger/OpenAPI documentation
SWAGGER_PATHS=(
  "/swagger.json" "/swagger/v1/swagger.json" "/swagger-ui.html"
  "/api-docs" "/api/docs" "/openapi.json" "/openapi.yaml"
  "/v1/api-docs" "/v2/api-docs" "/v3/api-docs"
  "/api/swagger.json" "/api/openapi.json"
  "/docs" "/redoc" "/.well-known/openapi.json"
)

for path in "${SWAGGER_PATHS[@]}"; do
  STATUS=$(curl -sk -o /dev/null -w "%{http_code}" "${TARGET}${path}")
  if [[ "$STATUS" == "200" ]]; then
    echo "API DOCS: ${TARGET}${path}"
    # Download and scan for keys in examples
    curl -sk "${TARGET}${path}" | rg -oP '(?:api[_-]?key|token|secret|password|authorization)["\x27:\s]+["\x27][^"\x27]{8,}["\x27]' 2>/dev/null
  fi
done

# Check for exposed Postman environment files
for path in "/postman_environment.json" "/postman_collection.json" \
  "/.postman/environments/" "/api/postman"; do
  STATUS=$(curl -sk -o /dev/null -w "%{http_code}" "${TARGET}${path}")
  [[ "$STATUS" == "200" ]] && echo "POSTMAN: ${TARGET}${path}"
done
```

### Phase 5 — Mobile Application Binary Analysis

Extract API keys from mobile applications connected to the target.

```bash
# Download the APK (from APKPure, APKMirror, or device extraction)
APK_FILE="target_app.apk"

# Decompile with apktool
apktool d "$APK_FILE" -o apk_decompiled/ 2>/dev/null

# Search decompiled source for secrets
rg -r '$1' -oP '(?:api[_-]?key|api[_-]?secret|access[_-]?token|auth[_-]?token|client[_-]?secret)\s*[:=]\s*"([^"]{8,})"' \
  apk_decompiled/ 2>/dev/null | sort -u

# Extract strings from native libraries
find apk_decompiled/lib/ -name "*.so" -exec strings {} \; 2>/dev/null | \
  grep -iE '(api.key|secret|token|password|AKIA|sk_live|AIza)' | sort -u

# Check Android resources for leaked config
rg -i '(api_key|google_maps_key|firebase|client_id|client_secret)' \
  apk_decompiled/res/values/strings.xml 2>/dev/null

# Parse Google Services config
cat apk_decompiled/assets/google-services.json 2>/dev/null | jq .

# iOS IPA analysis (if available)
# Unzip IPA, search Plist and binary
# unzip target.ipa -d ipa_extracted/
# strings ipa_extracted/Payload/*.app/* | grep -iE '(api.key|secret|token)'
```

### Phase 6 — Key Validation and Impact Assessment

Validate discovered keys to determine if they are active and assess potential impact.

```bash
# AWS key validation
aws sts get-caller-identity 2>/dev/null
# If successful, check permissions
# aws iam get-user 2>/dev/null

# Google API key validation
GKEY="AIzaSy..."
curl -sk "https://maps.googleapis.com/maps/api/geocode/json?address=test&key=${GKEY}" | jq .status

# Stripe key validation (DO NOT make charges)
curl -sk "https://api.stripe.com/v1/balance" -u "${STRIPE_KEY}:" | jq .

# GitHub token scope check
curl -sk -H "Authorization: token ${GH_TOKEN}" "https://api.github.com/user" | jq '{login:.login, scopes: .}'
curl -sk -I -H "Authorization: token ${GH_TOKEN}" "https://api.github.com/user" | grep "x-oauth-scopes"

# Slack token validation
curl -sk "https://slack.com/api/auth.test" -H "Authorization: Bearer ${SLACK_TOKEN}" | jq .

# SendGrid key validation
curl -sk "https://api.sendgrid.com/v3/scopes" -H "Authorization: Bearer ${SG_KEY}" | jq .

# NOTE: Only validate keys with minimal-impact read-only operations
# NEVER use discovered keys to modify data or access sensitive resources
```

### Phase 7 — Documentation and Reporting

Compile all findings with severity ratings and remediation guidance.

```bash
cat <<REPORT > recon_output/api_key_leakage_report.txt
=== API Key Leakage Reconnaissance Report ===
Target: ${TARGET} / ${ORG}
Date: $(date -u +%Y-%m-%dT%H:%M:%SZ)

--- Findings Summary ---
Total potential keys found: $(wc -l < recon_output/key_findings.txt)
Verified active keys: [count]
Sources: JS bundles, HTML source, GitHub repos, Postman, Mobile app

--- Critical Findings ---
[List verified active keys with service, scope, and exposure location]

--- High Findings ---
[List unverified but high-confidence key patterns with exposure location]

--- Medium Findings ---
[List potential keys requiring manual verification]

--- Exposure Sources ---
- Web application JS bundles: [count]
- HTML source / inline scripts: [count]
- Public GitHub repositories: [count]
- Postman collections: [count]
- Mobile application: [count]
- API documentation: [count]

--- Remediation Recommendations ---
1. Immediately rotate all verified leaked keys
2. Implement server-side API proxying to avoid client-side key exposure
3. Use environment variables with CI/CD injection, never hardcode
4. Enable GitHub secret scanning and push protection
5. Restrict API key scopes to minimum required permissions
6. Implement API key usage monitoring and alerting
7. Add .gitignore rules for .env and credential files
REPORT
```

## Quick Reference

| Task | Command / Tool |
|---|---|
| JS bundle scanning | `rg` with API key regex patterns |
| GitHub search | `trufflehog github --org=name` |
| Git repo scanning | `gitleaks detect --source=repo` |
| Nuclei exposure scan | `nuclei -t exposures/` |
| Postman workspace search | Postman API search endpoint |
| APK decompilation | `apktool d app.apk` |
| AWS key validation | `aws sts get-caller-identity` |
| Google key validation | Maps Geocode API test |

## Recommended Tools

| Tool | Purpose | Install |
|------|---------|---------|
| **SecretFinder** | JS secret extraction | `git clone https://github.com/m4ll0k/SecretFinder` |
| **jsleak** | JS secret finder | `go install github.com/channyein1337/jsleak@latest` |
| **keyhacks** | Methods to validate API keys | Reference: `https://github.com/streaak/keyhacks` |

> See `/skills/00-tools-reference/SKILL.md` for full tool documentation.

## Constraints

- Only validate keys with minimal, read-only API operations; never make destructive calls
- Rotating or revoking discovered keys is out of scope unless explicitly authorized
- GitHub code search has rate limits; space queries and use authenticated requests
- Some key patterns produce false positives (e.g., example keys in documentation)
- Mobile app analysis may require platform-specific tools not available in all environments
- Report verified key exposures immediately per your engagement's responsible disclosure protocol
- Do not store discovered credentials in plaintext logs; use encrypted storage
- Client-side API keys (Google Maps, Firebase config) may be intentionally public but still warrant review for over-permissioning
- Treat all discovered credentials as potentially compromised and advise rotation regardless of current validity
