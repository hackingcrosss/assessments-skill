---
name: third-party-integration-recon
description: >
  Identifying third-party JS libraries, analytics trackers, CDN providers, payment
  processors, SSO providers, chat widgets, and advertising networks using Retire.js,
  Wappalyzer, and DOM analysis.
  Use when mapping third-party integrations and dependencies of a web application.
---

# Third-Party Integration Reconnaissance

## Purpose

Enumerate and catalog all third-party services, libraries, and integrations embedded
in a target web application. Third-party components expand the attack surface
significantly — vulnerable libraries enable client-side exploitation, analytics
trackers reveal business intelligence, payment integrations expose transaction flows,
and SSO providers become authentication targets. A complete integration map informs
both technical and social engineering attack vectors.

## Prerequisites

- **Wappalyzer CLI** — Technology and service detection (`npm install -g wappalyzer`)
- **retire.js** — Vulnerable JS library detection (`npm install -g retire`)
- **Puppeteer / Playwright** — Headless browser for dynamic DOM analysis
- **curl** — HTTP asset retrieval
- **jq** — JSON parsing
- **ripgrep (rg)** — Fast pattern matching
- **Burp Suite / mitmproxy** — Network traffic interception for passive collection
- **Lightbeam / uBlock Origin** — Browser extension for visual third-party mapping
- **httpx** — Parallel HTTP probing

## Core Workflow

### Phase 1 — Automated Third-Party Detection

Run automated detection tools for broad initial coverage.

```bash
TARGET="https://target.example.com"
mkdir -p tp_recon

# Wappalyzer comprehensive scan
wappalyzer "${TARGET}" 2>/dev/null | jq . > tp_recon/wappalyzer.json

# List detected technologies by category
jq -r '.technologies[] | "\(.categories[].name): \(.name) \(.version // "")"' \
  tp_recon/wappalyzer.json | sort

# WhatWeb scan for additional detection
whatweb -a 3 "${TARGET}" --log-json tp_recon/whatweb.json 2>/dev/null

# Retire.js scan on fetched JS bundles
mkdir -p tp_recon/js
curl -sk "${TARGET}/" -o tp_recon/index.html

# Download all JS files
grep -oP 'src="[^"]*\.js[^"]*"' tp_recon/index.html | sed 's/src="//;s/"//' | while read -r url; do
  FULL="${url}"
  [[ "$url" != http* ]] && FULL="${TARGET}${url}"
  FNAME=$(echo "$url" | sed 's/[\/:]/_/g')
  curl -sk "$FULL" -o "tp_recon/js/${FNAME}"
done

retire --jspath tp_recon/js/ --outputformat json 2>/dev/null > tp_recon/retire.json
jq '.data[]? | .results[]? | {component: .component, version: .version, vulns: [.vulnerabilities[]?.identifiers]}' \
  tp_recon/retire.json
```

### Phase 2 — Analytics and Tracking Service Enumeration

Identify analytics platforms, tag managers, and tracking pixels.

```bash
# Common analytics patterns in HTML source
ANALYTICS_PATTERNS=(
  "google-analytics.com|googletagmanager.com|gtag|GA_TRACKING_ID|_ga|UA-[0-9]+"
  "facebook.com/tr|fbq\(|_fbp|fb-pixel"
  "hotjar\.com|_hjid|hj\("
  "segment\.com|analytics\.js|analytics\.identify"
  "mixpanel\.com|mixpanel\.init"
  "amplitude\.com|amplitude\.getInstance"
  "heap\.io|heap\.load"
  "fullstory\.com|FS\.init"
  "crazyegg\.com|CE_SNAPSHOT_NAME"
  "mouseflow\.com|_mfq"
  "pendo\.io|pendo\.initialize"
  "intercom\.io|Intercom\("
  "hubspot\.com|_hsq|hs-script"
  "marketo\.net|Munchkin"
  "pardot\.com|piAId|piCId"
  "optimizely\.com|optimizely"
  "clarity\.ms|clarity\("
  "plausible\.io|plausible"
  "matomo|piwik"
)

echo "=== Analytics & Tracking Detection ==="
for pattern in "${ANALYTICS_PATTERNS[@]}"; do
  MATCHES=$(rg -coP "$pattern" tp_recon/index.html tp_recon/js/ 2>/dev/null | \
    awk -F: '{sum += $NF} END {print sum}')
  [[ "$MATCHES" -gt 0 ]] && echo "FOUND (${MATCHES} refs): ${pattern%%|*}"
done

# Extract Google Tag Manager container IDs
rg -oP 'GTM-[A-Z0-9]{6,8}' tp_recon/ 2>/dev/null | sort -u

# Extract Google Analytics tracking IDs
rg -oP '(UA-\d{4,10}-\d{1,4}|G-[A-Z0-9]{10})' tp_recon/ 2>/dev/null | sort -u

# Extract Facebook Pixel IDs
rg -oP 'fbq\(\x27init\x27,\s*\x27(\d+)\x27' tp_recon/ 2>/dev/null | sort -u
```

### Phase 3 — CDN and Infrastructure Service Detection

Map external CDN providers and infrastructure services loading resources.

```bash
# Extract all external domains from script/link/img tags
rg -oP '(?:src|href)="(https?://[^/"]+)' tp_recon/index.html 2>/dev/null | \
  sed 's/.*="//;s/"$//' | sort -u > tp_recon/external_domains.txt

echo "=== External Domains ==="
cat tp_recon/external_domains.txt

# Categorize CDN providers
CDN_DOMAINS=(
  "cdn.jsdelivr.net:jsDelivr"
  "cdnjs.cloudflare.com:CDNJS"
  "unpkg.com:unpkg"
  "ajax.googleapis.com:Google CDN"
  "code.jquery.com:jQuery CDN"
  "stackpath.bootstrapcdn.com:BootstrapCDN"
  "maxcdn.bootstrapcdn.com:BootstrapCDN"
  "fonts.googleapis.com:Google Fonts"
  "fonts.gstatic.com:Google Fonts"
  "use.fontawesome.com:Font Awesome"
  "kit.fontawesome.com:Font Awesome"
  "d3js.org:D3.js"
  "cdn.tailwindcss.com:Tailwind"
)

echo "=== CDN Detection ==="
for entry in "${CDN_DOMAINS[@]}"; do
  DOMAIN="${entry%%:*}"
  NAME="${entry##*:}"
  if grep -q "$DOMAIN" tp_recon/external_domains.txt 2>/dev/null; then
    echo "FOUND: ${NAME} (${DOMAIN})"
  fi
done

# Subresource Integrity (SRI) analysis
rg -oP 'integrity="[^"]+"' tp_recon/index.html 2>/dev/null | sort -u
echo "SRI-protected resources: $(rg -c 'integrity=' tp_recon/index.html 2>/dev/null)"
echo "External scripts without SRI: $(rg -P 'src="https?://(?!.*integrity)' tp_recon/index.html 2>/dev/null | wc -l)"
```

### Phase 4 — Payment Processor and Financial Integration Detection

Identify payment processing integrations that handle sensitive financial data.

```bash
PAYMENT_PATTERNS=(
  "js.stripe.com|Stripe\(|stripe\.createToken:Stripe"
  "js.braintreegateway.com|braintree\.client:Braintree"
  "paypal\.com/sdk|paypal\.Buttons:PayPal"
  "square\.com|SqPaymentForm:Square"
  "checkout\.razorpay\.com|Razorpay:Razorpay"
  "js\.adyen\.com|AdyenCheckout:Adyen"
  "js\.authorize\.net|AuthorizeNetPopup:Authorize.net"
  "securionpay\.com|SecurionPay:SecurionPay"
  "recurly\.js|recurly\.configure:Recurly"
  "chargebee\.com|Chargebee\.init:Chargebee"
  "paddle\.com|Paddle\.Setup:Paddle"
  "apple-pay|ApplePaySession:Apple Pay"
  "google\.com/pay|google\.payments:Google Pay"
)

echo "=== Payment Processor Detection ==="
for entry in "${PAYMENT_PATTERNS[@]}"; do
  PATTERN="${entry%%:*}"
  NAME="${entry##*:}"
  if rg -qP "$PATTERN" tp_recon/ 2>/dev/null; then
    echo "FOUND: ${NAME}"
    # Extract publishable keys (non-secret, but reveals integration details)
    rg -oP "pk_(?:live|test)_[a-zA-Z0-9]+" tp_recon/ 2>/dev/null | head -3
  fi
done
```

### Phase 5 — SSO and Authentication Provider Detection

Identify single sign-on providers and authentication services.

```bash
SSO_PATTERNS=(
  "accounts\.google\.com|googleapis\.com/oauth:Google OAuth"
  "login\.microsoftonline\.com|adal\.js|msal:Microsoft Azure AD"
  "cognito-idp\.|cognito-identity\.:AWS Cognito"
  "auth0\.com|auth0-js|auth0\.WebAuth:Auth0"
  "okta\.com|OktaAuth|okta-signin:Okta"
  "firebase\.auth\(\)|firebaseui:Firebase Auth"
  "onelogin\.com:OneLogin"
  "ping(?:one|identity|federate):Ping Identity"
  "keycloak:Keycloak"
  "accounts\.facebook\.com|FB\.login:Facebook Login"
  "appleid\.apple\.com:Apple Sign-In"
  "api\.twitter\.com/oauth|twitterOAuth:Twitter OAuth"
  "github\.com/login/oauth:GitHub OAuth"
  "linkedin\.com/oauth:LinkedIn OAuth"
  "saml|SAMLRequest|SAMLResponse:SAML"
)

echo "=== SSO / Auth Provider Detection ==="
for entry in "${SSO_PATTERNS[@]}"; do
  PATTERN="${entry%%:*}"
  NAME="${entry##*:}"
  if rg -qP "$PATTERN" tp_recon/ 2>/dev/null; then
    echo "FOUND: ${NAME}"
  fi
done

# Check for OAuth configuration endpoints
curl -sk "${TARGET}/.well-known/openid-configuration" | jq .issuer 2>/dev/null
curl -sk "${TARGET}/.well-known/oauth-authorization-server" | jq . 2>/dev/null

# Extract client IDs
rg -oP 'client_id[=:"\x27\s]+([a-zA-Z0-9_.-]+)' tp_recon/ 2>/dev/null | sort -u
```

### Phase 6 — Chat, Support, and Communication Widget Detection

Identify customer support and communication integrations.

```bash
CHAT_PATTERNS=(
  "intercom\.io|intercomSettings:Intercom"
  "widget\.freshdesk\.com|FreshworksWidget:Freshdesk"
  "zendesk\.com|zE\(|zESettings:Zendesk"
  "drift\.com|drift\.load:Drift"
  "crisp\.chat|CRISP_WEBSITE_ID:Crisp"
  "tawk\.to|Tawk_API:Tawk"
  "livechat\.com|LiveChatWidget:LiveChat"
  "olark\.com|olark\.configure:Olark"
  "purechat\.com|PCJS:Pure Chat"
  "chatra\.io|ChatraID:Chatra"
  "tidio\.co|tidioChatCode:Tidio"
  "hubspot\.com.*conversations|HubSpotConversations:HubSpot Chat"
  "smartsupp\.com|smartsupp:Smartsupp"
  "helpscout\.net|Beacon\(:Help Scout"
)

echo "=== Chat / Support Widget Detection ==="
for entry in "${CHAT_PATTERNS[@]}"; do
  PATTERN="${entry%%:*}"
  NAME="${entry##*:}"
  if rg -qP "$PATTERN" tp_recon/ 2>/dev/null; then
    echo "FOUND: ${NAME}"
  fi
done

# Extract widget configuration IDs
rg -oP '(?:CRISP_WEBSITE_ID|ChatraID|tidioChatCode|Tawk_API)[=:"\x27\s]+([a-zA-Z0-9_-]+)' \
  tp_recon/ 2>/dev/null | sort -u
```

### Phase 7 — Consolidation and Dependency Risk Assessment

Compile a comprehensive third-party integration map with risk assessment.

```bash
cat <<REPORT > tp_recon/integration_report.txt
=== Third-Party Integration Reconnaissance Report ===
Target: ${TARGET}
Date: $(date -u +%Y-%m-%dT%H:%M:%SZ)

--- JavaScript Libraries ---
$(jq -r '.data[]? | .results[]? | "\(.component) \(.version) [\(.vulnerabilities | length) vulns]"' tp_recon/retire.json 2>/dev/null)

--- Analytics & Tracking ---
[List all detected analytics services with tracking IDs]

--- CDN Providers ---
$(cat tp_recon/external_domains.txt)

--- Payment Processors ---
[List detected payment integrations]

--- SSO / Auth Providers ---
[List detected authentication providers with client IDs]

--- Chat / Support Widgets ---
[List detected chat widgets with widget IDs]

--- External Domain Summary ---
Total external domains: $(wc -l < tp_recon/external_domains.txt)
Scripts without SRI: [count]

--- Supply Chain Risk Assessment ---
- Vulnerable libraries: $(jq '.data | length' tp_recon/retire.json 2>/dev/null || echo 0)
- External scripts without integrity checks: [count]
- Third-party domains with full JS execution: [count]

--- Attack Surface Implications ---
1. Compromised third-party CDN = supply chain attack vector
2. Exposed tracking IDs = OSINT correlation with other properties
3. Payment integration details = transaction flow mapping
4. SSO provider = authentication attack target
5. Chat widgets = potential XSS injection points
REPORT
```

## Quick Reference

| Task | Command / Tool |
|---|---|
| Automated detection | `wappalyzer URL` |
| Vuln library scan | `retire --jspath dir/` |
| External domain map | `grep` for external src/href in HTML |
| Analytics detection | Pattern match for tracking snippets |
| Payment processor | Pattern match for payment JS SDKs |
| SSO detection | OIDC discovery + JS pattern matching |
| SRI audit | `grep integrity=` in HTML source |
| DOM analysis | Puppeteer headless page evaluation |

## Constraints

- Wappalyzer and WhatWeb have finite detection signatures; manual analysis catches integrations they miss
- Dynamic single-page applications load third-party scripts after initial page load; use headless browsers for complete coverage
- Retire.js databases may lag behind newly disclosed vulnerabilities; cross-reference with NVD/CVE databases
- Analytics tracking IDs are not secrets but can be used for OSINT correlation across properties
- Third-party widget IDs may expose organization details when looked up on the provider's platform
- Payment processor detection reveals business relationships; handle with appropriate confidentiality
- Some third-party scripts are loaded conditionally (A/B testing, geo-targeting); test from multiple conditions
- Subresource Integrity protects against CDN compromise; its absence is a finding worth reporting
- Do not interact with third-party services directly (e.g., testing authentication with discovered client IDs) without explicit scope authorization
