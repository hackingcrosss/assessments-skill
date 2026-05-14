---
name: serverless-endpoint-recon
description: >
  Lambda/Cloud Function/Azure Function URL discovery, API Gateway endpoint mapping,
  cold-start fingerprinting, function name enumeration, and serverless framework
  detection.
  Use when performing reconnaissance on serverless web application architectures.
---

# Serverless Endpoint Reconnaissance

## Purpose

Discover and map serverless function endpoints deployed behind API gateways and
direct invocation URLs. Serverless architectures fragment application logic across
many independently deployed functions, each with its own attack surface, permissions,
and potential misconfigurations. Understanding the full function landscape is critical
for thorough reconnaissance.

## Prerequisites

- **curl** — HTTP probing and header analysis
- **aws CLI** — API Gateway and Lambda enumeration (when credentials available)
- **gcloud CLI** — Cloud Functions and Cloud Run discovery
- **az CLI** — Azure Functions enumeration
- **ffuf** — Fast web fuzzer for endpoint discovery (`go install github.com/ffuf/ffuf/v2@latest`)
- **nmap** — Service detection on non-standard ports
- **jq** — JSON response parsing
- **httpx** — HTTP probing tool (`go install github.com/projectdiscovery/httpx/cmd/httpx@latest`)
- Serverless endpoint wordlists

## Core Workflow

### Phase 1 — API Gateway Endpoint Discovery

Identify API Gateway URLs that front serverless functions.

```bash
TARGET="target.example.com"

# AWS API Gateway URL pattern detection
# Format: {api-id}.execute-api.{region}.amazonaws.com/{stage}
# Check DNS records for CNAME to API Gateway
dig "${TARGET}" CNAME +short | grep -i "execute-api\|apigateway"
dig "${TARGET}" A +short

# Check response headers for API Gateway signatures
curl -sk -I "https://${TARGET}/" | tee gw_headers.txt
grep -iE "^(x-amzn-requestid|x-amz-apigw-id|x-amzn-trace-id|x-goog-|x-functions-key|x-azure-ref)" gw_headers.txt

# Probe for common API Gateway stage paths
STAGES=("prod" "production" "staging" "stg" "dev" "development" "test"
  "api" "v1" "v2" "v3" "latest" "default" "live")

for stage in "${STAGES[@]}"; do
  STATUS=$(curl -sk -o /dev/null -w "%{http_code}" "https://${TARGET}/${stage}/")
  [[ "$STATUS" != "403" && "$STATUS" != "404" ]] && echo "Stage found: /${stage}/ -> ${STATUS}"
done

# Check for API Gateway default domain patterns
# AWS: https://{id}.execute-api.{region}.amazonaws.com
# GCP: https://{region}-{project}.cloudfunctions.net
# Azure: https://{app}.azurewebsites.net/api/
```

### Phase 2 — Serverless Framework Detection

Identify which serverless framework and cloud provider powers the application.

```bash
# Check for serverless framework artifacts
ARTIFACTS=(
  ".serverless/serverless-state.json"
  "serverless.yml" "serverless.yaml" "serverless.json"
  ".netlify/functions/" "netlify.toml"
  "vercel.json" ".vercel/output/"
  "firebase.json" ".firebaserc"
  "amplify.yml" "amplify/backend/"
  "sam-template.yaml" "template.yaml"
  "zappa_settings.json"
  "chalice/.chalice/config.json"
  "arc.yaml" ".arc"
)

for artifact in "${ARTIFACTS[@]}"; do
  STATUS=$(curl -sk -o /dev/null -w "%{http_code}" "https://${TARGET}/${artifact}")
  [[ "$STATUS" == "200" ]] && echo "FOUND: ${artifact}"
done

# Detect provider from response characteristics
# AWS Lambda behind API Gateway
curl -sk "https://${TARGET}/nonexistent" | grep -i "missing authentication token\|forbidden\|not found"

# GCP Cloud Functions / Cloud Run
curl -sk -I "https://${TARGET}/" | grep -i "function-execution-id\|x-cloud-trace-context"

# Azure Functions
curl -sk -I "https://${TARGET}/api/" | grep -i "x-functions\|x-azure"

# Netlify Functions
curl -sk "https://${TARGET}/.netlify/functions/" -o /dev/null -w "%{http_code}\n"

# Vercel Serverless Functions
curl -sk -I "https://${TARGET}/api/" | grep -i "x-vercel\|x-nextjs"
```

### Phase 3 — Function Name Enumeration

Discover individual function names behind the API gateway.

```bash
# Build function name wordlist
FUNCTIONS=(
  "login" "logout" "register" "signup" "auth" "authenticate"
  "verify" "confirm" "reset-password" "forgot-password"
  "users" "user" "profile" "account" "settings"
  "upload" "download" "export" "import" "process"
  "webhook" "callback" "notify" "send" "email"
  "search" "query" "filter" "list" "get" "create" "update" "delete"
  "health" "healthcheck" "status" "ping" "version" "info"
  "admin" "dashboard" "metrics" "logs" "config"
  "payment" "checkout" "subscribe" "invoice"
  "graphql" "api" "proxy" "gateway"
  "image-resize" "thumbnail" "pdf-generate" "csv-export"
  "cron" "scheduler" "worker" "queue" "process-queue"
)

# Fuzz for function endpoints using ffuf
# AWS API Gateway pattern: /{stage}/{function}
echo "${FUNCTIONS[@]}" | tr ' ' '\n' > function_wordlist.txt

ffuf -u "https://${TARGET}/api/FUZZ" \
  -w function_wordlist.txt \
  -mc 200,201,204,301,302,401,405 \
  -o ffuf_functions.json \
  -t 10

# Also try nested paths
ffuf -u "https://${TARGET}/api/v1/FUZZ" \
  -w function_wordlist.txt \
  -mc 200,201,204,301,302,401,405 \
  -t 10

# For Netlify Functions
ffuf -u "https://${TARGET}/.netlify/functions/FUZZ" \
  -w function_wordlist.txt \
  -mc 200,201,204,301,302,401,405 \
  -t 10

# Azure Functions pattern
ffuf -u "https://${TARGET}/api/FUZZ" \
  -w function_wordlist.txt \
  -mc 200,201,204,301,302,401,405 \
  -t 10
```

### Phase 4 — Cold-Start Fingerprinting

Detect serverless functions by observing cold-start latency patterns.

```bash
# Cold-start detection: first request after idle period is slower
# Send a request, wait, then send another and compare timing
measure_latency() {
  local url="$1"
  local label="$2"
  TIME=$(curl -sk -o /dev/null -w "%{time_total}" "${url}")
  echo "${label}: ${TIME}s"
}

ENDPOINT="https://${TARGET}/api/health"

# Warm request (function likely already running)
measure_latency "$ENDPOINT" "Warm-1"
measure_latency "$ENDPOINT" "Warm-2"
measure_latency "$ENDPOINT" "Warm-3"

echo "Waiting 15 minutes for cold start..."
sleep 900

# Cold request (function container likely recycled)
measure_latency "$ENDPOINT" "Cold-1"
measure_latency "$ENDPOINT" "Cold-2"

# Compare: cold-start adds 1-10 seconds typically
# AWS Lambda: 1-5s cold start
# GCP Cloud Functions: 2-8s cold start
# Azure Functions: 2-10s cold start

# Rapid fire to detect concurrency scaling
for i in $(seq 1 20); do
  curl -sk -o /dev/null -w "Req${i}: %{time_total}s\n" "${ENDPOINT}" &
done
wait
# New instances spin up = sudden latency spikes for some requests
```

### Phase 5 — API Gateway Configuration Probing

Analyze the API Gateway configuration for security gaps.

```bash
# Test HTTP method support per endpoint
METHODS=("GET" "POST" "PUT" "PATCH" "DELETE" "OPTIONS" "HEAD")
DISCOVERED_ENDPOINTS=("health" "users" "login" "search")

for ep in "${DISCOVERED_ENDPOINTS[@]}"; do
  echo "=== /api/${ep} ==="
  for method in "${METHODS[@]}"; do
    STATUS=$(curl -sk -o /dev/null -w "%{http_code}" -X "${method}" "https://${TARGET}/api/${ep}")
    echo "  ${method}: ${STATUS}"
  done
done

# Check for authorization bypass patterns
# Missing auth on non-GET methods
curl -sk -X POST "https://${TARGET}/api/users" -H "Content-Type: application/json" \
  -d '{}' -w "\nStatus: %{http_code}\n"

# API key exposure in responses
curl -sk "https://${TARGET}/api/config" | grep -i "key\|secret\|token"

# AWS API Gateway specific: check for IAM auth vs API key vs Cognito
curl -sk "https://${TARGET}/api/health" \
  -H "x-api-key: test" -w "\nStatus: %{http_code}\n"

# Check for CORS misconfiguration on API Gateway
curl -sk -X OPTIONS "https://${TARGET}/api/users" \
  -H "Origin: https://evil.com" \
  -H "Access-Control-Request-Method: POST" -I
```

### Phase 6 — Authenticated Enumeration (When Credentials Available)

If cloud credentials are available (authorized testing), enumerate functions directly.

```bash
# AWS Lambda function listing
aws lambda list-functions --region us-east-1 --output json | \
  jq '.Functions[] | {name: .FunctionName, runtime: .Runtime, handler: .Handler, timeout: .Timeout}'

# AWS API Gateway REST APIs listing
aws apigateway get-rest-apis --output json | \
  jq '.items[] | {id: .id, name: .name, endpoint: .endpointConfiguration}'

# For each API, list resources and methods
API_ID="abcdef1234"
aws apigateway get-resources --rest-api-id "${API_ID}" --output json | \
  jq '.items[] | {path: .path, methods: (.resourceMethods // {} | keys)}'

# GCP Cloud Functions listing
gcloud functions list --format=json | jq '.[] | {name: .name, url: .httpsTrigger.url, runtime: .runtime}'

# GCP Cloud Run services
gcloud run services list --format=json | jq '.[] | {name: .metadata.name, url: .status.url}'

# Azure Functions listing
az functionapp list --output json | jq '.[] | {name: .name, url: .defaultHostName, state: .state}'
az functionapp function list --name "app-name" --resource-group "rg" --output json
```

### Phase 7 — Consolidation and Attack Surface Mapping

Map the complete serverless attack surface.

```bash
# Build the endpoint map
cat <<MAP > serverless_recon_report.txt
=== Serverless Endpoint Reconnaissance Report ===
Target: ${TARGET}
Date: $(date -u +%Y-%m-%dT%H:%M:%SZ)

--- Provider & Framework ---
Cloud Provider: [AWS/GCP/Azure/Netlify/Vercel]
Framework: [Serverless/SAM/Chalice/Zappa/Custom]
API Gateway Type: [REST API/HTTP API/Cloud Endpoints]

--- Discovered Endpoints ---
$(cat ffuf_functions.json 2>/dev/null | jq -r '.results[] | "\(.url) [\(.status)]"' 2>/dev/null)

--- Cold-Start Analysis ---
Average warm latency: [Xs]
Cold-start latency: [Xs]
Estimated provider: [based on cold-start timing]

--- Security Observations ---
- Authentication mechanism: [API Key/IAM/JWT/None]
- CORS configuration: [Permissive/Restrictive]
- Rate limiting: [Present/Absent]
- Error verbosity: [High/Medium/Low]

--- Recommendations for Further Testing ---
- Test each discovered endpoint for injection vulnerabilities
- Check event source mapping for indirect invocation paths
- Test function timeout abuse for denial of service
- Verify IAM role permissions are least-privilege
MAP
```

## Quick Reference

| Task | Command / Tool |
|---|---|
| Gateway detection | DNS CNAME + response header analysis |
| Framework detection | Probe for serverless config artifacts |
| Function enumeration | `ffuf` with function name wordlist |
| Cold-start detection | Latency comparison after idle period |
| Method probing | `curl -X METHOD` per endpoint |
| AWS function listing | `aws lambda list-functions` |
| GCP function listing | `gcloud functions list` |
| Azure function listing | `az functionapp function list` |

## Constraints

- Cold-start fingerprinting requires waiting periods; plan time budget accordingly
- Function enumeration through API gateways may trigger rate limiting or WAF rules
- Authenticated enumeration requires valid cloud credentials and proper scope authorization
- API Gateway configurations vary significantly between REST APIs and HTTP APIs on AWS
- Some serverless functions are invoked by non-HTTP triggers (SQS, S3 events, SNS); these are not discoverable via HTTP probing
- Concurrent request testing for cold-start analysis may be considered a load test; ensure authorization
- Function names discovered through error messages or header leaks should be validated, not assumed
- Cloud provider identification through timing alone is unreliable; use multiple signals for confirmation
