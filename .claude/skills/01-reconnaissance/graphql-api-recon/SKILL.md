---
name: graphql-api-recon
description: >
  GraphQL endpoint discovery via common paths, introspection probe, schema
  fingerprinting, operation name enumeration, and subscription endpoint discovery.
  Use when performing reconnaissance on targets that may expose GraphQL APIs.
---

# GraphQL API Reconnaissance

## Purpose

Systematically discover and enumerate GraphQL APIs exposed by a target application.
GraphQL endpoints often reveal extensive schema information through introspection,
leaking internal data models, mutation operations, and subscription channels that
traditional REST-focused reconnaissance misses entirely.

## Prerequisites

- **curl** — HTTP requests and header inspection
- **jq** — JSON response parsing
- **graphw00f** — GraphQL server fingerprinting (`pip install graphw00f`)
- **InQL** — Introspection-based scanner (`pip install inql`)
- **clairvoyance** — Schema inference when introspection is disabled (`pip install clairvoyance`)
- **websocat** — WebSocket testing for subscriptions (`cargo install websocat`)
- **Burp Suite / mitmproxy** — Traffic interception for passive discovery
- Network authorization and scope confirmation for the target

## Core Workflow

### Phase 1 — Endpoint Discovery

Probe common GraphQL endpoint paths against the target host. GraphQL APIs land on
predictable paths across most frameworks.

```bash
TARGET="https://target.example.com"
PATHS=(
  "/graphql" "/gql" "/api/graphql" "/api/gql"
  "/graphql/v1" "/graphql/v2" "/v1/graphql" "/v2/graphql"
  "/query" "/api/query" "/graphql/console"
  "/graphql/explorer" "/altair" "/playground"
  "/graphiql" "/api/graphiql" "/graphql-explorer"
  "/subscriptions" "/graphql/subscriptions"
  "/graphql/ws" "/graphql/stream"
)

for path in "${PATHS[@]}"; do
  STATUS=$(curl -sk -o /dev/null -w "%{http_code}" \
    -X POST "${TARGET}${path}" \
    -H "Content-Type: application/json" \
    -d '{"query":"{__typename}"}')
  echo "${path} -> ${STATUS}"
done
```

Also check for GET-based query support which some servers accept:

```bash
for path in "${PATHS[@]}"; do
  STATUS=$(curl -sk -o /dev/null -w "%{http_code}" \
    "${TARGET}${path}?query=%7B__typename%7D")
  echo "GET ${path} -> ${STATUS}"
done
```

### Phase 2 — Server Fingerprinting

Identify the underlying GraphQL engine. Different servers have distinct error
messages, default responses, and behaviors.

```bash
# Using graphw00f for automated fingerprinting
graphw00f -t "${TARGET}/graphql" -o json

# Manual fingerprint via error shape analysis
curl -sk -X POST "${TARGET}/graphql" \
  -H "Content-Type: application/json" \
  -d '{"query":"INVALID"}' | jq .

# Check server headers for technology hints
curl -sk -I -X POST "${TARGET}/graphql" \
  -H "Content-Type: application/json" \
  -d '{"query":"{__typename}"}' | grep -iE "server|x-powered|x-engine"
```

Known engine signatures:
| Engine | Indicator |
|---|---|
| Apollo Server | `"extensions":{"code":"GRAPHQL_PARSE_FAILED"}` |
| Hasura | `X-Hasura-*` headers |
| graphql-yoga | `"extensions":{"code":"GRAPHQL_PARSE_FAILED"}` with different stack |
| AWS AppSync | `x-amzn-requestid` header |
| Dgraph | `"extensions":{"touched_uids":...}` |
| graphql-ruby | `"errors":[{"message":"Parse error on..."}]` |

### Phase 3 — Introspection Probe

Attempt full introspection to dump the entire schema. This is the single highest
value step in GraphQL reconnaissance.

```bash
# Full introspection query
curl -sk -X POST "${TARGET}/graphql" \
  -H "Content-Type: application/json" \
  -d '{"query":"{ __schema { queryType { name } mutationType { name } subscriptionType { name } types { name kind fields { name type { name kind ofType { name kind } } } } } }"}' \
  | jq . > schema_dump.json

# Using InQL for comprehensive introspection and report generation
inql -t "${TARGET}/graphql" -o ./inql_output/

# InQL Burp Extension (for integrated testing workflow):
# 1. Install InQL from BApp Store or pip install inql
# 2. Configure target URL in InQL Scanner tab
# 3. InQL auto-generates individual queries for each operation
# 4. Use generated queries directly in Burp Repeater for testing
# 5. Export schema visualization for documentation

# Check if introspection is partially restricted
curl -sk -X POST "${TARGET}/graphql" \
  -H "Content-Type: application/json" \
  -d '{"query":"{ __schema { types { name } } }"}' | jq '.data.__schema.types[].name'
```

If introspection is disabled, note the exact error message for Phase 5.

### Phase 4 — Operation Name Enumeration

Extract query and mutation operation names from the schema or infer them through
probing techniques.

```bash
# From introspection data, list all queries
jq '.data.__schema.queryType.name as $qt |
  .data.__schema.types[] | select(.name == $qt) |
  .fields[].name' schema_dump.json

# List all mutations
jq '.data.__schema.mutationType.name as $mt |
  .data.__schema.types[] | select(.name == $mt) |
  .fields[].name' schema_dump.json

# Probe for common operation names when introspection is off
OPERATIONS=("user" "users" "me" "viewer" "currentUser" "login"
  "register" "search" "products" "orders" "admin" "config"
  "settings" "createUser" "deleteUser" "updatePassword"
  "resetPassword" "uploadFile" "sendMessage")

for op in "${OPERATIONS[@]}"; do
  RESP=$(curl -sk -X POST "${TARGET}/graphql" \
    -H "Content-Type: application/json" \
    -d "{\"query\":\"{ ${op} { id } }\"}" 2>/dev/null)
  ERROR=$(echo "$RESP" | jq -r '.errors[0].message // empty' 2>/dev/null)
  if [[ -z "$ERROR" ]] || [[ "$ERROR" != *"Cannot query"* ]]; then
    echo "POSSIBLE: ${op} -> ${ERROR:-OK}"
  fi
done
```

### Phase 5 — Schema Inference (When Introspection Is Disabled)

When introspection is blocked, use field suggestion errors and clairvoyance to
reconstruct the schema incrementally.

```bash
# Use clairvoyance for automated schema recovery when introspection is disabled
clairvoyance -o inferred_schema.json -w wordlist.txt "${TARGET}/graphql"

# Manual field suggestion exploitation
# Many engines suggest valid field names in error messages
curl -sk -X POST "${TARGET}/graphql" \
  -H "Content-Type: application/json" \
  -d '{"query":"{ usr { id } }"}' | jq -r '.errors[0].message'
# Look for: "Did you mean 'user'?" style suggestions

# Type probing via __typename
curl -sk -X POST "${TARGET}/graphql" \
  -H "Content-Type: application/json" \
  -d '{"query":"{ user(id:1) { __typename } }"}' | jq .
```

### Phase 6 — Subscription Endpoint Discovery

Locate WebSocket-based subscription endpoints for real-time data channels.

```bash
# Test WebSocket upgrade on known GraphQL paths
WS_PATHS=("/graphql" "/subscriptions" "/graphql/subscriptions"
  "/graphql/ws" "/ws" "/cable" "/socket")

for wspath in "${WS_PATHS[@]}"; do
  WS_URL="wss://target.example.com${wspath}"
  echo "Testing: ${WS_URL}"
  echo '{"type":"connection_init","payload":{}}' | \
    timeout 5 websocat -n1 "${WS_URL}" 2>/dev/null && \
    echo "  -> SUBSCRIPTION ENDPOINT FOUND"
done

# Probe subscription operations if schema is available
jq '.data.__schema.subscriptionType.name as $st |
  .data.__schema.types[] | select(.name == $st) |
  .fields[].name' schema_dump.json 2>/dev/null

# Test a subscription with websocat
echo '{"id":"1","type":"start","payload":{"query":"subscription { onMessage { id content } }"}}' | \
  websocat "wss://target.example.com/graphql"
```

### Phase 7 — Schema Visualization and Documentation

Consolidate all findings into structured output for downstream analysis.

```bash
# Generate a schema visualization with InQL
inql -t "${TARGET}/graphql" --generate-html -o ./report/

# Use graphql-voyager for interactive schema exploration
# Option 1: Online - paste introspection JSON at https://graphql-kit.com/graphql-voyager/
# Option 2: Local installation
npx graphql-voyager --introspection schema_dump.json
# Option 3: Docker
docker run -p 3000:3000 -e GRAPHQL_ENDPOINT="${TARGET}/graphql" graphql/graphql-voyager

# Export discovered operations as a JSON manifest
jq -n --argjson schema "$(cat schema_dump.json)" '{
  target: $ENV.TARGET,
  engine: "identified_engine",
  introspection_enabled: true,
  query_count: ($schema.data.__schema.queryType // {} | length),
  mutation_count: ($schema.data.__schema.mutationType // {} | length),
  subscription_count: ($schema.data.__schema.subscriptionType // {} | length),
  types: [$schema.data.__schema.types[].name]
}' > graphql_recon_summary.json
```

Record the following for each discovered endpoint:
- URL path and accepted HTTP methods (GET/POST)
- GraphQL engine type and version if detectable
- Introspection status (enabled/disabled/partially restricted)
- Count of queries, mutations, and subscriptions
- Sensitive operations identified (auth, admin, file upload)
- Subscription transport protocol (WS, SSE, long-polling)

## Quick Reference

| Task | Command / Tool |
|---|---|
| Path brute-force | `curl` loop over common GraphQL paths |
| Engine fingerprint | `graphw00f -t URL` |
| Full introspection | `inql -t URL -o output/` |
| InQL Burp extension | Install from BApp Store, auto-generates queries |
| Schema inference | `clairvoyance -o schema.json -w wordlist.txt URL` |
| Schema visualization | `graphql-voyager` or `npx graphql-voyager --introspection file.json` |
| Field suggestion | Manual curl with typo'd field names |
| Subscription test | `websocat wss://target/graphql` |
| Operation listing | `jq` extraction from introspection JSON |
| HTML report | `inql --generate-html` |

## Recommended Tools

| Tool | Purpose | Install |
|------|---------|---------|
| **graphw00f** | GraphQL engine fingerprinting | `pip3 install graphw00f` |
| **GraphQLmap** | GraphQL pentesting | `git clone https://github.com/swisskyrepo/GraphQLmap` |

> See `/skills/00-tools-reference/SKILL.md` for full tool documentation.

## Constraints

- Only test targets within your authorized scope
- Introspection queries can be logged and trigger alerts; use sparingly in stealth engagements
- Rate limit your endpoint probing to avoid triggering WAF blocks
- Some GraphQL engines treat introspection as a privileged operation; attempt both
  authenticated and unauthenticated requests
- WebSocket subscription probes may hold connections open; always use timeouts
- Schema dumps can be very large for complex APIs; pipe through jq filters to extract
  relevant sections
- Never exfiltrate or store PII discovered through introspection without explicit authorization
- Document the GraphQL engine version when possible, as vulnerability applicability depends on it
