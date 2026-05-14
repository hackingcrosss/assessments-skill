---
name: api-documentation-discovery
description: >
  Swagger/OpenAPI discovery (/swagger.json, /api-docs, /openapi.json), GraphQL playground/voyager,
  WSDL/WADL finding, Postman collection discovery, API versioning enumeration.
  Use when discovering API documentation, Swagger endpoints, or GraphQL schemas.
---

# API Documentation Discovery

## Purpose

Exposed API documentation provides a complete map of an application's attack surface, including
endpoints, parameters, authentication requirements, and data models. Swagger/OpenAPI specifications,
GraphQL introspection schemas, WSDL files, and Postman collections are frequently left accessible
in production environments. Discovering these documents dramatically accelerates vulnerability
assessment by revealing every endpoint and parameter without manual discovery. This skill covers
systematic enumeration of API documentation across common frameworks and formats.

## Prerequisites

- **curl**: Pre-installed on most systems
- **ffuf**: `go install github.com/ffuf/ffuf/v2@latest`
- **gobuster**: `go install github.com/OJ/gobuster/v3@latest`
- **jq**: `sudo apt install jq`
- **Python 3**: For JSON/YAML processing
- **graphw00f**: `pip install graphw00f` or git clone
- **InQL** (Burp extension): For GraphQL analysis
- **Postman**: For importing discovered collections
- **Kiterunner**: `git clone https://github.com/assetnote/kiterunner.git`
- **Wordlists**: API-specific path wordlists

## Core Workflow

### Phase 1: Swagger/OpenAPI Discovery

Enumerate common paths where Swagger and OpenAPI documentation is exposed.

```bash
# Common Swagger/OpenAPI paths
for path in \
  /swagger.json /swagger/v1/swagger.json /swagger/v2/swagger.json \
  /api-docs /api-docs.json /api-docs/swagger.json \
  /openapi.json /openapi.yaml /openapi/v1/swagger.json \
  /swagger-ui.html /swagger-ui/ /swagger-ui/index.html \
  /api/swagger.json /api/swagger-ui.html /api/api-docs \
  /v1/swagger.json /v2/swagger.json /v3/swagger.json \
  /api/v1/swagger.json /api/v2/swagger.json /api/v3/swagger.json \
  /swagger-resources /swagger-resources/configuration/ui \
  /swagger-resources/configuration/security \
  /docs /docs/api /api/docs /api/documentation \
  /doc /doc.json /documentation /api.json /api.yaml \
  /api/index.html /api/v1/api-docs /api/v2/api-docs \
  /rest/api-docs /rest/swagger.json /rest/openapi.json \
  /actuator/swagger-ui.html \
  /webjars/swagger-ui/index.html \
  /swagger/index.html /swagger/docs/v1 /swagger/docs/v2; do
  status=$(curl -s -o /dev/null -w "%{http_code}" "https://<target-domain>$path" 2>/dev/null)
  if [ "$status" = "200" ] || [ "$status" = "301" ] || [ "$status" = "302" ]; then
    echo "FOUND ($status): https://<target-domain>$path"
  fi
done

# Download discovered Swagger spec
curl -s "https://<target-domain>/swagger.json" | python3 -m json.tool > swagger-spec.json

# Extract all endpoints from OpenAPI spec
cat swagger-spec.json | jq -r '.paths | keys[]' | sort

# Extract endpoints with methods
cat swagger-spec.json | jq -r '.paths | to_entries[] | .key as $path | .value | to_entries[] | "\(.key | ascii_upcase) \($path)"' | sort

# Extract all parameter names
cat swagger-spec.json | jq -r '.. | .parameters? // empty | .[] | .name' 2>/dev/null | sort -u

# Extract data models/schemas
cat swagger-spec.json | jq -r '.definitions // .components.schemas | keys[]' 2>/dev/null | sort

# Extract authentication requirements
cat swagger-spec.json | jq '.securityDefinitions // .components.securitySchemes' 2>/dev/null

# Extract server/base URL information
cat swagger-spec.json | jq '.servers // .host // .basePath' 2>/dev/null

# Kiterunner API path discovery
kr scan https://<target-domain> -w /path/to/kiterunner/routes-large.kite -x 10

# Kiterunner with specific wordlist
kr brute https://<target-domain> -w /usr/share/wordlists/api-wordlist.txt
```

### Phase 2: GraphQL Schema Discovery

Discover and enumerate GraphQL APIs including introspection queries.

```bash
# Common GraphQL endpoint paths
for path in /graphql /graphiql /graphql/console /graphql.php \
  /graphql/playground /playground /api/graphql /query \
  /v1/graphql /v2/graphql /graphql/v1 /graphql/v2 \
  /gql /api/gql /graphql-explorer /altair; do
  status=$(curl -s -o /dev/null -w "%{http_code}" "https://<target-domain>$path" 2>/dev/null)
  if [ "$status" = "200" ] || [ "$status" = "400" ]; then
    echo "FOUND ($status): https://<target-domain>$path"
  fi
done

# GraphQL introspection query
curl -s -X POST "https://<target-domain>/graphql" \
  -H "Content-Type: application/json" \
  -d '{"query":"{ __schema { types { name fields { name type { name kind ofType { name } } } } } }"}' | \
  python3 -m json.tool > graphql-schema.json

# Full introspection query
curl -s -X POST "https://<target-domain>/graphql" \
  -H "Content-Type: application/json" \
  -d '{"query":"{ __schema { queryType { name } mutationType { name } subscriptionType { name } types { ...FullType } directives { name description locations args { ...InputValue } } } } fragment FullType on __Type { kind name description fields(includeDeprecated: true) { name description args { ...InputValue } type { ...TypeRef } isDeprecated deprecationReason } inputFields { ...InputValue } interfaces { ...TypeRef } enumValues(includeDeprecated: true) { name description isDeprecated deprecationReason } possibleTypes { ...TypeRef } } fragment InputValue on __InputValue { name description type { ...TypeRef } defaultValue } fragment TypeRef on __Type { kind name ofType { kind name ofType { kind name ofType { kind name ofType { kind name ofType { kind name ofType { kind name ofType { kind name } } } } } } } }"}' | \
  python3 -m json.tool > graphql-full-introspection.json

# Extract type names
cat graphql-schema.json | jq -r '.data.__schema.types[] | select(.name | startswith("__") | not) | .name'

# Extract queries
cat graphql-full-introspection.json | jq -r '.data.__schema.queryType.name as $qt | .data.__schema.types[] | select(.name == $qt) | .fields[] | .name'

# Extract mutations
cat graphql-full-introspection.json | jq -r '.data.__schema.mutationType.name as $mt | .data.__schema.types[] | select(.name == $mt) | .fields[] | .name'

# GraphQL fingerprinting with graphw00f
python3 graphw00f.py -t "https://<target-domain>/graphql"

# Test for introspection disabled
curl -s -X POST "https://<target-domain>/graphql" \
  -H "Content-Type: application/json" \
  -d '{"query":"{__schema{types{name}}}"}' | grep -i "introspection"

# GraphQL via GET method
curl -s "https://<target-domain>/graphql?query={__schema{types{name}}}"

# Test GraphQL suggestions (even without introspection)
curl -s -X POST "https://<target-domain>/graphql" \
  -H "Content-Type: application/json" \
  -d '{"query":"{ __typ }"}' | grep -i "suggest"
```

### Phase 3: WSDL and SOAP Service Discovery

Find Web Service Description Language files for SOAP services.

```bash
# Common WSDL paths
for path in /?wsdl /service?wsdl /services?wsdl /ws?wsdl \
  /api?wsdl /soap?wsdl /webservice?wsdl \
  /wsdl /service.wsdl /service.asmx?wsdl \
  /WebService.asmx?wsdl /ws/service?wsdl \
  /services/service?wsdl /axis/services \
  /axis2/services /cxf/services; do
  status=$(curl -s -o /dev/null -w "%{http_code}" "https://<target-domain>$path" 2>/dev/null)
  if [ "$status" = "200" ]; then
    echo "FOUND: https://<target-domain>$path"
  fi
done

# Download and parse WSDL
curl -s "https://<target-domain>/service?wsdl" -o service.wsdl

# Extract operations from WSDL
grep -oP 'name="\K[^"]+' service.wsdl | sort -u

# Extract endpoints from WSDL
grep -oP 'location="\K[^"]+' service.wsdl | sort -u

# WADL discovery (REST-equivalent of WSDL)
for path in /application.wadl /api/application.wadl /rest/application.wadl; do
  status=$(curl -s -o /dev/null -w "%{http_code}" "https://<target-domain>$path" 2>/dev/null)
  if [ "$status" = "200" ]; then
    echo "FOUND: https://<target-domain>$path"
  fi
done

# Extract resources from WADL
curl -s "https://<target-domain>/application.wadl" | grep -oP 'path="\K[^"]+' | sort -u
```

### Phase 4: Postman Collection and Environment Discovery

Discover exposed Postman documentation and collections.

```bash
# Common Postman documentation paths
for path in /docs /api/docs /documentation /api/documentation \
  /_api /api.html /api/index.html; do
  status=$(curl -s -o /dev/null -w "%{http_code}" "https://<target-domain>$path" 2>/dev/null)
  if [ "$status" = "200" ]; then
    echo "FOUND: https://<target-domain>$path"
  fi
done

# Search for exposed Postman collections on GitHub
# GitHub search: "postman_collection" "<target-domain>"
# GitHub search: "postman_environment" "<target-domain>"

# Search Postman public workspace
# https://www.postman.com/explore/collections?q=<target-name>

# Search for collection URLs in JavaScript files
grep -rn "getpostman.com\|postman.co\|postman_collection" js-downloads/ 2>/dev/null

# Download Postman collection if found
curl -s "https://<target-domain>/api/collection.json" | python3 -m json.tool > postman-collection.json

# Extract endpoints from Postman collection
cat postman-collection.json | jq -r '.. | .request?.url? // empty | if type == "object" then .raw else . end' 2>/dev/null | sort -u

# Extract from Postman v2.1 format
cat postman-collection.json | jq -r '.. | .request? // empty | "\(.method) \(.url.raw // .url)"' 2>/dev/null | sort -u

# Check for Postman environment files (may contain secrets)
grep -rn "postman_environment\|pm.environment" js-downloads/ 2>/dev/null
```

### Phase 5: API Versioning Enumeration

Discover multiple API versions that may have different security postures.

```bash
# URL path versioning
for version in v1 v2 v3 v4 v5 v0 v1.0 v1.1 v2.0 v2.1 v3.0; do
  for base in /api /"" /rest /service; do
    path="${base}/${version}/"
    status=$(curl -s -o /dev/null -w "%{http_code}" "https://<target-domain>$path" 2>/dev/null)
    if [ "$status" != "404" ] && [ "$status" != "000" ]; then
      echo "FOUND ($status): https://<target-domain>$path"
    fi
  done
done

# Header-based versioning
for version in 1 2 3 4 5; do
  echo "--- Version: $version ---"
  curl -sI -H "Accept-Version: $version" "https://<target-domain>/api/" | head -5
  curl -sI -H "X-API-Version: $version" "https://<target-domain>/api/" | head -5
  curl -sI -H "Api-Version: $version" "https://<target-domain>/api/" | head -5
done

# Accept header versioning
for version in 1 2 3; do
  echo "--- v$version ---"
  curl -sI -H "Accept: application/vnd.<target>.v$version+json" "https://<target-domain>/api/" | head -5
done

# Check Swagger docs for each version
for version in v1 v2 v3; do
  for doc in /swagger.json /api-docs /openapi.json; do
    url="https://<target-domain>/api/$version$doc"
    status=$(curl -s -o /dev/null -w "%{http_code}" "$url" 2>/dev/null)
    if [ "$status" = "200" ]; then
      echo "FOUND: $url"
    fi
  done
done

# Compare responses between versions
curl -s "https://<target-domain>/api/v1/users" -H "Authorization: Bearer <token>" | python3 -m json.tool > v1-users.json
curl -s "https://<target-domain>/api/v2/users" -H "Authorization: Bearer <token>" | python3 -m json.tool > v2-users.json
diff v1-users.json v2-users.json
```

### Phase 6: Additional API Documentation Sources

Discover API docs through alternative channels.

```bash
# Check for Redoc documentation
for path in /redoc /api/redoc /docs/redoc /redoc.html /api-reference; do
  status=$(curl -s -o /dev/null -w "%{http_code}" "https://<target-domain>$path" 2>/dev/null)
  if [ "$status" = "200" ]; then
    echo "FOUND: https://<target-domain>$path"
  fi
done

# Spring Boot Actuator endpoints (often expose API info)
for path in /actuator /actuator/mappings /actuator/env /actuator/health \
  /actuator/info /actuator/beans /actuator/configprops \
  /manage /manage/mappings /manage/env; do
  status=$(curl -s -o /dev/null -w "%{http_code}" "https://<target-domain>$path" 2>/dev/null)
  if [ "$status" = "200" ]; then
    echo "FOUND: https://<target-domain>$path"
  fi
done

# Extract route mappings from Spring Actuator
curl -s "https://<target-domain>/actuator/mappings" | jq '.contexts.application.mappings.dispatcherServlets.dispatcherServlet[] | .predicate' 2>/dev/null

# Django REST framework browsable API
curl -s -H "Accept: text/html" "https://<target-domain>/api/" | grep -i "django rest framework"

# Express.js / Laravel / ASP.NET route listings
curl -s "https://<target-domain>/_debug/routes" 2>/dev/null
curl -s "https://<target-domain>/api/documentation" 2>/dev/null
curl -s "https://<target-domain>/api/help" 2>/dev/null
```

### Phase 7: Analysis and Reporting

```bash
# Generate API documentation discovery report
echo "=== API Documentation Discovery Report ===" > api-doc-report.txt
echo "Target: <target-domain>" >> api-doc-report.txt
echo "Date: $(date)" >> api-doc-report.txt
echo "" >> api-doc-report.txt
echo "--- API Endpoints (from Swagger) ---" >> api-doc-report.txt
cat swagger-spec.json 2>/dev/null | jq -r '.paths | to_entries[] | .key as $p | .value | to_entries[] | "\(.key | ascii_upcase) \($p)"' >> api-doc-report.txt 2>/dev/null
echo "" >> api-doc-report.txt
echo "--- Authentication Requirements ---" >> api-doc-report.txt
cat swagger-spec.json 2>/dev/null | jq '.securityDefinitions // .components.securitySchemes' >> api-doc-report.txt 2>/dev/null
```

## Quick Reference

| Task | Command |
|------|---------|
| Swagger discovery | Enumerate common `/swagger.json`, `/api-docs` paths |
| OpenAPI spec parse | `jq '.paths \| keys[]' swagger.json` |
| GraphQL introspection | POST `{"query":"{__schema{types{name}}}"}` |
| GraphQL fingerprint | `python3 graphw00f.py -t <url>` |
| WSDL discovery | Check `/?wsdl`, `/service?wsdl` paths |
| API version enum | Check `/api/v1/`, `/api/v2/`, `/api/v3/` |
| Spring Actuator | Check `/actuator/mappings` |
| Kiterunner scan | `kr scan <url> -w routes-large.kite` |
| Postman collection | Search GitHub/Postman public workspaces |
| Extract API params | `jq '.. \| .parameters? // empty \| .[] \| .name'` |

## Constraints

- **Authentication required**: Some API documentation requires authentication to access
- **Introspection disabled**: GraphQL introspection may be disabled in production; use suggestion-based enumeration
- **Documentation accuracy**: Auto-generated docs may not match actual implementation; test every endpoint
- **Version deprecation**: Older API versions may have known vulnerabilities but could be disabled
- **Rate limiting**: API documentation endpoints may be rate-limited; test slowly
- **False positives**: Generic 200 responses on documentation paths may not contain actual API docs
- **Internal APIs**: Documented internal APIs may not be accessible externally
- **Partial documentation**: Some endpoints may be intentionally excluded from documentation
- **Framework updates**: Documentation paths vary between framework versions; test multiple patterns
- **Legal scope**: Only test APIs documented in the scope agreement; discovered APIs may be out of scope
