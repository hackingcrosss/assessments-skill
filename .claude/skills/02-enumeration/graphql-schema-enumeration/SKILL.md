---
name: graphql-schema-enumeration
description: >
  Enumerate GraphQL schemas through introspection queries, discover types, queries, mutations,
  and subscriptions, and perform field-level enumeration when introspection is disabled.
  Use when enumerating GraphQL schemas or discovering hidden queries and mutations.
---

# GraphQL Schema Enumeration

## Purpose

Fully map a GraphQL API's schema to discover all available types, queries, mutations,
subscriptions, and their arguments. GraphQL's self-documenting nature through introspection
provides a complete API blueprint when enabled. When introspection is disabled, field-level
brute-forcing and error message analysis can still reveal the schema incrementally. Complete
schema knowledge enables targeted testing for authorization flaws, injection vulnerabilities,
excessive data exposure, and business logic issues.

## Prerequisites

- GraphQL endpoint URL identified (typically /graphql, /gql, /api/graphql, /v1/graphql)
- Tools installed: InQL (Burp extension), graphql-voyager, Clairvoyance, BatchQL
- CLI tools: curl, jq for JSON processing
- Python3 with graphql-core or gql library
- Valid authentication tokens if the endpoint requires authentication
- Proxy configured (Burp Suite) for request interception

## Core Workflow

### Phase 1: GraphQL Endpoint Discovery

1. Test common GraphQL endpoint paths:
   ```
   for path in graphql gql api/graphql api/gql v1/graphql v2/graphql \
     graphql/v1 graphql/console graphiql playground \
     explorer altair api graphql-explorer; do
     code=$(curl -s -o /dev/null -w "%{http_code}" \
       -X POST "https://target.com/${path}" \
       -H "Content-Type: application/json" \
       -d '{"query":"{__typename}"}')
     if [ "$code" != "404" ] && [ "$code" != "405" ]; then
       echo "[*] /${path} -> $code"
     fi
   done
   ```
2. Check for GraphQL IDE interfaces:
   ```
   # GraphiQL
   curl -s "https://target.com/graphiql" -o /dev/null -w "%{http_code}\n"

   # GraphQL Playground
   curl -s "https://target.com/playground" -o /dev/null -w "%{http_code}\n"

   # Apollo Explorer
   curl -s "https://target.com/explorer" -o /dev/null -w "%{http_code}\n"

   # Altair
   curl -s "https://target.com/altair" -o /dev/null -w "%{http_code}\n"
   ```
3. Verify GraphQL with a basic query:
   ```
   curl -s -X POST https://target.com/graphql \
     -H "Content-Type: application/json" \
     -d '{"query":"{__typename}"}' | jq .
   ```
4. Test both GET and POST methods:
   ```
   # POST with JSON body (most common)
   curl -s -X POST https://target.com/graphql \
     -H "Content-Type: application/json" \
     -d '{"query":"{__typename}"}'

   # GET with query parameter
   curl -s "https://target.com/graphql?query=%7B__typename%7D"

   # POST with form-encoded body
   curl -s -X POST https://target.com/graphql \
     -H "Content-Type: application/x-www-form-urlencoded" \
     -d 'query={__typename}'
   ```

### Phase 2: Full Introspection Query

1. Execute the full introspection query:
   ```
   curl -s -X POST https://target.com/graphql \
     -H "Content-Type: application/json" \
     -d '{"query":"query IntrospectionQuery{__schema{queryType{name}mutationType{name}subscriptionType{name}types{...FullType}directives{name description locations args{...InputValue}}}}fragment FullType on __Type{kind name description fields(includeDeprecated:true){name description args{...InputValue}type{...TypeRef}isDeprecated deprecationReason}inputFields{...InputValue}interfaces{...TypeRef}enumValues(includeDeprecated:true){name description isDeprecated deprecationReason}possibleTypes{...TypeRef}}fragment InputValue on __InputValue{name description type{...TypeRef}defaultValue}fragment TypeRef on __Type{kind name ofType{kind name ofType{kind name ofType{kind name ofType{kind name ofType{kind name ofType{kind name}}}}}}}"}'  \
     | jq . > introspection-result.json
   ```
2. If the full query fails, try a simplified version:
   ```
   curl -s -X POST https://target.com/graphql \
     -H "Content-Type: application/json" \
     -d '{"query":"{__schema{types{name kind description fields{name type{name kind}}}}}"}'  \
     | jq . > schema-types.json
   ```
3. Extract query types:
   ```
   curl -s -X POST https://target.com/graphql \
     -H "Content-Type: application/json" \
     -d '{"query":"{__schema{queryType{fields{name description args{name type{name kind}}}}}}"}'  \
     | jq . > queries.json
   ```
4. Extract mutation types:
   ```
   curl -s -X POST https://target.com/graphql \
     -H "Content-Type: application/json" \
     -d '{"query":"{__schema{mutationType{fields{name description args{name type{name kind}}}}}}"}'  \
     | jq . > mutations.json
   ```
5. Extract subscription types:
   ```
   curl -s -X POST https://target.com/graphql \
     -H "Content-Type: application/json" \
     -d '{"query":"{__schema{subscriptionType{fields{name description args{name type{name kind}}}}}}"}'  \
     | jq . > subscriptions.json
   ```

### Phase 3: Schema Parsing and Analysis

1. List all custom types (excluding built-in):
   ```
   cat introspection-result.json | jq -r '.data.__schema.types[] | select(.name | startswith("__") | not) | select(.kind != "SCALAR") | "\(.kind): \(.name)"' | sort
   ```
2. List all queries with arguments:
   ```
   cat introspection-result.json | jq -r '.data.__schema.queryType.name as $qt | .data.__schema.types[] | select(.name == $qt) | .fields[] | "\(.name)(\(.args | map("\(.name): \(.type.name // .type.ofType.name)") | join(", ")))"'
   ```
3. List all mutations with arguments:
   ```
   cat introspection-result.json | jq -r '.data.__schema.mutationType.name as $mt | .data.__schema.types[] | select(.name == $mt) | .fields[] | "\(.name)(\(.args | map("\(.name): \(.type.name // .type.ofType.name)") | join(", ")))"'
   ```
4. Identify sensitive types and fields:
   ```
   # Search for authentication/authorization related
   cat introspection-result.json | jq -r '.. | .name? // empty' | \
     grep -iE 'password|token|secret|key|admin|role|permission|auth|credential|private|internal|debug'
   ```
5. Identify input types for mutations:
   ```
   cat introspection-result.json | jq '.data.__schema.types[] | select(.kind == "INPUT_OBJECT") | {name: .name, fields: [.inputFields[].name]}'
   ```

### Phase 4: InQL Burp Extension Analysis

1. Install InQL from BApp Store in Burp Suite (`pip install inql` for CLI).
2. Configure InQL with the GraphQL endpoint URL.
3. Run InQL Scanner:
   - Automatically performs introspection
   - Generates individual queries for each operation
   - Creates a visual schema representation
4. Review InQL output:
   - Check the "Queries" tab for all available queries
   - Check the "Mutations" tab for all available mutations
   - Review "Types" for data structure analysis
5. Use InQL-generated queries as templates for testing:
   - Each query is pre-built with all available arguments
   - Modify field selections to test for excessive data exposure
   - Modify arguments to test for authorization bypasses
6. CLI-based InQL usage:
   ```
   # Run InQL from command line
   inql -t https://target.com/graphql -o ./inql_output/

   # Generate HTML documentation
   inql -t https://target.com/graphql --generate-html -o ./inql_report/
   ```

### Phase 4b: graphql-cop Security Checks

Use graphql-cop to detect common GraphQL security misconfigurations.

```
# Run graphql-cop against target
graphql-cop -t https://target.com/graphql

# graphql-cop checks include:
# - Introspection enabled
# - Field suggestions enabled
# - Query batching allowed
# - Alias-based DoS possible
# - Circular query depth
# - Debug mode enabled
```

### Phase 5: Schema Visualization

1. Use graphql-voyager for visual schema exploration:
   ```
   # Save introspection result and load into voyager
   # Open https://graphql-kit.com/graphql-voyager/
   # Paste the introspection result JSON
   # Or use local installation:
   npx graphql-voyager --introspection introspection-result.json
   ```
2. Generate a schema SDL file:
   ```python
   import json
   from graphql import build_client_schema, print_schema

   with open("introspection-result.json") as f:
       result = json.load(f)

   schema = build_client_schema(result["data"])
   sdl = print_schema(schema)

   with open("schema.graphql", "w") as f:
       f.write(sdl)

   print(sdl)
   ```
3. Analyze the schema for:
   - Deeply nested types that could cause DoS via nested queries
   - Circular references between types
   - Types with many fields (excessive data exposure risk)
   - Mutations that modify sensitive data without apparent authorization

### Phase 6: Enumeration When Introspection Is Disabled

1. Confirm introspection is disabled:
   ```
   curl -s -X POST https://target.com/graphql \
     -H "Content-Type: application/json" \
     -d '{"query":"{__schema{types{name}}}"}' | jq .

   # Typical response when disabled:
   # {"errors":[{"message":"Introspection is not allowed"}]}
   ```
2. Use Clairvoyance for schema recovery via field-name brute-forcing:
   ```
   clairvoyance -o clairvoyance-schema.json \
     -w /usr/share/seclists/Discovery/Web-Content/graphql-field-names.txt \
     https://target.com/graphql

   # Clairvoyance with authentication header
   clairvoyance -o clairvoyance-schema.json \
     -w /usr/share/seclists/Discovery/Web-Content/graphql-field-names.txt \
     -H "Authorization: Bearer <token>" \
     https://target.com/graphql
   ```
3. Manual field suggestion exploitation:
   ```
   # Some GraphQL implementations suggest valid field names in error messages
   curl -s -X POST https://target.com/graphql \
     -H "Content-Type: application/json" \
     -d '{"query":"{__typ}"}' | jq .
   # Response: "Did you mean '__type' or '__typename'?"

   # Systematically test partial field names
   for prefix in use pro ord inv tra set con adm; do
     resp=$(curl -s -X POST https://target.com/graphql \
       -H "Content-Type: application/json" \
       -d "{\"query\":\"{${prefix}}\"}")
     suggestions=$(echo "$resp" | grep -oP '"Did you mean[^"]*"')
     if [ -n "$suggestions" ]; then
       echo "[*] Prefix '${prefix}': $suggestions"
     fi
   done
   ```
4. Extract field names from JavaScript source code:
   ```
   # Search for GraphQL query strings in JS files
   grep -oP 'query\s*[\({][^}]*[\)}]' ./js-files/*.js
   grep -oP 'mutation\s*[\({][^}]*[\)}]' ./js-files/*.js
   grep -oP 'gql`[^`]*`' ./js-files/*.js
   ```
5. Build schema incrementally from discovered fields:
   ```
   # Test discovered type fields one by one
   curl -s -X POST https://target.com/graphql \
     -H "Content-Type: application/json" \
     -d '{"query":"{users{id name email role}}"}' | jq .

   # If "role" is rejected, try alternatives
   curl -s -X POST https://target.com/graphql \
     -H "Content-Type: application/json" \
     -d '{"query":"{users{id name email permissions}}"}' | jq .
   ```

### Phase 7: Advanced Enumeration Techniques

1. Test for query batching:
   ```
   curl -s -X POST https://target.com/graphql \
     -H "Content-Type: application/json" \
     -d '[{"query":"{user(id:1){name}}"},{"query":"{user(id:2){name}}"},{"query":"{user(id:3){name}}"}]' \
     | jq .
   ```
2. Test for query aliases for rate limit bypass:
   ```
   curl -s -X POST https://target.com/graphql \
     -H "Content-Type: application/json" \
     -d '{"query":"{u1:user(id:1){name} u2:user(id:2){name} u3:user(id:3){name}}"}' \
     | jq .
   ```
3. Test for schema stitching or federation indicators:
   ```
   # Check for _service field (Apollo Federation)
   curl -s -X POST https://target.com/graphql \
     -H "Content-Type: application/json" \
     -d '{"query":"{_service{sdl}}"}' | jq .

   # Check for _entities field (Apollo Federation)
   curl -s -X POST https://target.com/graphql \
     -H "Content-Type: application/json" \
     -d '{"query":"{__schema{types{name fields{name}}}}"}' | \
     jq '.data.__schema.types[] | select(.name == "Query") | .fields[] | select(.name | startswith("_"))'
   ```
4. Test for persisted queries:
   ```
   # Apollo Automatic Persisted Queries (APQ)
   curl -s -X GET "https://target.com/graphql?extensions=%7B%22persistedQuery%22%3A%7B%22version%22%3A1%2C%22sha256Hash%22%3A%22ecf4edb46db40b5132295c0291d62fb65d6759a9eedfa4d5d612dd5ec54a6b38%22%7D%7D"
   ```
5. Test depth and complexity limits:
   ```
   # Nested query to test depth limits
   curl -s -X POST https://target.com/graphql \
     -H "Content-Type: application/json" \
     -d '{"query":"{users{posts{comments{author{posts{comments{author{name}}}}}}}}"}' | jq .
   ```

## Quick Reference

| Task                        | Tool/Command                                       |
|-----------------------------|---------------------------------------------------|
| Full introspection          | `curl -X POST -d '{"query":"{__schema{...}}"}'`  |
| List types                  | `jq '.data.__schema.types[].name'`                |
| List queries                | `jq '.data.__schema.queryType'`                   |
| List mutations              | `jq '.data.__schema.mutationType'`                |
| Visual schema               | graphql-voyager                                    |
| Burp automation             | InQL extension (BApp Store or `pip install inql`)  |
| Security checks             | `graphql-cop -t URL`                               |
| Blind enumeration           | `clairvoyance -o schema.json -w wordlist.txt URL`  |
| SDL generation              | Python graphql-core `print_schema()`               |
| Batch testing               | JSON array of query objects                        |
| Federation detection        | `{_service{sdl}}` query                            |

## Constraints

- Introspection may be disabled in production; always test and have a fallback strategy
- Full introspection queries generate large responses; save to file for analysis
- Some implementations restrict introspection to authenticated users; test with and without auth
- Query depth and complexity limits may prevent deeply nested enumeration queries
- Rate limiting may apply to GraphQL requests; use batching and aliases strategically
- Persisted query hashes cannot be easily brute-forced; focus on discovering them in JS
- Schema stitching/federation may mean different subgraphs have different access controls
- Document all discovered queries, mutations, and subscriptions with their arguments
- Correlate schema findings with authorization testing in subsequent phases
- GraphQL error messages vary by implementation; some are very verbose, others minimal
