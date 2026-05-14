---
name: web-application-architecture-reference
description: >
  Common web architectures and attack surfaces: monolith, microservices,
  serverless, JAMstack, SSR/CSR/SSG, API gateway patterns, service mesh,
  CDN edge computing. Use when understanding web application architecture
  to identify attack surfaces.
---

# Web Application Architecture Reference

## Purpose

Provide a reference for common web application architectures and their
associated attack surfaces. Understanding the architecture of a target
application is essential for identifying where vulnerabilities are most
likely to exist and how to structure a security assessment. This skill
maps architecture patterns to specific testing strategies and tools.

## Prerequisites

- Familiarity with HTTP, DNS, and web protocols
- Understanding of client-server architecture concepts
- Access to the target application for analysis
- Browser developer tools and a web proxy
- nmap, httpx, and reconnaissance tools
- Written authorization for the target application

## Core Workflow

### Phase 1 — Architecture Fingerprinting

Identify the target application's architecture pattern through reconnaissance.

```bash
# Analyze response headers for technology clues
curl -sI https://target.example/ | grep -iE \
  "server|x-powered-by|x-aspnet|x-generator|via|x-cache|x-cdn|cf-ray"

# Check for API gateway or reverse proxy signatures
curl -sI https://target.example/api/ | grep -iE \
  "x-amzn-requestid|x-kong|x-envoy|x-request-id|x-correlation-id"

# Identify CDN/Edge providers
curl -sI https://target.example/ | grep -iE \
  "cf-ray|x-fastly|x-akamai|x-vercel|x-netlify|x-served-by|x-cache"

# Check for serverless indicators
curl -sI https://target.example/api/ | grep -iE \
  "x-amzn-trace-id|x-amz-apigw|x-azure-ref|x-goog-|function-execution-id"

# Detect SPA frameworks via JavaScript bundles
curl -s https://target.example/ | grep -oP 'src="[^"]*\.(js|chunk\.js)"' | head -20
# React: react, chunk, bundle
# Angular: main.js, polyfills.js, runtime.js
# Vue: app.js, chunk-vendors.js

# Check for SSR vs CSR
# SSR: Full HTML content in initial response
# CSR: Minimal HTML with JavaScript bundles
curl -s https://target.example/ | wc -l  # SSR: many lines, CSR: few lines
curl -s https://target.example/ | grep -c '<div id="root">'  # React CSR indicator
curl -s https://target.example/ | grep -c '<div id="app">'   # Vue CSR indicator

# Detect microservices via different server headers on different paths
for path in / /api /auth /users /orders /payments /admin; do
  SERVER=$(curl -sI "https://target.example$path" 2>/dev/null | grep -i "^server:" | head -1)
  echo "$path: $SERVER"
done

# Check for WebSocket endpoints (real-time microservices)
curl -sI -H "Upgrade: websocket" -H "Connection: Upgrade" \
  https://target.example/ws 2>/dev/null | head -5
```

### Phase 2 — Monolithic Application Attack Surfaces

Traditional monolithic web applications (single codebase, single deployment).

```
Architecture:
  Client Browser → Load Balancer → Web Server (App + DB access)
                                  └── Database Server

Common Technologies:
  - PHP/Laravel, Ruby on Rails, Django, Spring Boot, ASP.NET MVC
  - Apache/Nginx as web server
  - MySQL/PostgreSQL/MSSQL database

Attack Surface Areas:
  1. Single entry point — all routes through one application
  2. Server-side rendering — template injection (SSTI)
  3. Database interaction — SQL injection across all queries
  4. Session management — server-side sessions
  5. File system access — local file inclusion, file uploads
  6. Shared memory space — one vulnerability can compromise everything
  7. Admin interfaces — often same deployment as user-facing app

Testing Strategy:
  - Focus on input validation across all endpoints
  - Test for SQL injection in every parameter
  - Check for SSTI in user-controlled content
  - Test file upload and local file inclusion
  - Look for admin panel at /admin, /administrator, /wp-admin
  - Test session management centrally
  - Check for insecure direct object references
```

```bash
# Monolith-specific reconnaissance
# Check for common frameworks
curl -s https://target.example/ | grep -iE "rails|laravel|django|spring|aspnet"
curl -sI https://target.example/ | grep -iE "x-powered-by|x-runtime"

# Test for common monolith admin paths
for path in /admin /administrator /wp-admin /phpmyadmin /cpanel \
  /manager /console /dashboard/admin; do
  CODE=$(curl -s -o /dev/null -w "%{http_code}" https://target.example$path)
  [ "$CODE" != "404" ] && echo "$CODE $path"
done
```

### Phase 3 — Microservices Attack Surfaces

Applications decomposed into independently deployable services.

```
Architecture:
  Client → API Gateway → Service A (Auth)
                       → Service B (Users)
                       → Service C (Orders)
                       → Service D (Payments)
           Each service → Own Database
           Service-to-service communication via REST/gRPC/message queue

Common Technologies:
  - Node.js, Go, Java, Python microservices
  - API Gateway: Kong, AWS API Gateway, Nginx, Envoy
  - Service mesh: Istio, Linkerd
  - Message queues: RabbitMQ, Kafka, SQS

Attack Surface Areas:
  1. API Gateway — authentication bypass, rate limiting gaps
  2. Inter-service communication — missing authN/authZ between services
  3. Service discovery — DNS/registry enumeration
  4. Distributed sessions — token validation inconsistencies
  5. Multiple databases — each service may have different security posture
  6. Asynchronous operations — race conditions in event-driven flows
  7. Health/metrics endpoints — information disclosure
  8. Container infrastructure — orchestration platform vulnerabilities

Testing Strategy:
  - Test each service independently if accessible
  - Focus on authorization between services
  - Look for internal service endpoints exposed externally
  - Test API gateway bypass (direct service access)
  - Check for SSRF that can reach internal services
  - Verify JWT/token validation consistency across services
```

```bash
# Microservices-specific reconnaissance
# Identify different backends via response variance
for path in /api/auth /api/users /api/orders /api/payments /api/notifications; do
  HEADERS=$(curl -sI "https://target.example$path" 2>/dev/null)
  SERVER=$(echo "$HEADERS" | grep -i "^server:" | head -1)
  POWERED=$(echo "$HEADERS" | grep -i "^x-powered-by:" | head -1)
  echo "$path | $SERVER | $POWERED"
done

# Check for exposed internal service ports
nmap -sS -p 3000,5000,8080,8081,8082,8443,9090,9200,27017 target.example

# Look for Kubernetes/Docker metadata
curl -s https://target.example/api/ -H "Host: kubernetes.default.svc"
```

### Phase 4 — Serverless and JAMstack Attack Surfaces

Functions-as-a-Service and static site + API architectures.

```
Serverless Architecture:
  Client → CDN/API Gateway → Lambda/Cloud Function → Managed DB
  
JAMstack Architecture:
  Client → CDN (static HTML/JS) → API endpoints (serverless or third-party)

Common Technologies:
  - AWS Lambda, Azure Functions, Google Cloud Functions
  - Netlify, Vercel, Cloudflare Workers
  - Gatsby, Next.js (SSG mode), Hugo, 11ty
  - DynamoDB, FaunaDB, Firebase

Attack Surface Areas:
  1. Function event injection — untrusted input in event data
  2. Overprivileged IAM roles — function has excessive cloud permissions
  3. Environment variables — secrets in function configuration
  4. Cold start timing — timing attacks during initialization
  5. Third-party API keys — exposed in client-side JavaScript
  6. CDN cache poisoning — manipulating cached static content
  7. Webhook endpoints — SSRF via webhook callbacks
  8. Build-time secrets — leaked in static build output
```

```bash
# Serverless-specific reconnaissance
# Identify serverless backends
curl -sI https://target.example/api/ | grep -iE \
  "x-amzn|x-azure|x-goog|x-vercel|x-netlify|lambda|function"

# Check for exposed environment in error responses
curl -s "https://target.example/api/nonexistent" | grep -iE \
  "lambda|function|environment|aws_|azure_"

# JAMstack: Check for exposed build artifacts
for path in /.env /.env.local /.env.production /next.config.js \
  /gatsby-config.js /netlify.toml /vercel.json /_redirects; do
  CODE=$(curl -s -o /dev/null -w "%{http_code}" https://target.example$path)
  [ "$CODE" = "200" ] && echo "FOUND: $path"
done

# Check for API keys in JavaScript bundles
curl -s https://target.example/static/js/main.*.js 2>/dev/null | \
  grep -oP '(api[_-]?key|apikey|secret|token|password|auth)["\s:=]+["\s]*[A-Za-z0-9_\-]{20,}' | head -20
```

### Phase 5 — SSR/CSR/SSG Rendering Patterns

Understand rendering patterns and their security implications.

```
Server-Side Rendering (SSR):
  - Server generates full HTML on each request
  - Attack surface: SSTI, SSRF, server-side injection
  - Session: typically cookie-based
  - Example: Next.js SSR, Nuxt.js, Rails views

Client-Side Rendering (CSR):
  - Browser renders UI from JavaScript bundles
  - Attack surface: DOM XSS, client-side logic flaws, API exposure
  - Session: typically JWT/token in localStorage
  - Example: React SPA, Angular SPA, Vue SPA

Static Site Generation (SSG):
  - HTML pre-generated at build time, served from CDN
  - Attack surface: build-time secrets, stale content, API endpoints
  - Session: delegated to API layer
  - Example: Gatsby, Hugo, Next.js export

Incremental Static Regeneration (ISR):
  - Static pages regenerated on demand with stale-while-revalidate
  - Attack surface: cache poisoning, stale security-sensitive content
  - Example: Next.js ISR, Netlify On-Demand Builders
```

```bash
# Determine rendering pattern
# SSR: Large HTML response, dynamic content visible in source
# CSR: Small HTML, large JS bundles, content loaded via XHR
# SSG: Fast response, content in HTML, no server-side headers

# Check for CSR indicators
curl -s https://target.example/ | grep -c 'id="root"'
curl -s https://target.example/ | grep -c 'id="__next"'  # Next.js
curl -s https://target.example/ | grep -c 'id="__nuxt"'  # Nuxt.js

# Check for SSR by looking for dynamic content in page source
curl -s https://target.example/ | grep -c "user\|session\|csrf"

# Check for SSG indicators
curl -sI https://target.example/ | grep -iE "age:|x-cache|cache-control"
```

### Phase 6 — API Gateway and Service Mesh Patterns

```
API Gateway Patterns:
  - Centralized authentication and rate limiting
  - Request routing to backend services
  - Request/response transformation
  - Common products: Kong, AWS API Gateway, Azure APIM

Service Mesh Patterns:
  - Sidecar proxy on each service (Envoy, Linkerd-proxy)
  - Mutual TLS between services
  - Observability and traffic management
  - Common products: Istio, Linkerd, Consul Connect

Attack Surface:
  1. Gateway bypass — accessing services directly, skipping gateway
  2. Authentication delegation — inconsistent enforcement
  3. Header injection — manipulating routing headers
  4. Rate limit bypass — per-client vs per-IP limits
  5. Request transformation — unexpected behavior in payload changes
  6. mTLS certificate management — expired or misconfigured certs
```

```bash
# API Gateway fingerprinting
curl -sI https://target.example/api/ | grep -iE "x-kong|x-request-id|x-amzn"

# Test gateway bypass via direct service access
# If internal service ports are exposed
nmap -p 3000-9999 target.example --open

# Test routing header manipulation
curl -s -H "X-Forwarded-Host: internal-service" https://target.example/api/
curl -s -H "X-Original-URL: /admin" https://target.example/api/
curl -s -H "X-Rewrite-URL: /admin" https://target.example/api/
```

### Phase 7 — Architecture-Informed Test Planning

Map architecture findings to a prioritized testing plan.

| Architecture Type | Priority Tests                              | Key Tools               |
|-------------------|---------------------------------------------|-------------------------|
| Monolith          | SQLi, SSTI, LFI, session management         | sqlmap, Burp, ffuf      |
| Microservices     | AuthZ between services, IDOR, SSRF          | Burp Autorize, curl     |
| Serverless        | Event injection, IAM abuse, env exposure    | curl, aws-cli           |
| JAMstack          | API key exposure, CDN cache poisoning       | curl, nuclei            |
| SPA (CSR)         | DOM XSS, API security, token storage        | Browser DevTools, Burp  |
| SSR               | SSTI, SSRF, server-side injection           | Burp, tplmap            |
| API Gateway       | Gateway bypass, rate limit evasion          | curl, ffuf              |

For each architecture identified:
1. Document the architecture diagram
2. List all entry points and trust boundaries
3. Identify data flows between components
4. Map authentication and authorization boundaries
5. Prioritize testing based on attack surface exposure

## Quick Reference

| Architecture | Key Indicator                           | Primary Risk              |
|--------------|-----------------------------------------|---------------------------|
| Monolith     | Single server header, /admin path       | Injection, session mgmt   |
| Microservices| Multiple server headers, API gateway    | Inter-service authZ       |
| Serverless   | x-amzn-trace-id, function timeouts      | Event injection, IAM      |
| JAMstack     | CDN headers, static + API split         | API key exposure, cache   |
| SPA/CSR      | Minimal HTML, large JS bundles          | DOM XSS, token storage    |
| SSR          | Full HTML in response, server-rendered  | SSTI, SSRF               |
| SSG          | CDN cache headers, pre-built content    | Stale content, build leak |

## Constraints

- Architecture identification is inferential; always verify assumptions
- Modern applications often use hybrid architectures (e.g., SSR + CSR hydration)
- Internal architecture details may not be visible from external testing
- Microservices may appear as a monolith behind an API gateway
- Serverless cold start behavior varies by provider and configuration
- CDN caching can mask the actual backend technology
- Architecture analysis should inform but not limit the testing scope
- Always test the observable behavior, not just the assumed architecture
- Some architecture patterns (service mesh, event-driven) require internal access to test fully
- Document architecture assumptions clearly in the assessment report
