---
name: microservice-endpoint-enumeration
description: >
  Service mesh mapping, internal API gateway enumeration, service discovery endpoint
  exposure (Consul, Eureka), inter-service communication patterns, and sidecar proxy
  detection. Use when enumerating microservice architecture endpoints in web applications.
---

# Microservice Endpoint Enumeration

## Purpose

Map the internal microservice architecture behind the target application by discovering
individual services, their API gateways, service discovery mechanisms, and inter-service
communication patterns. Microservice architectures expose service registries, health
check endpoints, configuration servers, and internal APIs that may lack the same
security controls applied at the edge. This skill identifies each service, its
endpoints, and trust boundaries between services.

## Prerequisites

- Authorized scope with target URLs confirmed
- curl, httpie, or Postman for API interaction
- Nmap for port scanning internal service ranges
- ffuf or gobuster for endpoint fuzzing
- Python 3.8+ with `requests`
- Burp Suite for traffic analysis
- Knowledge of common service mesh patterns (Istio, Linkerd, Consul Connect)
- Understanding of API gateway products (Kong, Zuul, Ambassador, Traefik)

## Core Workflow

### Phase 1 -- API Gateway Detection and Fingerprinting

Identify the API gateway layer that fronts the microservices.

```bash
# Check for API gateway signatures in response headers
curl -sI https://TARGET/api/ | grep -iE "^(server|via|x-kong|x-gateway|x-zuul|x-envoy|x-ambassador|x-traefik|x-powered-by|x-request-id|x-b3-traceid|x-forwarded)"

# Common API gateway admin endpoints
for path in /admin /kong /zuul /gateway /api-gateway /admin/api \
  /apisix/admin /tyk/keys /ambassador /traefik /traefik/api \
  /management /actuator/gateway/routes /internal; do
  code=$(curl -s -o /dev/null -w "%{http_code}" "https://TARGET${path}")
  if [ "$code" != "404" ] && [ "$code" != "000" ]; then
    echo "[HTTP $code] ${path}"
  fi
done

# Kong-specific endpoints
for path in /status /services /routes /plugins /consumers /upstreams /targets; do
  code=$(curl -s -o /dev/null -w "%{http_code}" "https://TARGET:8001${path}")
  if [ "$code" = "200" ]; then
    echo "[Kong Admin] ${path}"
    curl -s "https://TARGET:8001${path}" | python3 -m json.tool | head -20
  fi
done

# Check for routing patterns that indicate gateway
python3 -c "
import requests

target = 'https://TARGET'
# Different paths may route to different backend services
paths = ['/api/users', '/api/orders', '/api/products', '/api/payments',
         '/api/notifications', '/api/search', '/api/auth', '/api/media']

for path in paths:
    try:
        r = requests.get(f'{target}{path}', timeout=10, allow_redirects=False)
        server = r.headers.get('Server', 'N/A')
        powered = r.headers.get('X-Powered-By', 'N/A')
        request_id = r.headers.get('X-Request-Id', 'N/A')[:20]
        via = r.headers.get('Via', 'N/A')
        print(f'{path:30s} | {r.status_code} | Server: {server} | Via: {via} | ReqId: {request_id}')
    except:
        pass
"
```

### Phase 2 -- Service Discovery Endpoint Exposure

Check for exposed service registry and discovery endpoints.

```bash
# Consul service discovery
for path in /v1/catalog/services /v1/catalog/nodes /v1/agent/services \
  /v1/agent/members /v1/health/service /v1/kv /v1/status/leader \
  /v1/connect/intentions /ui/ /v1/internal/ui/services; do
  code=$(curl -s -o /dev/null -w "%{http_code}" "https://TARGET:8500${path}")
  if [ "$code" = "200" ]; then
    echo "[Consul] ${path}"
    curl -s "https://TARGET:8500${path}" | python3 -m json.tool | head -30
  fi
done

# Eureka service discovery
for path in /eureka/apps /eureka/apps/delta /eureka/vips /eureka/svips; do
  for port in 8761 8080 80 443; do
    code=$(curl -s -o /dev/null -w "%{http_code}" "https://TARGET:${port}${path}" -H "Accept: application/json")
    if [ "$code" = "200" ]; then
      echo "[Eureka :${port}] ${path}"
      curl -s "https://TARGET:${port}${path}" -H "Accept: application/json" | python3 -m json.tool | head -30
    fi
  done
done

# Kubernetes service discovery
for path in /api /api/v1 /api/v1/namespaces /api/v1/services \
  /api/v1/pods /api/v1/nodes /apis /healthz /version /openapi/v2; do
  for port in 6443 8443 443 8080; do
    code=$(curl -sk -o /dev/null -w "%{http_code}" "https://TARGET:${port}${path}")
    if [ "$code" != "000" ] && [ "$code" != "404" ]; then
      echo "[K8s :${port}] HTTP ${code} ${path}"
    fi
  done
done

# etcd service discovery
for path in /v2/keys /v2/members /v3/kv/range /version; do
  code=$(curl -s -o /dev/null -w "%{http_code}" "https://TARGET:2379${path}")
  if [ "$code" = "200" ]; then
    echo "[etcd] ${path}"
  fi
done

# Nacos service discovery
for path in /nacos/v1/ns/service/list /nacos/v1/cs/configs /nacos/v1/ns/instance/list; do
  code=$(curl -s -o /dev/null -w "%{http_code}" "https://TARGET:8848${path}")
  if [ "$code" = "200" ]; then
    echo "[Nacos] ${path}"
  fi
done
```

### Phase 3 -- Health Check and Metrics Endpoint Discovery

Enumerate health, readiness, and metrics endpoints that expose service details.

```bash
# Common health and metrics endpoints per service path
python3 -c "
import requests

target = 'https://TARGET'
service_prefixes = ['', '/api', '/api/v1', '/service']
health_paths = [
    '/health', '/healthz', '/health/ready', '/health/live',
    '/ready', '/readyz', '/livez',
    '/status', '/ping', '/info',
    '/metrics', '/prometheus/metrics',
    '/actuator', '/actuator/health', '/actuator/info',
    '/actuator/env', '/actuator/beans', '/actuator/mappings',
    '/actuator/configprops', '/actuator/metrics',
    '/_health', '/_status', '/_info',
    '/debug/health', '/internal/health',
]

for prefix in service_prefixes:
    for path in health_paths:
        url = f'{target}{prefix}{path}'
        try:
            r = requests.get(url, timeout=5)
            if r.status_code == 200:
                content_preview = r.text[:100].replace('\n', ' ')
                print(f'[200] {prefix}{path}: {content_preview}')
        except:
            pass
"

# Check for service-specific health endpoints
for svc in users orders products payments auth notifications search media; do
  for path in /health /status /info /metrics; do
    code=$(curl -s -o /dev/null -w "%{http_code}" "https://TARGET/api/${svc}${path}")
    if [ "$code" = "200" ]; then
      echo "[HTTP 200] /api/${svc}${path}"
    fi
  done
done
```

### Phase 4 -- Inter-Service Communication Pattern Discovery

Identify how services communicate and discover internal endpoints.

```bash
# Analyze response headers for tracing information
python3 -c "
import requests

target = 'https://TARGET'
paths = ['/api/v1/users', '/api/v1/orders', '/api/v1/products']

trace_headers = [
    'X-B3-TraceId', 'X-B3-SpanId', 'X-B3-ParentSpanId',
    'X-Request-Id', 'X-Correlation-Id', 'X-Trace-Id',
    'Traceparent', 'Tracestate',
    'X-Amzn-Trace-Id', 'X-Cloud-Trace-Context',
    'X-Datadog-Trace-Id', 'X-Datadog-Parent-Id',
]

for path in paths:
    r = requests.get(f'{target}{path}', timeout=10)
    print(f'\n=== {path} ===')
    for header in trace_headers:
        val = r.headers.get(header)
        if val:
            print(f'  {header}: {val}')
"

# Test for server-side request patterns via timing
python3 -c "
import requests, time

target = 'https://TARGET'
# Endpoints that aggregate data from multiple services take longer
paths = ['/api/v1/users/1', '/api/v1/orders', '/api/v1/dashboard',
         '/api/v1/search?q=test', '/api/v1/reports/summary']

for path in paths:
    times = []
    for _ in range(3):
        start = time.time()
        try:
            r = requests.get(f'{target}{path}', timeout=30)
            elapsed = time.time() - start
            times.append(elapsed)
        except:
            times.append(-1)
    avg = sum(t for t in times if t > 0) / max(1, len([t for t in times if t > 0]))
    print(f'{path:40s} | Avg: {avg:.3f}s | Hint: {\"Multi-service\" if avg > 0.5 else \"Single service\"}')
"

# Check for internal service URLs in error messages
curl -s -X POST https://TARGET/api/v1/users \
  -H "Content-Type: application/json" \
  -d '{"invalid":"payload"}' | grep -oiE "https?://[a-z0-9._-]+:[0-9]+"

# Check for GraphQL federation
curl -s -X POST https://TARGET/graphql \
  -H "Content-Type: application/json" \
  -d '{"query":"{ _service { sdl } }"}' | python3 -m json.tool 2>/dev/null

curl -s -X POST https://TARGET/graphql \
  -H "Content-Type: application/json" \
  -d '{"query":"{ __schema { types { name } } }"}' | python3 -m json.tool 2>/dev/null | head -40
```

### Phase 5 -- Service Mesh and Sidecar Detection

Identify service mesh infrastructure and sidecar proxies.

```bash
# Envoy sidecar proxy detection
curl -sI https://TARGET/api/v1/users | grep -iE "^(server|x-envoy|x-envoy-upstream-service-time|x-envoy-decorator-operation)"

# Istio-specific headers and endpoints
for path in /healthz/ready /stats /stats/prometheus /server_info /config_dump /clusters /listeners; do
  # Envoy admin typically on port 15000
  code=$(curl -s -o /dev/null -w "%{http_code}" "https://TARGET:15000${path}")
  if [ "$code" = "200" ]; then
    echo "[Envoy Admin] ${path}"
  fi
done

# Linkerd detection
curl -sI https://TARGET/api/v1/users | grep -iE "^(l5d-|linkerd)"

# Check for sidecar ports
for port in 15000 15001 15006 15020 15021 15090 9901 4140 4141; do
  code=$(curl -sk -o /dev/null -w "%{http_code}" --connect-timeout 3 "https://TARGET:${port}/")
  if [ "$code" != "000" ]; then
    echo "[Port ${port}] HTTP ${code} - Possible sidecar/mesh endpoint"
  fi
done

# mTLS detection between services
curl -svv https://TARGET/api/v1/users 2>&1 | grep -iE "ssl|tls|certificate|mutual"
```

### Phase 6 -- Configuration Server Endpoint Discovery

Locate centralized configuration servers that serve microservice configs.

```bash
# Spring Cloud Config Server
for path in /application/default /application/production /application.json \
  /application.yml /application-production.yml /application-dev.yml \
  /env /encrypt /decrypt /refresh /bus/refresh; do
  code=$(curl -s -o /dev/null -w "%{http_code}" "https://TARGET:8888${path}")
  if [ "$code" = "200" ]; then
    echo "[Config Server :8888] ${path}"
    curl -s "https://TARGET:8888${path}" | head -30
  fi
done

# Test config endpoint with service names
for svc in users orders products payments auth gateway notification; do
  code=$(curl -s -o /dev/null -w "%{http_code}" "https://TARGET:8888/${svc}/default")
  if [ "$code" = "200" ]; then
    echo "[Config] ${svc}/default"
    curl -s "https://TARGET:8888/${svc}/default" | python3 -m json.tool | head -20
  fi
done

# HashiCorp Vault
for path in /v1/sys/health /v1/sys/seal-status /v1/sys/init \
  /v1/sys/mounts /v1/sys/auth; do
  code=$(curl -s -o /dev/null -w "%{http_code}" "https://TARGET:8200${path}")
  if [ "$code" != "000" ] && [ "$code" != "404" ]; then
    echo "[Vault] HTTP ${code} ${path}"
  fi
done

# AWS Parameter Store / Secrets Manager exposure via SSRF
# (only test with known SSRF vectors already found)
```

### Phase 7 -- Service Map Compilation

Compile all discoveries into a comprehensive service map.

```bash
python3 -c "
import json

# Template for service map compilation
service_map = {
    'gateway': {
        'product': 'IDENTIFIED_GATEWAY',
        'url': 'https://TARGET',
        'routes': []
    },
    'service_discovery': {
        'type': 'consul/eureka/k8s/none',
        'url': '',
        'exposed': False
    },
    'services': [
        {
            'name': 'user-service',
            'base_path': '/api/v1/users',
            'health_endpoint': '/api/v1/users/health',
            'technology': '',
            'auth_required': True,
            'internal_port': 0,
        },
    ],
    'service_mesh': {
        'product': 'istio/linkerd/consul-connect/none',
        'sidecar_detected': False,
        'mtls': False,
    },
    'config_server': {
        'type': 'spring-cloud-config/vault/none',
        'exposed': False,
        'url': '',
    },
    'tracing': {
        'system': 'jaeger/zipkin/datadog/xray/none',
        'headers_present': [],
    },
    'findings': [
        'Exposed service discovery at ...',
        'Internal service URLs leaked in errors',
        'Health endpoints expose service versions',
    ]
}

print(json.dumps(service_map, indent=2))
print('\nUpdate this template with actual findings from Phases 1-6')
"
```

## Quick Reference

| Task | Command |
|------|---------|
| Gateway detection | `curl -sI TARGET/api/ \| grep -iE "kong\|zuul\|envoy\|traefik"` |
| Consul services | `curl -s TARGET:8500/v1/catalog/services` |
| Eureka apps | `curl -s -H "Accept: application/json" TARGET:8761/eureka/apps` |
| K8s API | `curl -sk TARGET:6443/api/v1/namespaces` |
| Actuator endpoints | `curl -s TARGET/actuator` |
| Envoy admin | `curl -s TARGET:15000/config_dump` |
| Config server | `curl -s TARGET:8888/application/default` |
| Trace headers | `curl -sI TARGET/api/users \| grep -i "trace\|b3\|correlation"` |

## Constraints

- Only probe service endpoints within authorized scope and IP ranges
- Do not attempt to access internal services without explicit authorization
- Service discovery endpoints may expose the entire internal network topology
- Health and metrics endpoints may contain sensitive configuration details
- Coordinate with the operations team before probing service mesh infrastructure
- Document all discovered services with their technology stack and exposure level
- Internal port scanning requires separate network-level authorization
- Report any exposed service discovery or configuration server endpoints as critical findings
