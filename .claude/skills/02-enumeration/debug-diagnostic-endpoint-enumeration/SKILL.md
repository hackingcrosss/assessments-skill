---
name: debug-diagnostic-endpoint-enumeration
description: >
  Discovery of debug and diagnostic endpoints including /debug, /trace, /actuator/*,
  /healthz, /metrics, /phpinfo, /__debug__, /elmah, /trace.axd, Spring Boot Actuator,
  and Django debug toolbar. Use when enumerating debug and diagnostic endpoints in web
  applications.
---

# Debug and Diagnostic Endpoint Enumeration

## Purpose

Systematically discover debug, diagnostic, monitoring, and administrative endpoints that
expose sensitive application internals. These endpoints are frequently left accessible
in production due to deployment oversights and reveal environment variables, database
connection strings, internal IP addresses, stack traces, application configuration,
dependency versions, and runtime state. A single exposed debug endpoint can provide the
intelligence needed to compromise the entire application.

## Prerequisites

- Authorized scope with target URLs confirmed
- curl or httpie for endpoint probing
- ffuf or gobuster for path fuzzing
- Python 3.8+ with `requests`
- Nmap with http-enum NSE script
- SecLists Discovery/Web-Content wordlists
- Burp Suite for authenticated scanning
- Knowledge of common framework debug endpoints

## Core Workflow

### Phase 1 -- Spring Boot Actuator Endpoint Discovery

Spring Boot Actuator is one of the most commonly exposed debug surfaces.

```bash
# Full Actuator endpoint enumeration
for path in /actuator /actuator/health /actuator/info /actuator/env \
  /actuator/beans /actuator/configprops /actuator/mappings \
  /actuator/metrics /actuator/trace /actuator/httptrace \
  /actuator/dump /actuator/threaddump /actuator/heapdump \
  /actuator/loggers /actuator/auditevents /actuator/shutdown \
  /actuator/flyway /actuator/liquibase /actuator/sessions \
  /actuator/caches /actuator/scheduledtasks /actuator/conditions \
  /actuator/jolokia /actuator/prometheus /actuator/logfile \
  /actuator/refresh /actuator/features /actuator/quartz \
  /actuator/startup /actuator/integrationgraph; do
  code=$(curl -s -o /dev/null -w "%{http_code}" "https://TARGET${path}")
  if [ "$code" = "200" ]; then
    echo "[200] ${path}"
    curl -s "https://TARGET${path}" | head -5
    echo "---"
  elif [ "$code" = "401" ] || [ "$code" = "403" ]; then
    echo "[${code}] ${path} (exists but restricted)"
  fi
done

# Actuator at non-standard base paths
for base in / /api /manage /management /admin /internal /app; do
  for ep in health info env beans mappings metrics trace; do
    code=$(curl -s -o /dev/null -w "%{http_code}" "https://TARGET${base}/${ep}")
    if [ "$code" = "200" ]; then
      echo "[200] ${base}/${ep}"
    fi
  done
done

# Extract sensitive data from actuator/env
curl -s https://TARGET/actuator/env | python3 -c "
import sys, json
try:
    data = json.load(sys.stdin)
    # Look for sensitive properties
    sensitive = ['password', 'secret', 'key', 'token', 'credential', 'private', 'api_key']
    for source in data.get('propertySources', []):
        props = source.get('properties', {})
        for name, detail in props.items():
            if any(s in name.lower() for s in sensitive):
                print(f'SENSITIVE: {name} = {detail.get(\"value\", \"(masked)\")}')
except:
    pass
"

# Download heapdump for offline analysis
curl -s https://TARGET/actuator/heapdump -o heapdump.hprof 2>/dev/null
ls -la heapdump.hprof 2>/dev/null && echo "Heapdump downloaded -- analyze with jhat or Eclipse MAT"
```

### Phase 2 -- PHP Debug Endpoint Discovery

Find phpinfo, Xdebug, and other PHP diagnostic pages.

```bash
# phpinfo pages
for path in /phpinfo.php /info.php /php_info.php /test.php /i.php \
  /phpinfo /php-info.php /php_info /pi.php /phpi.php \
  /temp.php /debug.php /test/phpinfo.php /admin/phpinfo.php; do
  code=$(curl -s -o /dev/null -w "%{http_code}" "https://TARGET${path}")
  if [ "$code" = "200" ]; then
    # Verify it's actually phpinfo output
    content=$(curl -s "https://TARGET${path}" | head -20)
    if echo "$content" | grep -qi "phpinfo\|PHP Version\|PHP Credits"; then
      echo "[PHPINFO] ${path}"
    fi
  fi
done

# PHP debug extensions
for path in /?XDEBUG_SESSION_START=1 /?XDEBUG_PROFILE=1 \
  /?PHPSTORM_DEBUG=1 /?ZEND_DEBUG=1; do
  curl -sI "https://TARGET/${path}" | grep -i "x-xdebug\|xdebug"
done

# PHP server status
for path in /server-status /server-info /.htaccess /wp-config.php.bak \
  /php.ini /php-fpm-status /fpm-status /status?full; do
  code=$(curl -s -o /dev/null -w "%{http_code}" "https://TARGET${path}")
  if [ "$code" = "200" ]; then
    echo "[200] ${path}"
  fi
done
```

### Phase 3 -- .NET and ASP.NET Debug Endpoint Discovery

Find ASP.NET diagnostic endpoints and error handlers.

```bash
# ASP.NET debug endpoints
for path in /trace.axd /elmah.axd /elmah /glimpse.axd /glimpse \
  /Trace.axd /Elmah.axd /Elmah /Glimpse.axd /Glimpse \
  /__browserLink /MiniProfiler /mini-profiler-resources \
  /errorlog.axd /logon.aspx /errors /errors.aspx \
  /swagger /swagger/ui /hangfire /hangfire/dashboard; do
  code=$(curl -s -o /dev/null -w "%{http_code}" "https://TARGET${path}")
  if [ "$code" != "404" ] && [ "$code" != "000" ]; then
    echo "[HTTP $code] ${path}"
  fi
done

# .NET diagnostic middleware
for path in /diagnostics /_diagnostics /diag /dump /gc \
  /_framework/blazor.boot.json /blazor; do
  code=$(curl -s -o /dev/null -w "%{http_code}" "https://TARGET${path}")
  if [ "$code" = "200" ]; then
    echo "[200] ${path}"
  fi
done

# Application Insights debug
curl -sI https://TARGET/ | grep -iE "x-aspnet|x-sourcefiles|x-powered-by.*asp"

# Stack trace triggering
curl -s "https://TARGET/doesnotexist.aspx" | grep -i "stack trace\|exception\|error"
curl -s -H "Content-Type: application/json" -d "{broken" https://TARGET/api | grep -i "stack trace\|exception"
```

### Phase 4 -- Python/Django/Flask Debug Endpoint Discovery

Find Python framework debug interfaces.

```bash
# Django debug toolbar and endpoints
for path in /__debug__/ /__debug__/sql/ /__debug__/template/ \
  /__debug__/cache/ /__debug__/signal/ /__debug__/panel/ \
  /admin/ /admin/login/ /admin/doc/ /silk/ /silk/requests/ \
  /django-debug/ /__djdt__/ /debug/ /debug/toolbar/ \
  /sentry-debug/ /api/__debug__/; do
  code=$(curl -s -o /dev/null -w "%{http_code}" "https://TARGET${path}")
  if [ "$code" != "404" ] && [ "$code" != "000" ]; then
    echo "[HTTP $code] ${path}"
  fi
done

# Flask debug mode detection (Werkzeug debugger)
curl -s "https://TARGET/doesnotexist" | grep -i "werkzeug\|debugger\|traceback\|console"

# Flask debugger console
for path in /console /debugger /debug/console; do
  code=$(curl -s -o /dev/null -w "%{http_code}" "https://TARGET${path}")
  if [ "$code" = "200" ]; then
    echo "[CRITICAL] Werkzeug debugger at ${path}"
  fi
done

# Django settings exposure
curl -s "https://TARGET/" | grep -oiE "(DEBUG|SECRET_KEY|DATABASES|ALLOWED_HOSTS)\s*[:=]" | head -10

# Sentry debug endpoint
curl -s https://TARGET/sentry-debug/ | head -5
```

### Phase 5 -- Node.js and JavaScript Framework Debug Endpoints

Find Express, Next.js, and other Node debug surfaces.

```bash
# Express and Node.js debug
for path in /debug /debug/log /debug/status /_debug /status /health \
  /info /env /config /_config /process/env /node/debug \
  /_next/data /api/__coverage__ /coverage /istanbul; do
  code=$(curl -s -o /dev/null -w "%{http_code}" "https://TARGET${path}")
  if [ "$code" = "200" ]; then
    echo "[200] ${path}"
    curl -s "https://TARGET${path}" | head -3
    echo "---"
  fi
done

# Next.js specific
for path in /_next/static /_next/data /_error /404 /500 \
  /api/__nextjs_original-stack-frame; do
  code=$(curl -s -o /dev/null -w "%{http_code}" "https://TARGET${path}")
  if [ "$code" = "200" ]; then
    echo "[200] ${path}"
  fi
done

# GraphQL introspection (often left enabled in debug mode)
curl -s -X POST https://TARGET/graphql \
  -H "Content-Type: application/json" \
  -d '{"query":"{ __schema { queryType { name } mutationType { name } types { name } } }"}' | head -50

# Check for exposed .env or config files
for path in /.env /.env.local /.env.production /.env.development \
  /config.js /config.json /.config /app.config /.npmrc; do
  code=$(curl -s -o /dev/null -w "%{http_code}" "https://TARGET${path}")
  if [ "$code" = "200" ]; then
    echo "[CRITICAL] ${path} accessible"
  fi
done
```

### Phase 6 -- Infrastructure and Platform Debug Endpoints

Find debug endpoints from web servers, load balancers, and platforms.

```bash
# Apache/Nginx status pages
for path in /server-status /server-info /nginx-status /nginx_status \
  /status /stub_status /.htaccess /.htpasswd; do
  code=$(curl -s -o /dev/null -w "%{http_code}" "https://TARGET${path}")
  if [ "$code" = "200" ]; then
    echo "[200] ${path}"
  fi
done

# Kubernetes and container debug
for path in /healthz /readyz /livez /metrics /debug/pprof \
  /debug/pprof/heap /debug/pprof/goroutine /debug/pprof/profile \
  /debug/vars /debug/flags /debug/requests /debug/events; do
  code=$(curl -s -o /dev/null -w "%{http_code}" "https://TARGET${path}")
  if [ "$code" = "200" ]; then
    echo "[200] ${path}"
    curl -s "https://TARGET${path}" | head -5
    echo "---"
  fi
done

# Prometheus/Grafana metrics
for path in /metrics /prometheus /prometheus/metrics /internal/metrics \
  /api/metrics /monitoring/metrics /grafana /grafana/api/health; do
  code=$(curl -s -o /dev/null -w "%{http_code}" "https://TARGET${path}")
  if [ "$code" = "200" ]; then
    echo "[200] ${path}"
  fi
done

# Cloud platform debug
for path in /_ah/health /_ah/admin /_ah/migration /_ah/queue \
  /_ah/warmup /debug/default/info /debug/default/toolbar \
  /.well-known/health-check /__health; do
  code=$(curl -s -o /dev/null -w "%{http_code}" "https://TARGET${path}")
  if [ "$code" = "200" ]; then
    echo "[200] ${path}"
  fi
done
```

### Phase 7 -- Comprehensive Debug Endpoint Fuzzing

Use fuzzing tools for broad coverage of less common debug paths.

```bash
# ffuf with debug/diagnostic wordlist
ffuf -u "https://TARGET/FUZZ" \
  -w /usr/share/seclists/Discovery/Web-Content/raft-medium-words.txt \
  -mc 200,302,401,403 \
  -fc 404 \
  -t 10 \
  -o ffuf-debug-results.json

# Custom debug-focused wordlist
cat > /tmp/debug-wordlist.txt << 'WORDLIST'
debug
trace
test
status
health
healthz
healthcheck
ready
readyz
live
livez
info
metrics
monitor
monitoring
stats
statistics
profiler
profiling
config
configuration
env
environment
dump
threads
memory
gc
heap
stack
log
logs
logging
error
errors
errorlog
console
terminal
shell
admin
_admin
__admin
internal
_internal
management
system
server-status
server-info
diag
diagnostic
diagnostics
benchmark
coverage
inspect
self
about
version
build-info
uptime
WORDLIST

ffuf -u "https://TARGET/FUZZ" \
  -w /tmp/debug-wordlist.txt \
  -mc all -fc 404 \
  -t 10

# Test with common path prefixes
for prefix in "" "api/" "v1/" "internal/" "_/" "__/" "debug/" "admin/" "system/"; do
  for ep in debug info env health status config metrics; do
    code=$(curl -s -o /dev/null -w "%{http_code}" "https://TARGET/${prefix}${ep}")
    if [ "$code" = "200" ]; then
      echo "[200] /${prefix}${ep}"
    fi
  done
done

# Aggregate findings
python3 -c "
findings = {
    'critical': [],    # RCE possible (debugger console, heapdump)
    'high': [],        # Sensitive data exposed (env vars, config, secrets)
    'medium': [],      # Information disclosure (stack traces, versions, metrics)
    'low': [],         # Minor info (health checks, status pages)
}

# Populate from above phases
print('=== Debug Endpoint Findings Summary ===')
for severity, items in findings.items():
    if items:
        print(f'\n{severity.upper()}:')
        for item in items:
            print(f'  - {item}')

print('\nNote: Populate findings dict with actual results from Phases 1-6')
"
```

## Quick Reference

| Task | Command |
|------|---------|
| Spring Actuator scan | `for p in health info env beans; do curl -so /dev/null -w "%{http_code} /actuator/$p\n" TARGET/actuator/$p; done` |
| phpinfo discovery | `curl -s TARGET/phpinfo.php \| grep "PHP Version"` |
| ASP.NET trace | `curl -s TARGET/trace.axd` |
| Django debug | `curl -s TARGET/__debug__/` |
| Flask debugger | `curl -s TARGET/console` |
| Heapdump download | `curl -s TARGET/actuator/heapdump -o heap.hprof` |
| Metrics endpoint | `curl -s TARGET/metrics` |
| Env exposure | `curl -s TARGET/actuator/env \| jq .` |

## Constraints

- Only probe debug endpoints within authorized scope
- Actuator heapdumps contain application memory -- handle as highly sensitive
- Do not interact with shutdown endpoints (actuator/shutdown) without explicit approval
- Werkzeug debugger consoles allow RCE -- report immediately but do not exploit
- phpinfo output contains full server configuration -- treat as confidential
- Do not download large diagnostic files (heapdumps, logs) without storage clearance
- Debug endpoints may be rate-limited or trigger alerts
- Document each discovered endpoint with its sensitivity level and exposed data categories
- Report all exposed debug endpoints as findings even if they appear non-sensitive
