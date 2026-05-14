---
name: dockerfile-security-review
description: >
  Review Dockerfiles and container configurations for security issues including base
  image selection, secrets in build args and layers, running as root, exposed ports,
  multi-stage build leaks, COPY vs ADD, health check exposure, and .dockerignore
  verification. Use when reviewing Dockerfiles and container configurations for
  security issues.
---

# Dockerfile Security Source Code Review

## Purpose

Systematically review Dockerfiles, docker-compose configurations, and container build files to identify insecure base images, secrets baked into image layers, unnecessary root execution, exposed attack surface, and build configuration mistakes that create vulnerable or unnecessarily privileged containers.

## Prerequisites

- Access to Dockerfile(s), docker-compose.yml, .dockerignore, and related build files
- Understanding of Docker image layering and caching model
- Knowledge of container security best practices (CIS Docker Benchmark)
- Familiarity with the application's runtime requirements and dependencies

## Core Workflow

### Phase 1: Base Image Selection Review

Examine the FROM directive and base image choice:

**Vulnerable: Using latest tag**
```dockerfile
# VULNERABLE - unpinned tag, non-reproducible builds
FROM node:latest
FROM python:3
FROM ubuntu:latest
# "latest" can change without notice, potentially introducing vulnerabilities
```

**Vulnerable: Using full/bloated base image**
```dockerfile
# VULNERABLE - full OS image with unnecessary packages
FROM ubuntu:22.04
RUN apt-get update && apt-get install -y \
    python3 python3-pip gcc make curl wget vim \
    # wget, vim, curl = useful for attackers if they gain shell access
```

**Secure: Minimal, pinned base image**
```dockerfile
# SECURE - pinned digest, minimal image
FROM python:3.12-slim@sha256:abc123def456...
# Or distroless for even smaller attack surface:
FROM gcr.io/distroless/python3-debian12

# Alpine alternative (small but has musl libc considerations):
FROM node:20-alpine3.19
```

Verify images are from official or verified publishers. Unverified third-party images (`FROM randomuser/myapp-base:v1`) may contain backdoors. Prefer `docker.io/library/` official images.

### Phase 2: Secrets in Build Args and Layers

Examine how secrets are handled during build:

**Vulnerable: Secrets in ENV or ARG persisted in image**
```dockerfile
# VULNERABLE - secret in ENV persists in image metadata
ENV DATABASE_PASSWORD=supersecret123
ENV API_KEY=sk-live-abc123

# VULNERABLE - ARG value visible in image history
ARG GITHUB_TOKEN
RUN git clone https://${GITHUB_TOKEN}@github.com/org/private-repo.git
# docker history shows: RUN git clone https://ghp_xxxx@github.com/...
```

**Vulnerable: Secret file copied and then deleted (still in layer)**
```dockerfile
# VULNERABLE - secret exists in intermediate layer
COPY credentials.json /app/credentials.json
RUN python setup.py install --credentials /app/credentials.json
RUN rm /app/credentials.json
# credentials.json still accessible in the COPY layer!
```

**Secure: BuildKit secrets mount**
```dockerfile
# syntax=docker/dockerfile:1
# SECURE - secret never persisted in image layer
RUN --mount=type=secret,id=github_token \
    GITHUB_TOKEN=$(cat /run/secrets/github_token) && \
    git clone https://${GITHUB_TOKEN}@github.com/org/private-repo.git

# Build command: docker build --secret id=github_token,src=./token.txt .
```

**Secure: Multi-stage build to exclude secrets**
```dockerfile
# SECURE - secrets only in builder stage, not in final image
FROM python:3.12-slim AS builder
ARG PIP_INDEX_URL  # Private PyPI credentials
RUN pip install --no-cache-dir -r requirements.txt

FROM python:3.12-slim AS runtime
COPY --from=builder /usr/local/lib/python3.12/site-packages /usr/local/lib/python3.12/site-packages
COPY . /app
# Final image has no trace of PIP_INDEX_URL
```

### Phase 3: User and Privilege Review

Examine container execution privileges:

**Vulnerable: Running as root**
```dockerfile
# VULNERABLE - no USER directive, runs as root (UID 0)
FROM node:20-slim
WORKDIR /app
COPY . .
RUN npm ci --production
EXPOSE 3000
CMD ["node", "server.js"]
# Container process runs as root - container escape = host root
```

**Vulnerable: USER set but overridden**
```dockerfile
FROM python:3.12-slim
RUN useradd -m appuser
USER appuser
# ... but docker-compose.yml:
#   user: root  # Overrides Dockerfile USER directive
```

**Secure: Non-root user with minimal permissions**
```dockerfile
# SECURE - dedicated non-root user
FROM node:20-slim
RUN groupadd -r appgroup && useradd -r -g appgroup -d /app -s /sbin/nologin appuser
WORKDIR /app
COPY --chown=appuser:appgroup . .
RUN npm ci --production
USER appuser
EXPOSE 3000
CMD ["node", "server.js"]
```

Check for unnecessary capabilities:
```yaml
# docker-compose.yml - VULNERABLE
services:
  app:
    privileged: true  # Full host access!
    cap_add:
      - SYS_ADMIN     # Extremely dangerous

# SECURE - drop all, add only what's needed
services:
  app:
    security_opt:
      - no-new-privileges:true
    cap_drop:
      - ALL
    cap_add:
      - NET_BIND_SERVICE  # Only if binding port < 1024
    read_only: true
    tmpfs:
      - /tmp
```

### Phase 4: COPY vs ADD and File Inclusion Review

Review file copying directives:

**Vulnerable: ADD with remote URL or archive**
```dockerfile
# VULNERABLE - ADD auto-extracts archives (tar bomb risk)
ADD https://example.com/app.tar.gz /app/
# No checksum verification, potential MITM
# Auto-extraction could overwrite files

# VULNERABLE - ADD with local archive
ADD app.tar.gz /app/
# Unexpected extraction behavior
```

**Vulnerable: COPY without .dockerignore**
```dockerfile
# VULNERABLE - copies everything including secrets
COPY . /app
# Copies: .env, .git, node_modules, credentials.json, private keys
```

**Secure: Explicit COPY with .dockerignore**
```dockerfile
# SECURE - explicit files/directories
COPY package*.json /app/
RUN npm ci --production
COPY src/ /app/src/
COPY public/ /app/public/
```

Review .dockerignore:
```dockerignore
# .dockerignore - SECURE
.env
.env.*
.git
.gitignore
node_modules
*.md
docker-compose*.yml
Dockerfile*
.ssh
*.pem
*.key
credentials*
secrets*
.aws
```

Verify `.dockerignore` is comprehensive -- a missing or incomplete file (e.g., only excluding `node_modules` but not `.env`, `.git`, `*.pem`, `*.key`) allows secrets into the build context.

### Phase 5: Multi-Stage Build Leak Review

Examine multi-stage builds for information leaks:

**Vulnerable: Copying entire directory from builder**
```dockerfile
FROM node:20 AS builder
COPY . /app
RUN npm ci && npm run build
# Builder has source code, devDependencies, build tools

FROM node:20-slim
COPY --from=builder /app /app
# VULNERABLE - copies EVERYTHING from builder including
# source code, devDependencies, .env, build artifacts
```

**Secure: Selective copy from builder**
```dockerfile
FROM node:20 AS builder
WORKDIR /app
COPY package*.json ./
RUN npm ci
COPY src/ ./src/
RUN npm run build

FROM node:20-slim AS runtime
WORKDIR /app
COPY --from=builder /app/dist ./dist
COPY --from=builder /app/node_modules ./node_modules
COPY package.json ./
USER node
CMD ["node", "dist/server.js"]
# Only build output and production deps in final image
```

### Phase 6: Exposed Ports and Network Review

Review EXPOSE directives and network configuration:

**Vulnerable: Exposing debug/management ports (9229, 5432, 6379) in addition to application port**

**Vulnerable: docker-compose exposing ports to host**
```yaml
# docker-compose.yml - VULNERABLE
services:
  db:
    image: postgres:15
    ports:
      - "5432:5432"  # Database accessible from host network!
  redis:
    image: redis:7
    ports:
      - "6379:6379"  # Redis accessible from host network!
```

**Secure: Minimal port exposure, internal networks**
```yaml
# docker-compose.yml - SECURE
services:
  app:
    ports:
      - "127.0.0.1:3000:3000"  # Only localhost, not 0.0.0.0
  db:
    expose:
      - "5432"  # Internal only, not mapped to host
    networks:
      - internal
  redis:
    expose:
      - "6379"
    networks:
      - internal

networks:
  internal:
    internal: true  # No external access
```

### Phase 7: Health Check and Miscellaneous Review

Review health checks and other security-relevant directives:

**Vulnerable: Health check exposing sensitive data**
```dockerfile
# VULNERABLE - health check endpoint leaks system info
HEALTHCHECK CMD curl http://localhost:3000/debug/health
# /debug/health might return: version, uptime, memory, env vars
```

**Secure: Minimal health check**
```dockerfile
# SECURE - simple health check with minimal info
HEALTHCHECK --interval=30s --timeout=5s --retries=3 \
  CMD wget --no-verbose --tries=1 --spider http://localhost:3000/healthz || exit 1
# /healthz returns only 200 OK with no body
```

Apply additional hardening: remove setuid/setgid binaries, remove package managers from final images, and set application directories to read-only where possible.

## Quick Reference

| Finding | Severity | Pattern |
|---------|----------|---------|
| Secrets in ENV/ARG instructions | Critical | `ENV PASSWORD=`, `ARG TOKEN=` with values |
| Running as root (no USER) | High | Missing `USER` directive |
| Unpinned base image (latest) | Medium | `FROM image:latest` or `FROM image` |
| .env copied into image | Critical | `.env` not in .dockerignore |
| Secret in deleted layer | High | `COPY secret; RUN use; RUN rm secret` |
| Privileged container | Critical | `privileged: true` in compose |
| Database ports on host | High | `ports: "5432:5432"` on 0.0.0.0 |
| Full COPY from builder stage | Medium | `COPY --from=builder / /` |
| ADD instead of COPY | Low | `ADD` for local files (use COPY) |
| Missing .dockerignore | Medium | No .dockerignore or incomplete exclusions |
| Debug port exposed | High | Port 9229, 5005, or similar in EXPOSE |

## Constraints

- Image layers are immutable; a secret in any layer persists even if deleted in a later layer
- Docker build cache may expose secrets in CI logs; use BuildKit secret mounts
- Base image vulnerabilities must be scanned regularly (Trivy, Grype) even after initial review
- Non-root user may require filesystem permission adjustments for application directories
- .dockerignore is evaluated relative to the build context root, not the Dockerfile location
- Multi-stage builds only protect the final image; intermediate images may still be cached
- Container orchestrators (Kubernetes) have additional security contexts that override Dockerfile settings
