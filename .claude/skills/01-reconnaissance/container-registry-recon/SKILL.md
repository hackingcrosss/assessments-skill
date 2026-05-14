---
name: container-registry-recon
description: >
  Docker Hub search, private Docker registry discovery (port 5000), Docker Registry HTTP
  API v2, image listing, tag enumeration, pulling images for analysis, Harbor/Nexus/JFrog
  discovery. Use when discovering container registries or enumerating Docker images.
---

# Container Registry Reconnaissance

## Purpose

Discover and enumerate container registries (Docker Registry, Harbor, Nexus, JFrog Artifactory)
to identify exposed repositories, images, and tags. Container registries frequently contain
application source code, configuration files, secrets, and intellectual property embedded in
image layers. Misconfigured registries that permit anonymous access represent critical findings
as they expose the entire software supply chain.

## Prerequisites

- **curl**: For Docker Registry HTTP API v2 interaction
  - Install: `apt install curl`
- **jq**: For JSON parsing
  - Install: `apt install jq`
- **docker**: Docker client for pulling and analyzing images
  - Install: Per Docker documentation
- **skopeo**: Container image inspection without pulling
  - Install: `apt install skopeo`
- **crane**: Container registry tool from Google
  - Install: `go install github.com/google/go-containerregistry/cmd/crane@latest`
- **dive**: Docker image layer analyzer
  - Install: `go install github.com/wagoodman/dive@latest`
- **trivy**: Container image vulnerability scanner
  - Install: `apt install trivy` or from Aqua Security
- **Nmap**: For port scanning
  - Install: `apt install nmap`
- Authorization to test target container infrastructure

## Core Workflow

### Phase 1 -- Registry Discovery

Identify container registries across the target infrastructure.

1. Scan for common registry ports:
   ```bash
   nmap -sV -p 5000,5001,8080,8443,443,80 --open -oA registry-discovery TARGET_RANGE
   ```

2. Scan for Docker Registry v2 API:
   ```bash
   while read ip; do
     status=$(curl -s -o /dev/null -w "%{http_code}" -m 5 "http://$ip:5000/v2/")
     if [ "$status" = "200" ] || [ "$status" = "401" ]; then
       echo "$ip:5000 - Docker Registry v2 detected (HTTP $status)"
     fi
   done < target-ips.txt > registry-hosts.txt
   ```

3. Check HTTPS registries:
   ```bash
   while read ip; do
     status=$(curl -sk -o /dev/null -w "%{http_code}" -m 5 "https://$ip/v2/")
     if [ "$status" = "200" ] || [ "$status" = "401" ]; then
       echo "$ip:443 - Docker Registry v2 (HTTPS, HTTP $status)"
     fi
   done < target-ips.txt >> registry-hosts.txt
   ```

4. Detect Harbor registry:
   ```bash
   curl -sk "https://TARGET/api/v2.0/health" | jq .
   curl -sk "https://TARGET/api/v2.0/systeminfo" | jq .
   ```

5. Detect Nexus Repository Manager:
   ```bash
   curl -s "http://TARGET:8081/service/rest/v1/status" | jq .
   curl -s "http://TARGET:8081/service/rest/v1/repositories" | jq .
   ```

6. Detect JFrog Artifactory:
   ```bash
   curl -s "http://TARGET:8082/artifactory/api/system/ping"
   curl -s "http://TARGET:8082/artifactory/api/repositories" | jq .
   ```

7. Search Shodan for exposed registries:
   ```bash
   shodan search "Docker-Distribution-Api-Version" "net:TARGET_RANGE"
   shodan search "Harbor" "net:TARGET_RANGE"
   shodan search "Nexus Repository Manager" "net:TARGET_RANGE"
   ```

8. Check for Google Container Registry / Artifact Registry:
   ```bash
   curl -s "https://gcr.io/v2/TARGET_PROJECT/tags/list"
   curl -s "https://REGION-docker.pkg.dev/v2/TARGET_PROJECT/REPO/tags/list"
   ```

### Phase 2 -- Anonymous Access Testing

Determine if the registry permits unauthenticated access.

1. Test Docker Registry v2 anonymous access:
   ```bash
   curl -s "http://TARGET:5000/v2/" | jq .
   ```
   HTTP 200 with `{}` indicates anonymous access is permitted.
   HTTP 401 indicates authentication is required.

2. List all repositories (anonymous):
   ```bash
   curl -s "http://TARGET:5000/v2/_catalog" | jq .
   ```

3. Handle paginated catalog responses:
   ```bash
   # First page
   curl -s "http://TARGET:5000/v2/_catalog?n=100" | jq .

   # Follow Link headers for subsequent pages
   curl -sI "http://TARGET:5000/v2/_catalog?n=100" | grep -i "Link"
   ```

4. Test Harbor anonymous access:
   ```bash
   curl -sk "https://TARGET/api/v2.0/projects" | jq '.[].name'
   curl -sk "https://TARGET/v2/_catalog" | jq .
   ```

5. Test Nexus anonymous access:
   ```bash
   curl -s "http://TARGET:8081/service/rest/v1/search?repository=docker-hosted" | jq .
   ```

6. Test JFrog Artifactory anonymous access:
   ```bash
   curl -s "http://TARGET:8082/artifactory/api/docker/docker-local/v2/_catalog" | jq .
   ```

7. Test with default credentials if anonymous fails:
   ```bash
   # Docker Registry (usually no default auth)
   # Harbor defaults: admin/Harbor12345
   curl -sk -u "admin:Harbor12345" "https://TARGET/api/v2.0/projects" | jq .

   # Nexus defaults: admin/admin123
   curl -s -u "admin:admin123" "http://TARGET:8081/service/rest/v1/repositories" | jq .

   # JFrog defaults: admin/password
   curl -s -u "admin:password" "http://TARGET:8082/artifactory/api/repositories" | jq .
   ```

### Phase 3 -- Repository and Image Enumeration

List repositories, images, tags, and image metadata.

1. Enumerate all repositories:
   ```bash
   curl -s "http://TARGET:5000/v2/_catalog" | jq -r '.repositories[]' \
     > registry-repos.txt
   ```

2. Enumerate tags for each repository:
   ```bash
   while read repo; do
     echo "=== $repo ==="
     curl -s "http://TARGET:5000/v2/${repo}/tags/list" | jq -r '.tags[]' 2>/dev/null
   done < registry-repos.txt > registry-tags.txt
   ```

3. Get image manifest (contains layer digests and config):
   ```bash
   curl -s -H "Accept: application/vnd.docker.distribution.manifest.v2+json" \
     "http://TARGET:5000/v2/REPO_NAME/manifests/TAG" | jq .
   ```

4. Get image configuration (OS, architecture, env vars, commands):
   ```bash
   # First get config digest from manifest
   CONFIG_DIGEST=$(curl -s -H "Accept: application/vnd.docker.distribution.manifest.v2+json" \
     "http://TARGET:5000/v2/REPO_NAME/manifests/latest" | jq -r '.config.digest')

   # Then fetch the config blob
   curl -s "http://TARGET:5000/v2/REPO_NAME/blobs/${CONFIG_DIGEST}" | jq .
   ```

5. Use skopeo for non-destructive image inspection:
   ```bash
   skopeo inspect docker://TARGET:5000/REPO_NAME:TAG --tls-verify=false
   ```

6. Use crane for listing and inspection:
   ```bash
   crane catalog TARGET:5000 --insecure
   crane ls TARGET:5000/REPO_NAME --insecure
   crane manifest TARGET:5000/REPO_NAME:TAG --insecure | jq .
   ```

7. Extract environment variables from image config:
   ```bash
   curl -s "http://TARGET:5000/v2/REPO_NAME/blobs/${CONFIG_DIGEST}" \
     | jq -r '.config.Env[]'
   ```
   Environment variables may contain: API keys, database passwords, secret tokens.

8. List image layer sizes and digests:
   ```bash
   curl -s -H "Accept: application/vnd.docker.distribution.manifest.v2+json" \
     "http://TARGET:5000/v2/REPO_NAME/manifests/latest" \
     | jq '.layers[] | "\(.digest) - \(.size) bytes"'
   ```

### Phase 4 -- Image Analysis and Secret Extraction

Pull images and analyze layers for sensitive data.

1. Pull image for local analysis:
   ```bash
   docker pull TARGET:5000/REPO_NAME:TAG --insecure-registry TARGET:5000
   ```

2. Pull with skopeo (does not require Docker daemon):
   ```bash
   skopeo copy docker://TARGET:5000/REPO_NAME:TAG \
     dir:./image-analysis/REPO_NAME --src-tls-verify=false
   ```

3. Analyze image layers with dive:
   ```bash
   dive TARGET:5000/REPO_NAME:TAG
   ```
   Dive shows files added, modified, and deleted in each layer, revealing secrets
   that were added and then removed in subsequent layers.

4. Extract and search image filesystem:
   ```bash
   docker save TARGET:5000/REPO_NAME:TAG -o image.tar
   mkdir image-extracted && tar -xf image.tar -C image-extracted/
   ```

5. Search extracted layers for secrets:
   ```bash
   find image-extracted/ -name "*.tar" -exec tar -tf {} \; \
     | grep -iE "\.env|\.key|\.pem|\.p12|\.pfx|password|secret|credential|\.config"
   ```

6. Search for hardcoded credentials in image layers:
   ```bash
   for layer in image-extracted/*/layer.tar; do
     echo "=== Searching $layer ==="
     tar -xf "$layer" -C /tmp/layer-inspect/ 2>/dev/null
     grep -rn -iE "password|api_key|secret_key|access_key|token" /tmp/layer-inspect/ 2>/dev/null
     rm -rf /tmp/layer-inspect/*
   done
   ```

7. Scan image for vulnerabilities with Trivy:
   ```bash
   trivy image TARGET:5000/REPO_NAME:TAG --insecure
   trivy image --severity HIGH,CRITICAL TARGET:5000/REPO_NAME:TAG --insecure
   ```

8. Check image history for secret exposure:
   ```bash
   docker history TARGET:5000/REPO_NAME:TAG --no-trunc
   ```
   Dockerfile RUN commands may reveal: password arguments, secret file copies,
   key generation commands.

### Phase 5 -- Registry Security Assessment

Assess the overall security posture of the container registry.

1. Check for image deletion capability (write access):
   ```bash
   # Get manifest digest
   DIGEST=$(curl -sI -H "Accept: application/vnd.docker.distribution.manifest.v2+json" \
     "http://TARGET:5000/v2/REPO_NAME/manifests/latest" \
     | grep -i "docker-content-digest" | awk '{print $2}' | tr -d '\r')

   # Test delete (DO NOT execute unless authorized to modify)
   # curl -X DELETE "http://TARGET:5000/v2/REPO_NAME/manifests/${DIGEST}"
   echo "Delete capability check: digest=$DIGEST"
   ```

2. Check for image push capability:
   ```bash
   # Test by checking if POST to blobs/uploads returns 202
   curl -s -o /dev/null -w "%{http_code}" -X POST \
     "http://TARGET:5000/v2/test-write-check/blobs/uploads/"
   # 202 = push allowed, 401/403 = denied
   ```

3. Check registry configuration exposure:
   ```bash
   curl -s "http://TARGET:5000/debug/vars" | jq .
   curl -s "http://TARGET:5000/debug/health" | jq .
   curl -s "http://TARGET:5000/metrics"
   ```

4. Check for Docker Hub organization images:
   ```bash
   curl -s "https://hub.docker.com/v2/repositories/TARGET_ORG/?page_size=100" \
     | jq '.results[] | "\(.name) - \(.pull_count) pulls - \(.last_updated)"'
   ```

5. Enumerate Docker Hub organization members:
   ```bash
   curl -s "https://hub.docker.com/v2/orgs/TARGET_ORG/members/?page_size=100" \
     | jq '.results[].username'
   ```

6. Generate registry assessment report:
   ```bash
   echo "=== Container Registry Assessment ===" > registry-report.txt
   echo "Target: TARGET:5000" >> registry-report.txt
   echo "Anonymous Access: YES/NO" >> registry-report.txt
   echo "Repositories Found: $(wc -l < registry-repos.txt)" >> registry-report.txt
   echo "" >> registry-report.txt
   echo "Repositories:" >> registry-report.txt
   cat registry-repos.txt >> registry-report.txt
   echo "" >> registry-report.txt
   echo "Critical Findings:" >> registry-report.txt
   echo "- Images with exposed secrets" >> registry-report.txt
   echo "- Images with critical CVEs" >> registry-report.txt
   ```

## Quick Reference

| Task                       | Command / Tool                                          |
|----------------------------|---------------------------------------------------------|
| Registry discovery         | `nmap -sV -p 5000,8080,443 TARGET_RANGE`              |
| Anonymous access test      | `curl http://TARGET:5000/v2/`                           |
| List repositories          | `curl http://TARGET:5000/v2/_catalog`                   |
| List tags                  | `curl http://TARGET:5000/v2/REPO/tags/list`            |
| Inspect image (skopeo)     | `skopeo inspect docker://TARGET:5000/REPO:TAG`         |
| Pull image                 | `docker pull TARGET:5000/REPO:TAG`                      |
| Analyze layers             | `dive TARGET:5000/REPO:TAG`                             |
| Vulnerability scan         | `trivy image TARGET:5000/REPO:TAG`                      |
| Extract env vars           | Config blob `jq '.config.Env[]'`                       |
| Docker Hub search          | `curl hub.docker.com/v2/repositories/ORG/`             |

## Constraints

- Pulling large container images consumes significant bandwidth and disk space.
- Anonymous registry access is a critical finding; report immediately.
- Image analysis may reveal proprietary source code; handle with appropriate confidentiality.
- Do not push or delete images from registries unless explicitly authorized.
- Some registries require token-based authentication (Bearer tokens from token service).
- Private registries behind VPNs or firewalls may not be reachable externally.
- Docker Hub rate-limits anonymous pulls (100 pulls/6 hours per IP).
- Container image vulnerabilities (Trivy output) should be prioritized by exploitability.
- Secrets found in image layers persist even if deleted in later layers; this is by design.
- Harbor, Nexus, and JFrog have different API structures; adapt queries accordingly.
- Registry debug/metrics endpoints may expose internal configuration details.
- Document all repositories and images accessed for the engagement report.
