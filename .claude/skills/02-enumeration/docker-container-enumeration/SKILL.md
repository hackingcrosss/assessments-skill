---
name: docker-container-enumeration
description: >
  Enumerate Docker containers and Docker API access including socket access testing,
  container listing, image inspection, volume mounting, environment variable extraction,
  and container network analysis. Use when enumerating Docker containers or testing
  Docker API access.
---

# Docker Container Enumeration

## Purpose

Systematically enumerate Docker environments to discover running containers, exposed APIs,
mounted volumes, stored credentials, network configurations, and misconfigurations that
could lead to container escape, lateral movement, or host compromise.

## Prerequisites

- **Tools**: docker CLI, curl, nmap, deepce, CDK (Container pentest toolkit), jq
- **Access**: Network access to Docker host or shell inside a container
- **Scope**: Written authorization to enumerate the target Docker environment
- **Configuration**: Docker client installed or API endpoint identified

## Core Workflow

### Phase 1 - Docker Socket and API Discovery

1. Check for exposed Docker socket locally:
   ```bash
   ls -la /var/run/docker.sock
   ls -la /run/docker.sock
   find / -name "docker.sock" 2>/dev/null
   ```

2. Test Docker socket access:
   ```bash
   curl --unix-socket /var/run/docker.sock http://localhost/version
   curl --unix-socket /var/run/docker.sock http://localhost/info
   ```

3. Scan for remotely exposed Docker API:
   ```bash
   nmap -sS -p 2375,2376,2377,4243,4244 TARGET_RANGE --open -oG docker-api.txt
   ```

4. Test remote Docker API (unauthenticated):
   ```bash
   curl -s http://TARGET_IP:2375/version | jq .
   curl -s http://TARGET_IP:2375/info | jq .
   curl -s https://TARGET_IP:2376/version --insecure | jq .
   ```

5. Verify Docker context from inside a container:
   ```bash
   cat /proc/1/cgroup 2>/dev/null
   cat /.dockerenv 2>/dev/null && echo "Inside Docker container"
   cat /proc/self/mountinfo | grep docker
   ```

### Phase 2 - Container Enumeration

1. List all containers (running and stopped):
   ```bash
   docker ps -a --no-trunc
   docker ps -a --format "table {{.ID}}\t{{.Image}}\t{{.Status}}\t{{.Ports}}\t{{.Names}}"
   ```

2. Via API without docker client:
   ```bash
   curl -s --unix-socket /var/run/docker.sock http://localhost/containers/json?all=true | jq .
   curl -s http://TARGET_IP:2375/containers/json?all=true | jq '.[] | {Id:.Id[:12], Image:.Image, State:.State, Ports:.Ports}'
   ```

3. Get detailed container inspection:
   ```bash
   docker inspect CONTAINER_ID
   docker inspect --format '{{json .Config.Env}}' CONTAINER_ID | jq .
   docker inspect --format '{{json .Mounts}}' CONTAINER_ID | jq .
   docker inspect --format '{{json .NetworkSettings.Networks}}' CONTAINER_ID | jq .
   ```

4. Check container capabilities and security options:
   ```bash
   docker inspect --format '{{json .HostConfig.CapAdd}}' CONTAINER_ID
   docker inspect --format '{{json .HostConfig.CapDrop}}' CONTAINER_ID
   docker inspect --format '{{json .HostConfig.SecurityOpt}}' CONTAINER_ID
   docker inspect --format '{{json .HostConfig.Privileged}}' CONTAINER_ID
   ```

5. Check for privileged containers:
   ```bash
   for cid in $(docker ps -q); do
     priv=$(docker inspect --format '{{.HostConfig.Privileged}}' "$cid")
     name=$(docker inspect --format '{{.Name}}' "$cid")
     echo "$name: Privileged=$priv"
   done
   ```

### Phase 3 - Image Enumeration and Inspection

1. List all images:
   ```bash
   docker images --no-trunc
   docker images --format "table {{.Repository}}\t{{.Tag}}\t{{.Size}}\t{{.CreatedAt}}"
   ```

2. Inspect image layers and history:
   ```bash
   docker history IMAGE_NAME --no-trunc
   docker inspect IMAGE_NAME | jq '.[0].Config'
   ```

3. Search for secrets in image layers:
   ```bash
   docker history --no-trunc IMAGE_NAME | grep -iE 'password|secret|key|token|api_key'
   docker save IMAGE_NAME -o /tmp/image.tar
   mkdir -p /tmp/image_layers && tar xf /tmp/image.tar -C /tmp/image_layers
   find /tmp/image_layers -name "*.tar" -exec tar tf {} \; | grep -iE 'password|key|secret|\.env|\.pem|\.key'
   ```

4. Check for images from untrusted registries:
   ```bash
   docker images --format '{{.Repository}}:{{.Tag}}' | sort -u
   ```

5. Via API:
   ```bash
   curl -s --unix-socket /var/run/docker.sock http://localhost/images/json | jq '.[] | {Id:.Id[:12], RepoTags:.RepoTags, Size:.Size}'
   ```

### Phase 4 - Environment Variable Extraction

1. Extract environment variables from running containers:
   ```bash
   for cid in $(docker ps -q); do
     name=$(docker inspect --format '{{.Name}}' "$cid")
     echo "=== $name ==="
     docker inspect --format '{{range .Config.Env}}{{println .}}{{end}}' "$cid"
   done
   ```

2. Search for sensitive environment variables:
   ```bash
   for cid in $(docker ps -q); do
     name=$(docker inspect --format '{{.Name}}' "$cid")
     docker inspect --format '{{range .Config.Env}}{{println .}}{{end}}' "$cid" | \
       grep -iE 'password|secret|key|token|database|redis|mongo|mysql|postgres|api' && \
       echo "^^^ Found in $name"
   done
   ```

3. Check environment via process listing (from host):
   ```bash
   docker exec CONTAINER_ID env
   docker exec CONTAINER_ID printenv
   docker exec CONTAINER_ID cat /proc/1/environ 2>/dev/null | tr '\0' '\n'
   ```

4. Check for Docker secrets mounted as files:
   ```bash
   docker exec CONTAINER_ID ls -la /run/secrets/ 2>/dev/null
   docker exec CONTAINER_ID find / -path "/run/secrets/*" -exec cat {} \; 2>/dev/null
   ```

### Phase 5 - Volume and Mount Analysis

1. List all volumes:
   ```bash
   docker volume ls
   docker volume inspect VOLUME_NAME
   ```

2. Check for sensitive host mounts:
   ```bash
   for cid in $(docker ps -q); do
     name=$(docker inspect --format '{{.Name}}' "$cid")
     echo "=== $name ==="
     docker inspect --format '{{range .Mounts}}{{.Type}} {{.Source}} -> {{.Destination}} (RW={{.RW}}){{"\n"}}{{end}}' "$cid"
   done
   ```

3. Identify dangerous mount patterns:
   ```bash
   docker inspect --format '{{range .Mounts}}{{.Source}}{{"\n"}}{{end}}' $(docker ps -q) | \
     grep -E '^/$|^/etc|^/var/run/docker|^/root|^/home' | sort -u
   ```

4. Check for Docker socket mounted inside containers:
   ```bash
   for cid in $(docker ps -q); do
     docker inspect --format '{{range .Mounts}}{{if eq .Destination "/var/run/docker.sock"}}DOCKER SOCKET MOUNTED in {{$.Name}}{{end}}{{end}}' "$cid"
   done
   ```

5. Via API:
   ```bash
   curl -s --unix-socket /var/run/docker.sock http://localhost/volumes | jq '.Volumes[] | {Name:.Name, Mountpoint:.Mountpoint, Driver:.Driver}'
   ```

### Phase 6 - Network Enumeration

1. List Docker networks:
   ```bash
   docker network ls
   docker network inspect NETWORK_NAME
   ```

2. Map container-to-network associations:
   ```bash
   for net in $(docker network ls --format '{{.Name}}'); do
     echo "=== Network: $net ==="
     docker network inspect "$net" --format '{{range $k,$v := .Containers}}{{$k}} {{$v.Name}} {{$v.IPv4Address}}{{"\n"}}{{end}}'
   done
   ```

3. Check for host network mode:
   ```bash
   for cid in $(docker ps -q); do
     netmode=$(docker inspect --format '{{.HostConfig.NetworkMode}}' "$cid")
     name=$(docker inspect --format '{{.Name}}' "$cid")
     [ "$netmode" = "host" ] && echo "HOST NETWORK: $name"
   done
   ```

4. Enumerate exposed ports:
   ```bash
   docker ps --format "{{.Names}}: {{.Ports}}"
   docker inspect --format '{{json .NetworkSettings.Ports}}' CONTAINER_ID | jq .
   ```

5. Check inter-container connectivity:
   ```bash
   docker exec CONTAINER_ID cat /etc/hosts
   docker exec CONTAINER_ID cat /etc/resolv.conf
   docker exec CONTAINER_ID ping -c 1 OTHER_CONTAINER_IP 2>/dev/null
   ```

### Phase 7 - Docker Compose and Swarm Enumeration

1. Check for Docker Compose configurations:
   ```bash
   find / -name "docker-compose*.yml" -o -name "docker-compose*.yaml" 2>/dev/null
   docker inspect --format '{{index .Config.Labels "com.docker.compose.project"}}' CONTAINER_ID
   ```

2. Check Docker Swarm status:
   ```bash
   docker info 2>/dev/null | grep -A5 "Swarm"
   docker node ls 2>/dev/null
   docker service ls 2>/dev/null
   docker stack ls 2>/dev/null
   ```

3. Enumerate Swarm secrets and configs:
   ```bash
   docker secret ls 2>/dev/null
   docker config ls 2>/dev/null
   ```

4. Run automated container escape checks:
   ```bash
   # deepce - Docker Enumeration, Escalation of Privileges and Container Escapes
   curl -sL https://github.com/stealthcopter/deepce/raw/main/deepce.sh -o /tmp/deepce.sh
   chmod +x /tmp/deepce.sh && /tmp/deepce.sh
   ```

5. Check Docker daemon configuration:
   ```bash
   docker system info
   cat /etc/docker/daemon.json 2>/dev/null
   ```

## Quick Reference

| Test                     | Command                                                         |
|--------------------------|-----------------------------------------------------------------|
| Socket access            | `curl --unix-socket /var/run/docker.sock http://localhost/info`  |
| Remote API               | `curl -s http://TARGET:2375/version`                            |
| List containers          | `docker ps -a --no-trunc`                                       |
| Inspect container        | `docker inspect CONTAINER_ID`                                   |
| Container env vars       | `docker inspect --format '{{.Config.Env}}' CID`                 |
| Container mounts         | `docker inspect --format '{{.Mounts}}' CID`                     |
| Container caps           | `docker inspect --format '{{.HostConfig.CapAdd}}' CID`          |
| Privileged check         | `docker inspect --format '{{.HostConfig.Privileged}}' CID`      |
| List networks            | `docker network ls`                                             |
| Image history            | `docker history --no-trunc IMAGE`                               |

## Constraints

- Only enumerate Docker environments within the defined engagement scope
- Do not start, stop, or remove containers unless explicitly authorized
- Do not pull or push images to registries without approval
- Avoid running containers with `--privileged` unless testing container escape scenarios
- Do not mount sensitive host paths (/, /etc, /root) into new containers without authorization
- Report exposed Docker APIs and sockets immediately as critical findings
- Clean up any files extracted during image layer analysis
- Do not modify running container configurations or environment variables
- Treat extracted credentials as sensitive -- do not include raw values in reports
