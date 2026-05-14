---
name: ci-cd-pipeline-recon
description: >
  Jenkins/GitLab CI/GitHub Actions/CircleCI exposure detection, unauthenticated
  Jenkins console discovery, build log analysis, artifact enumeration, pipeline
  configuration exposure. Use when discovering exposed CI/CD systems or build
  infrastructure.
---

# CI/CD Pipeline Reconnaissance

## Purpose

Identify and enumerate exposed CI/CD systems across a target organization. CI/CD
pipelines frequently contain hardcoded credentials, internal hostnames, deployment
keys, API tokens, and infrastructure details leaked through build logs and artifacts.
Misconfigured systems may allow unauthenticated access to build consoles, source
code, or artifact repositories.

## Prerequisites

- **Tools**: nmap, curl, httpx, nuclei, gobuster, ffuf, jq, git
- **Wordlists**: SecLists CI/CD paths, custom Jenkins/GitLab wordlists
- **Access**: Network connectivity to target infrastructure
- **Scope**: Written authorization covering CI/CD system discovery

## Core Workflow

### Phase 1 - Identify CI/CD Endpoints

Discover CI/CD systems through DNS enumeration, port scanning, and path brute-forcing.

```bash
# Scan common CI/CD ports
nmap -sV -p 8080,8443,443,80,9090,3000,4000,8000,8888 -iL targets.txt -oA cicd-scan

# Probe known CI/CD subdomains
for sub in jenkins ci cd build gitlab drone bamboo circleci teamcity actions concourse; do
  host "${sub}.${TARGET_DOMAIN}" | grep -v "not found"
done

# HTTP probing discovered hosts for CI/CD fingerprints
httpx -l cicd-hosts.txt -title -tech-detect -status-code -o cicd-http-probe.txt

# Directory brute-force for CI/CD paths
ffuf -u "https://${TARGET}/FUZZ" -w /usr/share/seclists/Discovery/Web-Content/CISCOPaths.txt \
  -mc 200,301,302,403 -o cicd-paths.json -of json
```

### Phase 2 - Jenkins Reconnaissance

Enumerate Jenkins instances for unauthenticated access and information disclosure.

```bash
# Check for unauthenticated Jenkins access
curl -sk "https://${JENKINS_URL}/api/json?pretty=true" | jq .

# Enumerate Jenkins jobs without authentication
curl -sk "https://${JENKINS_URL}/api/json?tree=jobs[name,url,color]&pretty=true" | jq '.jobs[]'

# Check for exposed Jenkins Script Console
curl -sk -o /dev/null -w "%{http_code}" "https://${JENKINS_URL}/script"

# Enumerate Jenkins users via people API
curl -sk "https://${JENKINS_URL}/asynchPeople/api/json?pretty=true" | jq '.users[].user.fullName'

# Check Jenkins version from headers
curl -sIk "https://${JENKINS_URL}" | grep -i "x-jenkins"

# Retrieve build console output for a specific job
curl -sk "https://${JENKINS_URL}/job/${JOB_NAME}/lastBuild/consoleText"

# Enumerate Jenkins credentials (if accessible)
curl -sk "https://${JENKINS_URL}/credentials/api/json?pretty=true" | jq .

# Check for Jenkins CLI availability
curl -sk "https://${JENKINS_URL}/jnlpJars/jenkins-cli.jar" -o /dev/null -w "%{http_code}"

# Nuclei scan for Jenkins vulnerabilities
nuclei -u "https://${JENKINS_URL}" -tags jenkins -o jenkins-nuclei.txt
```

### Phase 3 - GitLab CI Reconnaissance

Enumerate GitLab instances for exposed repositories, pipelines, and CI configuration.

```bash
# Check GitLab instance version
curl -sk "https://${GITLAB_URL}/api/v4/version" | jq .

# List public projects
curl -sk "https://${GITLAB_URL}/api/v4/projects?visibility=public&per_page=100" | jq '.[].path_with_namespace'

# Enumerate public CI/CD pipelines
curl -sk "https://${GITLAB_URL}/api/v4/projects/${PROJECT_ID}/pipelines?per_page=100" | jq .

# Retrieve .gitlab-ci.yml from public repos
curl -sk "https://${GITLAB_URL}/api/v4/projects/${PROJECT_ID}/repository/files/.gitlab-ci.yml/raw?ref=main"

# Check for GitLab CI job artifacts
curl -sk "https://${GITLAB_URL}/api/v4/projects/${PROJECT_ID}/jobs?per_page=100" | jq '.[].artifacts_file'

# Download job artifacts
curl -sk "https://${GITLAB_URL}/api/v4/projects/${PROJECT_ID}/jobs/${JOB_ID}/artifacts" -o artifacts.zip

# Enumerate GitLab runners
curl -sk "https://${GITLAB_URL}/api/v4/runners?per_page=100" | jq .

# Check for exposed snippets
curl -sk "https://${GITLAB_URL}/api/v4/snippets?visibility=public&per_page=100" | jq '.[].title'
```

### Phase 4 - GitHub Actions Reconnaissance

Analyze GitHub Actions workflows and exposed secrets patterns.

```bash
# Clone target repository and inspect workflows
git clone "https://github.com/${ORG}/${REPO}.git" --depth 1
ls -la "${REPO}/.github/workflows/"

# Search workflow files for secrets references
grep -rn "secrets\.\|env\.\|GITHUB_TOKEN\|API_KEY\|PASSWORD\|TOKEN" "${REPO}/.github/workflows/"

# Check for self-hosted runner indicators
grep -rn "runs-on:.*self-hosted" "${REPO}/.github/workflows/"

# Enumerate public workflow runs via API
curl -sH "Accept: application/vnd.github.v3+json" \
  "https://api.github.com/repos/${ORG}/${REPO}/actions/runs?per_page=30" | jq '.workflow_runs[].name'

# Download workflow run logs
curl -sH "Accept: application/vnd.github.v3+json" \
  "https://api.github.com/repos/${ORG}/${REPO}/actions/runs/${RUN_ID}/logs" -o logs.zip

# Check for GitHub Actions artifacts
curl -sH "Accept: application/vnd.github.v3+json" \
  "https://api.github.com/repos/${ORG}/${REPO}/actions/artifacts?per_page=30" | jq '.artifacts[].name'

# Search for workflow dispatch triggers (potential abuse vectors)
grep -rn "workflow_dispatch\|repository_dispatch" "${REPO}/.github/workflows/"
```

### Phase 5 - CircleCI and Other Systems

Enumerate CircleCI, Travis CI, Drone, and other CI/CD platforms.

```bash
# CircleCI: Check for exposed config
curl -sk "https://circleci.com/api/v1.1/project/github/${ORG}/${REPO}?limit=20" | jq '.[].build_url'

# Check for .circleci/config.yml in repository
curl -sk "https://raw.githubusercontent.com/${ORG}/${REPO}/main/.circleci/config.yml"

# Travis CI: Check for exposed builds
curl -sH "Travis-API-Version: 3" "https://api.travis-ci.com/repo/${ORG}%2F${REPO}/builds?limit=10" | jq .

# Check for .travis.yml exposure
curl -sk "https://raw.githubusercontent.com/${ORG}/${REPO}/main/.travis.yml"

# Drone CI: Probe for exposed instances
curl -sk "https://${DRONE_URL}/api/repos/${ORG}/${REPO}" | jq .

# TeamCity: Check for guest access
curl -sk "https://${TEAMCITY_URL}/guestAuth/app/rest/projects" -H "Accept: application/json" | jq .

# Bamboo: Check for exposed REST API
curl -sk "https://${BAMBOO_URL}/rest/api/latest/project.json" | jq .
```

### Phase 6 - Build Log and Artifact Analysis

Mine build logs and artifacts for sensitive information.

```bash
# Search build logs for secrets patterns
grep -iE "(password|secret|token|api[_-]?key|private[_-]?key|aws_access|aws_secret)" build-logs/*.txt

# Search for internal hostnames and IPs
grep -oE '([0-9]{1,3}\.){3}[0-9]{1,3}' build-logs/*.txt | sort -u
grep -oE '[a-zA-Z0-9.-]+\.internal\.[a-zA-Z]+' build-logs/*.txt | sort -u

# Search for database connection strings
grep -iE "(jdbc:|mongodb://|postgres://|mysql://|redis://)" build-logs/*.txt

# Extract environment variables from logs
grep -oE '[A-Z_]{3,}=[^ ]+' build-logs/*.txt | sort -u

# Analyze downloaded artifacts for sensitive files
unzip -l artifacts.zip | grep -iE "(\.env|config|credential|secret|\.pem|\.key|\.p12)"

# Extract and search artifact contents
unzip artifacts.zip -d artifact-contents/
find artifact-contents/ -type f -exec grep -l -iE "(password|secret|token|key)" {} \;

# Check for Docker images in artifacts
find artifact-contents/ -name "*.tar" -exec tar tf {} \; | head -50
```

### Phase 7 - Pipeline Configuration Analysis

Analyze pipeline configurations for security weaknesses.

```bash
# Search for hardcoded credentials in pipeline configs
grep -rn -iE "(password|secret|token|api_key)" .github/workflows/ .gitlab-ci.yml .circleci/ Jenkinsfile

# Identify pipeline steps running as root or with elevated privileges
grep -rn -iE "(--privileged|docker\.sock|sudo |as root)" pipeline-configs/

# Check for insecure artifact storage
grep -rn -iE "(s3://|gs://|azure\.blob)" pipeline-configs/

# Identify pipeline injection vectors (user-controlled input in commands)
grep -rn -iE "(\$\{.*github\.event\.\|pull_request\.title\|issue\.title)" .github/workflows/

# Check for missing branch protections in pipeline triggers
grep -rn "push:" .github/workflows/ | grep -v "branches:"

# Identify shared runner usage (potential cross-tenant risks)
grep -rn "runs-on:" .github/workflows/ | grep -v "self-hosted"
```

## Quick Reference

| Target System | Default Port | Key Endpoint                  | Tool         |
|---------------|-------------|-------------------------------|--------------|
| Jenkins       | 8080        | /api/json, /script            | curl, nuclei |
| GitLab CI     | 443         | /api/v4/projects              | curl, jq     |
| GitHub Actions| 443         | /actions/runs API             | curl, gh CLI |
| CircleCI      | 443         | /api/v1.1/project             | curl         |
| TeamCity      | 8111        | /guestAuth/app/rest           | curl         |
| Drone CI      | 443         | /api/repos                    | curl         |
| Bamboo        | 8085        | /rest/api/latest              | curl         |
| Travis CI     | 443         | /repo/builds API              | curl         |
| Concourse     | 8080        | /api/v1/teams                 | curl, fly    |

| Sensitive Pattern        | Context                          |
|--------------------------|----------------------------------|
| `secrets.*`              | GitHub Actions secrets reference |
| `$CI_JOB_TOKEN`          | GitLab CI predefined variable    |
| `JENKINS_SECRET`         | Jenkins credential binding       |
| `CIRCLE_TOKEN`           | CircleCI API token               |
| `--privileged`           | Docker privileged mode in CI     |
| `docker.sock`            | Docker socket mount in pipeline  |

## Constraints

- Only test CI/CD systems explicitly listed in the scope of engagement
- Never execute code on discovered Jenkins Script Consoles without authorization
- Do not download or exfiltrate proprietary source code from build artifacts
- Avoid triggering builds or pipelines on production systems
- Rate-limit API requests to avoid disrupting CI/CD operations
- Report unauthenticated access to critical systems immediately
- Document all discovered credentials and report through secure channels
- Comply with the principle of least disruption to operational pipelines
