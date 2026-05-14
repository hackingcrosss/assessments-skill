---
name: github-secret-scanning
description: >
  GitHub dorking for secrets, truffleHog for git history scanning, gitleaks, git-secrets, GitDorker,
  finding API keys/passwords/tokens in public repos, Gitrob, scanning org repositories.
  Use when searching for exposed secrets, API keys, or credentials in public code repositories.
---

# GitHub Secret Scanning

## Purpose

Developers frequently commit secrets, API keys, passwords, and tokens to public repositories.
Even when removed in subsequent commits, these secrets persist in git history. Organizations with
many repositories and contributors are especially vulnerable. This skill covers systematic
searching of GitHub for exposed credentials using dorking techniques, automated scanning tools,
and git history analysis. Discovered secrets can provide direct access to cloud infrastructure,
databases, internal services, and third-party integrations.

## Prerequisites

- **truffleHog**: `pip install truffleHog` or `pip install trufflehog`
- **gitleaks**: Download from GitHub releases (`github.com/gitleaks/gitleaks`)
- **git-secrets**: `git clone https://github.com/awslabs/git-secrets.git && cd git-secrets && make install`
- **GitDorker**: `git clone https://github.com/obheda12/GitDorker.git && pip install -r requirements.txt`
- **Gitrob**: `go install github.com/michenriksen/gitrob@latest`
- **GitHub CLI**: `sudo apt install gh`
- **GitHub Personal Access Token**: For API access (rate limits without it)
- **Python 3**: For custom scanning scripts
- **jq**: `sudo apt install jq`
- **Target organization/user**: GitHub usernames, organization names, or repository URLs

## Core Workflow

### Phase 1: GitHub Dorking (Manual Search)

Use GitHub's search syntax to find secrets in code, commits, and issues.

```bash
# GitHub search queries (use in github.com/search or via API)
# Replace <target-org> with the target organization or username

# AWS access keys
# Search: "AKIA" org:<target-org>
gh search code "AKIA" --owner <target-org> --json repository,path

# AWS secret keys in config files
# Search: "aws_secret_access_key" org:<target-org>
gh search code "aws_secret_access_key" --owner <target-org> --json repository,path

# Generic password patterns
# Search: "password" org:<target-org> filename:.env
gh search code "password" --owner <target-org> --filename .env --json repository,path

# API keys
# Search: "api_key" org:<target-org>
gh search code "api_key" --owner <target-org> --json repository,path

# Private keys
# Search: "BEGIN RSA PRIVATE KEY" org:<target-org>
gh search code "BEGIN RSA PRIVATE KEY" --owner <target-org> --json repository,path

# Database connection strings
# Search: "mongodb+srv://" org:<target-org>
# Search: "postgres://" org:<target-org>
# Search: "mysql://" org:<target-org>

# OAuth tokens
# Search: "client_secret" org:<target-org>
gh search code "client_secret" --owner <target-org> --json repository,path

# Service-specific tokens (Slack, GitHub, Stripe, SendGrid, Twilio, Firebase)
gh search code "xoxb-" --owner <target-org> --json repository,path
gh search code "ghp_" --owner <target-org> --json repository,path
gh search code "sk_live_" --owner <target-org> --json repository,path

# Search in specific file types and configuration files
# Search: "password" org:<target-org> extension:yml
# Search: "secret" org:<target-org> extension:json
# Search: org:<target-org> filename:config.json
# Search: org:<target-org> filename:settings.py
# Search: org:<target-org> filename:application.yml
# Search: org:<target-org> filename:.env.example
```

### Phase 2: GitDorker Automated Dorking

GitDorker automates GitHub dorking with a comprehensive set of dork patterns.

```bash
# GitDorker basic scan
python3 GitDorker.py -t <github-token> -d dorks/alldorksv3 -q <target-org> -o gitdorker-results.csv

# GitDorker with specific dork file
python3 GitDorker.py -t <github-token> -d dorks/medium_dorks.txt -q <target-org> -o gitdorker-results.csv

# GitDorker for specific domain
python3 GitDorker.py -t <github-token> -d dorks/alldorksv3 -q <target-domain> -o gitdorker-results.csv

# Custom dork file for target-specific terms
cat > custom-dorks.txt << 'DORKS'
"<target-domain>" password
"<target-domain>" api_key
"<target-domain>" secret
"<target-domain>" token
"<target-domain>" credentials
"<target-domain>" database_url
"<target-domain>" smtp
"<target-domain>" private_key
"<target-domain>" aws_access
"<target-domain>" jdbc
DORKS
python3 GitDorker.py -t <github-token> -d custom-dorks.txt -q "<target-org>" -o gitdorker-custom.csv
```

### Phase 3: Repository Enumeration

List and clone target organization repositories for offline scanning.

```bash
# List all public repos for organization
gh repo list <target-org> --public --limit 1000 --json name,url,updatedAt > org-repos.json

# List repos with details
gh repo list <target-org> --public --limit 1000 --json name,url,description,language,updatedAt | \
  jq -r '.[] | "\(.name)\t\(.language)\t\(.updatedAt)"' | sort -t$'\t' -k3 -r

# List repos for a user
gh repo list <target-user> --public --limit 500 --json name,url > user-repos.json

# Search for repos by topic
gh search repos "<target-name>" --json fullName,url,description | jq '.[] | .fullName'

# Clone all public repos for offline scanning
mkdir -p target-repos
jq -r '.[].url' org-repos.json | while read url; do
  repo_name=$(basename "$url")
  echo "Cloning: $repo_name"
  git clone --depth 1 "$url" "target-repos/$repo_name" 2>/dev/null
done

# Clone with full history (needed for history scanning)
jq -r '.[].url' org-repos.json | while read url; do
  repo_name=$(basename "$url")
  echo "Cloning (full): $repo_name"
  git clone "$url" "target-repos-full/$repo_name" 2>/dev/null
done

# Check for forked repos (may contain secrets from original)
gh repo list <target-org> --fork --limit 500 --json name,url,parent

# Check organization members for personal repos
gh api "orgs/<target-org>/members" --jq '.[].login' | while read member; do
  echo "=== $member ==="
  gh repo list "$member" --public --limit 100 --json name | jq -r '.[].name'
done > org-member-repos.txt

# Search gists
gh gist list --public --limit 100
gh search code "<target-domain>" --type code --json repository,path 2>/dev/null
```

### Phase 4: TruffleHog v3 Scanning

TruffleHog v3 scans git history for high-entropy strings and known secret patterns with optional live verification.

```bash
# TruffleHog v3 scan single repository (recommended: --only-verified for actionable results)
trufflehog git https://github.com/<target-org>/<repo>.git --only-verified

# TruffleHog scan with JSON output
trufflehog git https://github.com/<target-org>/<repo>.git --json > trufflehog-results.json

# TruffleHog scan local cloned repo (filesystem mode)
trufflehog filesystem target-repos-full/<repo>/

# TruffleHog scan GitHub organization (uses GitHub API)
trufflehog github --org <target-org>

# TruffleHog scan specific user
trufflehog github --user <target-user>

# TruffleHog scan with all detectors and verification
trufflehog git https://github.com/<target-org>/<repo>.git --only-verified --json > trufflehog-verified.json

# TruffleHog scan without verification (faster, more results)
trufflehog git https://github.com/<target-org>/<repo>.git --no-verification

# TruffleHog scan all org repos
jq -r '.[].url' org-repos.json | while read url; do
  echo "=== Scanning: $url ==="
  trufflehog git "$url" --no-verification --json 2>/dev/null
done > trufflehog-all-repos.json

# Parse TruffleHog JSON results
cat trufflehog-results.json | jq -r 'select(.Verified == true) | "\(.DetectorName): \(.Raw)"' 2>/dev/null
cat trufflehog-results.json | jq -r '"\(.SourceMetadata.Data.Git.repository) - \(.DetectorName) - Verified: \(.Verified)"' 2>/dev/null
```

### Phase 4b: Semgrep Secrets Scanning

Use semgrep with the secrets ruleset for static analysis-based secret detection.

```bash
# Semgrep scan with secrets ruleset
semgrep --config "p/secrets" target-repos/<repo>/

# Semgrep scan with JSON output
semgrep --config "p/secrets" target-repos/<repo>/ --json -o semgrep-secrets.json

# Semgrep scan multiple repos
for repo in target-repos/*/; do
  echo "=== Scanning: $(basename $repo) ==="
  semgrep --config "p/secrets" "$repo" --json 2>/dev/null
done > semgrep-all-repos.json

# Semgrep with specific secret patterns
semgrep --config "p/secrets" --config "p/owasp-top-ten" target-repos/<repo>/

# Parse semgrep results
cat semgrep-secrets.json | jq '.results[] | {rule: .check_id, file: .path, line: .start.line, snippet: .extra.lines}'
```

### Phase 5: Gitleaks Scanning

Gitleaks provides fast regex-based secret detection with customizable rules.

```bash
# Gitleaks scan remote repository
gitleaks detect --source https://github.com/<target-org>/<repo>.git --report-format json --report-path gitleaks-results.json

# Gitleaks scan local repository
gitleaks detect --source target-repos-full/<repo>/ --report-format json --report-path gitleaks-results.json

# Gitleaks verbose output
gitleaks detect --source target-repos-full/<repo>/ -v

# Gitleaks scan with custom config
cat > .gitleaks.toml << 'TOML'
[extend]
useDefault = true

[[rules]]
id = "target-internal-api"
description = "Target internal API key"
regex = '''<target-company>-api-[a-zA-Z0-9]{32}'''
tags = ["api", "target"]
TOML
gitleaks detect --source target-repos-full/<repo>/ --config .gitleaks.toml

# Gitleaks scan all repos in directory
for repo in target-repos-full/*/; do
  echo "=== Scanning: $(basename $repo) ==="
  gitleaks detect --source "$repo" --report-format json --report-path "gitleaks-$(basename $repo).json" 2>&1
done

# Gitleaks scan only recent commits
gitleaks detect --source target-repos-full/<repo>/ --log-opts="--since=2023-01-01"

# Parse gitleaks results
cat gitleaks-results.json | jq -r '.[] | "\(.RuleID): \(.File):\(.StartLine) - \(.Match | .[0:50])"'

# Count findings by rule
cat gitleaks-results.json | jq -r '.[].RuleID' | sort | uniq -c | sort -rn
```

### Phase 6: Commit History Analysis

Deep dive into git history for secrets removed in past commits.

```bash
# Search git log for secret-related commit messages
cd target-repos-full/<repo>/
git log --all --oneline | grep -iE "(secret|password|key|token|credential|api.key|remove.*secret|fix.*leak|oops|mistake)"

# Search all diffs in history
git log --all -p | grep -iE "(password|secret|api_key|token)\s*[:=]" | head -50

# Find large files added and then removed
git log --all --diff-filter=D --summary | grep -E "delete mode.*\.(env|pem|key|pfx|p12|json|yml)" | head -20

# Check for .env files in history
git log --all --full-history -- .env
git log --all --full-history -- .env.production
git log --all --full-history -- .env.local

# Recover deleted files
git log --all --full-history --diff-filter=D -- "*.env" | head -5
# Get the commit hash, then:
# git show <commit-hash>^:<filename>

# Search specific file history for secrets
git log -p -- config/database.yml | grep -iE "(password|secret)" | head -20

# Find commits that changed credential files
git log --all --full-history -- "**/credentials*" "**/secrets*" "**/.env*" "**/config.json" "**/application.yml"

# List files that were once tracked but are now gitignored
git ls-files --deleted | head -20

# Check .gitignore for hints about what secrets exist
cat .gitignore | grep -iE "(env|secret|key|credential|config|token)"

# Go back to working directory
cd -
```

### Phase 7: Secret Validation and Reporting

Verify discovered secrets and compile findings.

```bash
# AWS key validation
aws sts get-caller-identity --access-key-id <key-id> --secret-access-key <secret-key> 2>&1

# GitHub token validation
curl -sH "Authorization: token <ghp_token>" https://api.github.com/user | jq '.login'

# Slack token validation
curl -s "https://slack.com/api/auth.test" -H "Authorization: Bearer <xoxb-token>" | jq '.ok'

# Google API key test
curl -s "https://www.googleapis.com/oauth2/v1/tokeninfo?access_token=<token>" 2>/dev/null

# Stripe key validation
curl -s https://api.stripe.com/v1/charges -u <sk_live_key>: 2>&1 | head -5

# SendGrid validation
curl -s "https://api.sendgrid.com/v3/scopes" -H "Authorization: Bearer <SG_key>" | jq '.scopes' 2>/dev/null | head -5

# Compile findings report
echo "=== GitHub Secret Scanning Report ===" > secret-scan-report.txt
echo "Target Organization: <target-org>" >> secret-scan-report.txt
echo "Date: $(date)" >> secret-scan-report.txt
echo "Repositories Scanned: $(jq length org-repos.json)" >> secret-scan-report.txt
echo "" >> secret-scan-report.txt
echo "--- TruffleHog Findings ---" >> secret-scan-report.txt
echo "Total: $(cat trufflehog-results.json | jq -s length 2>/dev/null)" >> secret-scan-report.txt
echo "Verified: $(cat trufflehog-results.json | jq -s '[.[] | select(.Verified == true)] | length' 2>/dev/null)" >> secret-scan-report.txt
echo "" >> secret-scan-report.txt
echo "--- Gitleaks Findings ---" >> secret-scan-report.txt
echo "Total: $(cat gitleaks-results.json | jq length 2>/dev/null)" >> secret-scan-report.txt
cat gitleaks-results.json | jq -r '.[].RuleID' 2>/dev/null | sort | uniq -c | sort -rn >> secret-scan-report.txt
```

## Quick Reference

| Task | Command |
|------|---------|
| GitHub dork (AWS keys) | `gh search code "AKIA" --owner <org>` |
| GitDorker automated | `python3 GitDorker.py -t <token> -d dorks/alldorksv3 -q <org>` |
| List org repos | `gh repo list <org> --public --limit 1000` |
| TruffleHog verified scan | `trufflehog git https://github.com/<org>/<repo>.git --only-verified` |
| TruffleHog org scan | `trufflehog github --org <org>` |
| Semgrep secrets | `semgrep --config "p/secrets" repo/` |
| Gitleaks scan | `gitleaks detect --source <repo-path>` |
| Git history search | `git log --all -p \| grep -iE "password\|secret"` |
| Recover deleted file | `git show <commit>^:<filename>` |
| AWS key validation | `aws sts get-caller-identity` |
| Slack token test | `curl -s slack.com/api/auth.test -H "Authorization: Bearer <token>"` |

## Constraints

- **GitHub API rate limits**: Authenticated requests: 5000/hour; unauthenticated: 60/hour
- **Search limitations**: GitHub code search has restrictions on special characters and query length
- **Repository access**: Only public repositories are searchable without organization membership
- **Git history depth**: Shallow clones miss historical secrets; use full clones for thorough scanning
- **False positives**: Entropy-based detection produces many false positives; verify all findings
- **Secret rotation**: Discovering a secret does not mean it is still valid; always verify
- **Responsible disclosure**: Report discovered secrets to the organization through proper channels
- **Legal scope**: Only scan repositories belonging to or explicitly associated with the target organization
- **Token security**: Store your GitHub personal access token securely; it has access to the API
- **Large organizations**: Scanning hundreds of repos takes time; prioritize recently updated repos
- **Archived repos**: Do not overlook archived repositories; they often contain unmaintained secrets
- **Fork chains**: Secrets may propagate through forks; check upstream and downstream forks
