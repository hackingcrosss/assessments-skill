---
name: source-code-review-methodology
description: >
  White-box security review methodology including threat model-driven review,
  data flow tracing, authentication/authorization code review, input validation
  audit, secure configuration review, dependency analysis, code review
  checklists per language, and triage and severity assessment.
  Use when planning or conducting white-box source code security reviews.
---

# Source Code Review Methodology

## Purpose

Provide a structured methodology for conducting white-box security reviews of
application source code. Covers planning, threat model-driven prioritization,
language-specific review checklists, data flow analysis, and severity
assessment of code-level findings.

## Prerequisites

- Access to the application source code repository
- Build and deployment documentation
- Application architecture diagrams (or time to create them)
- Understanding of the application's purpose and threat model
- IDE or code analysis tooling configured for the target language
- SAST tools installed and configured (Semgrep, CodeQL, SonarQube, etc.)
- Knowledge of the primary programming language and frameworks used

## Core Workflow

### Phase 1 -- Planning and Scoping

Define the review scope and approach before reading code.

1. Gather context:
   - Application purpose and business criticality
   - Technology stack (language, framework, database, infrastructure)
   - Authentication and authorization model
   - Previous security assessments and known issues
   - Deployment model (cloud, on-premise, containerized)

2. Define review scope:
   ```
   | Component              | In Scope | Priority |
   |------------------------|----------|----------|
   | Authentication module  | Yes      | High     |
   | API endpoints          | Yes      | High     |
   | Payment processing     | Yes      | Critical |
   | Admin dashboard        | Yes      | High     |
   | Static content serving | No       | N/A      |
   | Third-party libraries  | Deps only| Medium   |
   ```

3. Choose review approach:
   - **Full review:** Line-by-line analysis of all in-scope code (thorough, time-intensive)
   - **Risk-based review:** Focus on high-risk components identified by threat modeling
   - **Diff review:** Review only changed code (for CI/CD integration or re-review)
   - **Hybrid:** SAST-assisted review with manual analysis of critical paths

4. Set up the review environment:
   ```
   # Clone the repository
   git clone <repo-url> && cd <repo>

   # Identify the tech stack
   find . -name "*.py" -o -name "*.js" -o -name "*.java" -o -name "*.go" \
     -o -name "*.rb" -o -name "*.php" -o -name "*.cs" | head -20

   # Count lines of code for effort estimation
   cloc --exclude-dir=node_modules,vendor,.git .
   ```

### Phase 2 -- Threat Model-Driven Review

Use threat modeling to prioritize code review areas.

1. Identify trust boundaries in the application:
   - External user input entry points (HTTP requests, file uploads, WebSockets)
   - Internal service boundaries (microservice calls, message queues)
   - Database interaction points
   - Third-party API integrations
   - Administrative interfaces

2. Map data flows through the application:
   ```
   User Input -> Controller/Route -> Validation -> Business Logic
     -> Data Access -> Database
     -> External API
     -> Response Rendering -> User Output
   ```

3. For each data flow, identify where security controls should exist:
   - Input validation (entry point)
   - Authentication (route/middleware)
   - Authorization (business logic)
   - Output encoding (rendering)
   - Logging (throughout)

4. Prioritize review targets based on threat model:
   ```
   | Entry Point          | Data Sensitivity | Threat Level | Review Priority |
   |----------------------|------------------|--------------|-----------------|
   | Login endpoint       | Credentials      | Critical     | P1              |
   | File upload          | User content     | High         | P1              |
   | User profile API     | PII              | High         | P1              |
   | Search functionality | Query parameters | Medium       | P2              |
   | Static pages         | None             | Low          | P3              |
   ```

### Phase 3 -- Automated Analysis (SAST)

Run static analysis tools to identify common vulnerability patterns.

1. Run Semgrep with security rules:
   ```
   # Install
   pip install semgrep

   # Run with OWASP rules
   semgrep scan --config "p/owasp-top-ten" .

   # Run with language-specific rules
   semgrep scan --config "p/python" .
   semgrep scan --config "p/javascript" .
   semgrep scan --config "p/java" .

   # Run with all security rules
   semgrep scan --config "p/security-audit" .
   ```

2. Run CodeQL (if configured):
   ```
   # Create database
   codeql database create codeql-db --language=python --source-root=.

   # Run security queries
   codeql database analyze codeql-db codeql/python-queries:codeql-suites/python-security-and-quality.qls \
     --format=sarif-latest --output=results.sarif
   ```

3. Run language-specific tools:
   ```
   # Python - Bandit
   bandit -r . -f json -o bandit_results.json

   # JavaScript/TypeScript - ESLint security plugin
   npx eslint --ext .js,.ts --rulesdir node_modules/eslint-plugin-security/rules .

   # Java - SpotBugs with FindSecBugs
   mvn com.github.spotbugs:spotbugs-maven-plugin:spotbugs \
     -Dspotbugs.plugins=findsecbugs-plugin

   # Go - gosec
   gosec -fmt=json -out=results.json ./...

   # PHP - Psalm with security plugin
   ./vendor/bin/psalm --taint-analysis

   # C# - Security Code Scan
   dotnet build /p:AdditionalAnalyzerSearchPaths=SecurityCodeScan
   ```

4. Run dependency vulnerability scanning:
   ```
   # Node.js
   npm audit --json > npm_audit.json

   # Python
   pip-audit --format json > pip_audit.json
   safety check --json > safety_results.json

   # Java
   mvn org.owasp:dependency-check-maven:check

   # General
   trivy fs --scanners vuln --format json -o trivy_results.json .
   ```

5. Triage SAST results -- filter false positives before manual review.

### Phase 4 -- Authentication and Authorization Review

Manually review authentication and authorization implementations.

1. Authentication code review checklist:
   - Password storage: verify bcrypt/scrypt/Argon2id with proper work factor
   - Session management: random session IDs, secure cookie flags, proper expiration
   - Token handling: JWT signature validation, algorithm enforcement, claim validation
   - MFA implementation: proper TOTP verification, bypass protection
   - Password reset: token expiration, single-use, secure delivery
   - Rate limiting: brute-force protection on login and reset endpoints
   - Account lockout: progressive delays, not permanent lockout

2. Authorization code review checklist:
   - Every endpoint has explicit authorization check
   - Authorization logic is centralized (not duplicated per endpoint)
   - Object-level authorization uses the authenticated user's context
   - Role-based access uses deny-by-default approach
   - No authorization decisions based on client-supplied role claims
   - Admin functions are segregated with additional verification

3. Common authorization patterns to search for:
   ```
   # Python/Django - missing @login_required or permission check
   grep -rn "def " views.py | grep -v "@login_required"

   # Java/Spring - missing @PreAuthorize
   grep -rn "@RequestMapping\|@GetMapping\|@PostMapping" | grep -v "@PreAuthorize"

   # Node.js/Express - routes without auth middleware
   grep -rn "router\.\(get\|post\|put\|delete\)" | grep -v "authenticate\|authorize"
   ```

### Phase 5 -- Input Validation and Injection Review

Trace user input from entry to use and verify validation at each step.

1. Identify all input sources:
   - HTTP parameters (query, body, headers, cookies)
   - File uploads (name, content, metadata)
   - WebSocket messages
   - URL path segments
   - Environment variables (if user-influenced)

2. Trace each input to its consumption point:
   ```
   Input -> Validation? -> Sanitization? -> Use in:
     - SQL query (SQL injection risk)
     - HTML output (XSS risk)
     - OS command (command injection risk)
     - File path (path traversal risk)
     - Template engine (SSTI risk)
     - LDAP query (LDAP injection risk)
     - XML parser (XXE risk)
     - Deserialization (RCE risk)
   ```

3. Search for dangerous patterns by language:

   **Python:**
   ```
   # SQL injection
   grep -rn "execute\|cursor\|query" | grep -v "parameterized\|%s\|?"
   grep -rn "f\".*SELECT\|f\".*INSERT\|f\".*UPDATE\|f\".*DELETE"

   # Command injection
   grep -rn "os\.system\|subprocess\.call\|subprocess\.Popen\|os\.popen"
   grep -rn "shell=True"

   # Deserialization
   grep -rn "pickle\.loads\|yaml\.load\|eval\("
   ```

   **JavaScript/Node.js:**
   ```
   # Command injection
   grep -rn "child_process\|exec(\|execSync\|spawn("

   # Eval injection
   grep -rn "eval(\|Function(\|setTimeout(\|setInterval(" | grep -v "node_modules"

   # Template injection
   grep -rn "\.innerHTML\|\.outerHTML\|document\.write"
   ```

   **Java:**
   ```
   # SQL injection
   grep -rn "createQuery\|createNativeQuery\|Statement\|executeQuery" | grep -v "PreparedStatement"

   # Deserialization
   grep -rn "ObjectInputStream\|readObject\|XMLDecoder"

   # Command injection
   grep -rn "Runtime\.getRuntime\|ProcessBuilder"
   ```

### Phase 6 -- Configuration and Secrets Review

Review application configuration for security issues.

1. Search for hardcoded secrets:
   ```
   # Generic secret patterns
   grep -rn "password\s*=\|secret\s*=\|api_key\s*=\|token\s*=" \
     --include="*.py" --include="*.js" --include="*.java" --include="*.go" .

   # AWS credentials
   grep -rn "AKIA[A-Z0-9]{16}" .

   # Private keys
   grep -rn "BEGIN.*PRIVATE KEY" .

   # Use truffleHog for git history
   trufflehog git file://. --json > secrets_scan.json

   # Use gitleaks
   gitleaks detect --source . --report-path gitleaks_report.json
   ```

2. Review configuration files:
   - Database connection strings (credentials, encryption in transit)
   - CORS configuration (overly permissive origins)
   - Session configuration (secure flags, timeout values)
   - Logging configuration (sensitive data in logs)
   - Debug/development settings enabled in production
   - Default credentials in configuration files

3. Review infrastructure as code:
   ```
   # Terraform
   tfsec .

   # CloudFormation
   cfn-lint template.yaml
   checkov -f template.yaml

   # Kubernetes
   kubesec scan deployment.yaml

   # Docker
   hadolint Dockerfile
   trivy config .
   ```

### Phase 7 -- Triage and Severity Assessment

Classify and prioritize findings for the report.

1. Finding classification:
   ```
   | Category        | Examples                                        |
   |-----------------|-------------------------------------------------|
   | Critical        | RCE, auth bypass, hardcoded admin credentials   |
   | High            | SQL injection, IDOR, privilege escalation        |
   | Medium          | XSS (reflected), CSRF, missing security headers |
   | Low             | Verbose errors, minor info disclosure            |
   | Informational   | Code quality issues, deprecated functions        |
   ```

2. For each finding, document:
   ```
   ## Finding: [TITLE]
   **File:** src/controllers/user.py:142
   **Severity:** High
   **Category:** SQL Injection
   **CWE:** CWE-89

   ### Vulnerable Code
   [code snippet with highlighted vulnerable line]

   ### Description
   [What the vulnerability is and how it can be exploited]

   ### Impact
   [What an attacker could achieve]

   ### Remediation
   [Specific code fix with example]

   ### Fixed Code
   [Corrected code snippet]
   ```

3. Verify findings are exploitable -- reduce false positives:
   - Trace the data flow to confirm untrusted input reaches the sink
   - Check if framework protections or middleware mitigate the issue
   - Verify the vulnerable code path is reachable from an external entry point
   - Confirm the finding is in production code, not test code

4. Calculate risk considering:
   - Exploitability (is untrusted input reachable?)
   - Impact (what damage could result?)
   - Data sensitivity (what data is at risk?)
   - Authentication requirement (does it require authentication?)
   - Network exposure (is it internet-facing?)

## Quick Reference

| Review Area | Key Search Patterns | Tools |
|-------------|--------------------|----|
| SQL Injection | String concatenation in queries | Semgrep, CodeQL, Bandit |
| XSS | Raw HTML output, innerHTML | Semgrep, ESLint-security |
| Command Injection | exec, system, popen, shell=True | Semgrep, Bandit, gosec |
| Deserialization | pickle, readObject, unserialize | Semgrep, SpotBugs |
| Hardcoded Secrets | password=, api_key=, AKIA | TruffleHog, gitleaks |
| Auth Issues | Missing auth decorators/middleware | Manual review |
| Dependencies | Known CVEs in libraries | npm audit, pip-audit, Trivy |
| Config | Debug mode, CORS, TLS | Manual + tfsec, checkov |

| Language | Primary SAST Tool | Secondary Tool |
|----------|-------------------|----------------|
| Python | Bandit | Semgrep, Pylint |
| JavaScript | ESLint + security | Semgrep, NodeJsScan |
| Java | SpotBugs + FindSecBugs | Semgrep, CodeQL |
| Go | gosec | Semgrep, staticcheck |
| PHP | Psalm (taint) | Semgrep, PHPStan |
| C# | Security Code Scan | Semgrep, Roslyn |
| Ruby | Brakeman | Semgrep |

## Constraints

- Source code review requires access to the full codebase -- partial access limits effectiveness
- SAST tools produce false positives -- always manually verify findings before reporting
- Code review findings may not be exploitable without runtime testing -- note assumptions
- Review scope must be clearly defined to manage time and expectations
- Secrets found in code must be reported immediately (not just in the final report)
- Avoid modifying the source code during review unless explicitly authorized
- Code review complements but does not replace dynamic testing (DAST/pentest)
- Language-specific expertise is important for accurate vulnerability identification
- Framework-specific protections may mitigate apparent vulnerabilities -- understand the framework
- Time-box the review to prevent scope creep -- focus on high-risk areas first
- Document all assumptions about data flow and trust boundaries
- Handle source code access with the same security as production credentials
