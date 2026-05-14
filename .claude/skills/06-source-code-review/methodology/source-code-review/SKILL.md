---
name: source-code-review
description: Static analysis and manual source code review methodology for identifying security vulnerabilities in application source code. Use when performing white-box security assessment, reviewing source code for vulnerabilities, running static analysis tools, identifying insecure coding patterns, or tracing user input from source to sink.
---

# Source Code Security Review Methodology

Structured approach for white-box security assessment combining manual code review techniques with automated static analysis to identify vulnerabilities across application source code.

---

## Phase 1: Initial Code Reconnaissance

### Understanding Application Structure

```bash
# Get a high-level overview of the project
find . -type f | sed 's|/[^/]*$|/|' | sort -u | head -50
tree -L 3 -I 'node_modules|vendor|.git|__pycache__|venv' .

# Count lines by language
cloc . --exclude-dir=node_modules,vendor,.git,venv

# Identify key frameworks and languages
cat package.json 2>/dev/null | jq '.dependencies, .devDependencies'
cat requirements.txt 2>/dev/null
cat Gemfile 2>/dev/null
cat pom.xml 2>/dev/null | grep -A1 '<artifactId>'
cat composer.json 2>/dev/null | jq '.require'
```

### Identifying Entry Points

```bash
# Find route definitions
# Express.js
rg "app\.(get|post|put|delete|patch|all|use)\(" --type js --type ts -n

# Flask/Django
rg "@app\.route\(|path\(|url\(" --type py -n
rg "urlpatterns" --type py -n

# Spring Boot
rg "@(Get|Post|Put|Delete|Patch|Request)Mapping" --type java -n

# Rails
rg "(get|post|put|delete|patch|resources|resource)\s" config/routes.rb -n

# PHP Laravel
rg "Route::(get|post|put|delete|patch|any|match)" --type php -n

# ASP.NET
rg "\[Http(Get|Post|Put|Delete|Patch)\]" --type cs -n
```

### Locating Configuration Files

```bash
# Find configuration and environment files
find . -name "*.env*" -o -name "*.config*" -o -name "*.yml" -o -name "*.yaml" \
  -o -name "*.ini" -o -name "*.conf" -o -name "*.properties" \
  -o -name "appsettings*.json" -o -name "web.config" | grep -v node_modules | grep -v .git

# Find authentication and authorization code
rg -l "auth|login|password|session|token|jwt|oauth" --type-add 'code:*.{py,js,ts,java,rb,php,cs,go}' --type code
```

### Mapping Authentication and Authorization

```bash
# Find auth middleware/decorators
rg "authenticate|authorize|isAuth|requireAuth|@login_required|before_action.*auth|[Aa]uthorize" -n --type-add 'code:*.{py,js,ts,java,rb,php,cs,go}' --type code

# Find role/permission checks
rg "role|permission|isAdmin|hasRole|can\(|ability|policy" -n --type-add 'code:*.{py,js,ts,java,rb,php,cs,go}' --type code
```

---

## Phase 2: Grep-Based Pattern Hunting

### Hardcoded Secrets

```bash
# API keys, passwords, tokens, secrets
rg -in "(api[_-]?key|apikey|secret[_-]?key|access[_-]?token|auth[_-]?token|password|passwd|credentials)\s*[:=]\s*['\"][^'\"]{8,}" --type-add 'code:*.{py,js,ts,java,rb,php,cs,go,yaml,yml,json,xml,properties,env}' --type code

# AWS keys
rg -n "(AKIA[0-9A-Z]{16}|['\"][0-9a-zA-Z/+]{40}['\"])" .

# Private keys
rg -rn "BEGIN (RSA |EC |DSA |OPENSSH )?PRIVATE KEY" .

# Connection strings
rg -in "(mongodb|mysql|postgres|redis|amqp|smtp)://[^\s\"']+" .

# JWT secrets
rg -in "(jwt[_-]?secret|token[_-]?secret|signing[_-]?key)\s*[:=]" .
```

### SQL Injection Patterns

```bash
# String concatenation in SQL queries (all languages)
rg -n "(\"|')\s*\+\s*.*\s*\+\s*(\"|').*([Ss][Ee][Ll][Ee][Cc][Tt]|[Ii][Nn][Ss][Ee][Rr][Tt]|[Uu][Pp][Dd][Aa][Tt][Ee]|[Dd][Ee][Ll][Ee][Tt][Ee])" .

# PHP-specific SQL injection
rg -n 'mysql_query\(.*\$|mysqli_query\(.*\$|->query\(.*\$' --type php

# Python string formatting in SQL
rg -n '(execute|cursor\.execute)\(.*(%s|%d|\.format\(|f")' --type py

# Java string concatenation in SQL
rg -n '(executeQuery|executeUpdate|prepareStatement)\(.*\+' --type java

# C# string concatenation in SQL
rg -n 'SqlCommand\(.*\+|ExecuteReader\(.*\+' --type cs
```

### Language-Specific Dangerous Functions

#### PHP
```bash
rg -n "eval\(|exec\(|system\(|passthru\(|shell_exec\(|popen\(|proc_open\(|pcntl_exec\(" --type php
rg -n "unserialize\(|simplexml_load_string\(" --type php
rg -n "include\(.*\\\$|require\(.*\\\$|include_once\(.*\\\$|require_once\(.*\\\$" --type php
rg -n "file_get_contents\(.*\\\$|fopen\(.*\\\$|readfile\(.*\\\$|file\(.*\\\$" --type php
rg -n "preg_replace\(.*/e" --type php
rg -n "extract\(|parse_str\(" --type php
rg -n "header\(.*\\\$|setcookie\(.*\\\$" --type php
rg -n "echo\s+\\\$|print\s+\\\$|die\(.*\\\$" --type php
```

#### Python
```bash
rg -n "eval\(|exec\(|compile\(" --type py
rg -n "subprocess\.(call|run|Popen|check_output)\(.*shell\s*=\s*True" --type py
rg -n "os\.(system|popen|exec)" --type py
rg -n "pickle\.(loads|load)\(|yaml\.load\(|yaml\.unsafe_load\(" --type py
rg -n "__import__\(|importlib\.import_module\(" --type py
rg -n "render_template_string\(|Markup\(.*\\\$|Jinja2\(.*autoescape\s*=\s*False" --type py
rg -n "open\(.*\+.*request\." --type py
rg -n "hashlib\.md5\(|hashlib\.sha1\(" --type py
```

#### Java
```bash
rg -n "Runtime\.getRuntime\(\)\.exec\(|ProcessBuilder\(" --type java
rg -n "ObjectInputStream|readObject\(|XMLDecoder\(" --type java
rg -n "InitialContext\(\)|lookup\(.*\\\$|javax\.naming" --type java
rg -n "expression\.getValue\(|SpelExpressionParser" --type java
rg -n "ScriptEngine.*eval\(" --type java
rg -n "\.createQuery\(.*\+|\.createNativeQuery\(.*\+" --type java
rg -n "RequestDispatcher.*getParameter\(|forward\(.*getParameter" --type java
rg -n "addHeader\(.*getParameter\(|setHeader\(.*getParameter\(" --type java
```

#### Node.js / JavaScript
```bash
rg -n "eval\(|Function\(|setTimeout\([^,]*\+|setInterval\([^,]*\+" --type js --type ts
rg -n "child_process|\.exec\(|\.spawn\(|\.execSync\(|\.execFile\(" --type js --type ts
rg -n "deserialize\(|unserialize\(|node-serialize" --type js --type ts
rg -n "\.innerHTML\s*=|\.outerHTML\s*=|document\.write\(" --type js --type ts
rg -n "res\.redirect\(.*req\." --type js --type ts
rg -n "mongoose.*\\\$where|\.find\(.*\\\$" --type js --type ts
rg -n "require\(.*\+|require\(.*req\." --type js --type ts
```

#### C# / .NET
```bash
rg -n "Process\.Start\(|ProcessStartInfo\(" --type cs
rg -n "BinaryFormatter|SoapFormatter|ObjectStateFormatter|NetDataContractSerializer|LosFormatter" --type cs
rg -n "Deserialize\(|ReadObject\(" --type cs
rg -n "SqlCommand\(.*\+|SqlDataAdapter\(.*\+" --type cs
rg -n "Html\.Raw\(|@Html\.Raw\(" --type cs
rg -n "Response\.Redirect\(.*Request\[" --type cs
rg -n "XmlDocument\(\)|XmlReader\.Create\(" --type cs
```

---

## Phase 3: SAST Tools

### Semgrep

```bash
# OWASP Top 10 and security-focused rulesets
semgrep --config=p/owasp-top-ten .
semgrep --config=p/security-audit .
semgrep --config=p/secrets .

# Language-specific security rules
semgrep --config=p/python .
semgrep --config=p/javascript .
semgrep --config=p/java .

# JSON output for processing
semgrep --config=p/owasp-top-ten --json . | jq '.results[] | {check_id: .check_id, path: .path, line: .start.line, message: .extra.message, severity: .extra.severity}'

# Custom rule for specific pattern
semgrep --pattern 'eval($X)' --lang python .
```

### CodeQL

```bash
# Create CodeQL database and run security queries
codeql database create codeql-db --language=javascript --source-root=.
codeql database analyze codeql-db codeql/javascript-queries:Security --format=sarif-latest --output=codeql-results.sarif
```

### Language-Specific SAST Tools

```bash
# Python - Bandit
bandit -r . -f json -o bandit-results.json
bandit -r . --severity-level high

# Ruby/Rails - Brakeman
brakeman --no-pager --run-all-checks

# PHP - PHPStan + Psalm taint analysis
phpstan analyse src/ --level=max
psalm --taint-analysis

# Java - SpotBugs with FindSecBugs
mvn com.github.spotbugs:spotbugs-maven-plugin:spotbugs -Dspotbugs.plugins=com.h3xstream.findsec:findsec

# Go - gosec
gosec -fmt=json ./... > gosec-results.json

# Multi-language - Snyk Code
snyk code test --json | jq '.runs[].results[] | {ruleId, message: .message.text, location: .locations[0].physicalLocation}'
```

---

## Phase 4: Source-to-Sink Tracing

### Identifying User Input Sources

```bash
# Express.js sources
rg -n "req\.(params|query|body|headers|cookies|files|hostname|path|url|originalUrl|ip)\b" --type js --type ts

# Flask/Django sources
rg -n "request\.(args|form|data|json|files|headers|cookies|values|get_json)\b" --type py

# Spring Boot sources
rg -n "@(RequestParam|PathVariable|RequestBody|RequestHeader|CookieValue|MatrixVariable)" --type java

# Rails sources
rg -n "params\[|request\.(headers|cookies|body|env)" --type ruby

# PHP sources
rg -n "\\\$_(GET|POST|REQUEST|COOKIE|SERVER|FILES|ENV)\[" --type php

# ASP.NET sources
rg -n "Request\.(QueryString|Form|Params|Cookies|Headers|InputStream)\[" --type cs
```

### Tracing Data Flow

For each user input source found, trace it through the application:

1. **Identify the input** - Where does user data enter?
2. **Follow assignments** - Is it stored in variables, passed to functions?
3. **Check transformations** - Is it sanitized, validated, encoded, or escaped?
4. **Find the sink** - Where does it get used in a dangerous operation?

```bash
# Find all uses of a specific parameter (example: "username")
rg -n "username" --type-add 'code:*.{py,js,ts,java,rb,php,cs}' --type code | head -50

# Trace a variable through a specific file
rg -n "userInput|sanitize|encode|escape|validate|filter" path/to/suspicious-file.py
```

### Identifying Missing Sanitization

```bash
# Direct use of request parameters in output (XSS)
rg -n "res\.(send|write|render).*req\.(params|query|body)" --type js --type ts
rg -n "render_template.*request\.(args|form)" --type py
rg -n "echo.*\\\$_(GET|POST|REQUEST)" --type php

# Direct use in database queries (SQLi)
rg -n "query.*req\.(params|query|body)" --type js --type ts
rg -n "execute.*request\.(args|form)" --type py
rg -n "mysql_query.*\\\$_(GET|POST|REQUEST)" --type php
```

---

## Phase 5: Authentication & Authorization Review

### Password Storage

```bash
# Check for weak hashing
rg -n "md5\(|sha1\(|sha256\(" --type-add 'code:*.{py,js,ts,java,rb,php,cs,go}' --type code
rg -n "hashlib\.md5\(|Digest::MD5|MessageDigest.*MD5|MD5\.Create" .

# Check for proper hashing (bcrypt, argon2, scrypt, PBKDF2)
rg -n "bcrypt|argon2|scrypt|pbkdf2|PBKDF2" --type-add 'code:*.{py,js,ts,java,rb,php,cs,go}' --type code

# Plaintext password storage
rg -n "password.*=.*request\.|password.*save\(|\.password\s*=" --type-add 'code:*.{py,js,ts,java,rb,php,cs}' --type code
```

### Session Management & JWT

```bash
# Session configuration
rg -n "session.*secret|SESSION_SECRET|session_key|cookie.*secure|httponly|samesite" --type-add 'code:*.{py,js,ts,java,rb,php,cs,go,yaml,yml,json}' --type code

# Session fixation potential
rg -n "session.*id.*=|regenerate.*session|session\.create\b|reset_session" --type-add 'code:*.{py,js,ts,java,rb,php,cs}' --type code

# JWT algorithm and verification
rg -n "jwt\.(sign|verify|decode|encode)|jsonwebtoken|jose|pyjwt|JWT" --type-add 'code:*.{py,js,ts,java,rb,php,cs,go}' --type code

# Check for algorithm none attack and weak secrets
rg -n "algorithm.*none|alg.*none|algorithms.*\[" --type-add 'code:*.{py,js,ts,java,rb,php,cs}' --type code
rg -n "jwt\.sign\(.*secret|JWT_SECRET\s*=\s*['\"]" --type-add 'code:*.{py,js,ts,java,rb,php,cs}' --type code
```

### Access Control

```bash
# Find authorization checks (or lack thereof)
rg -n "isAdmin|is_admin|role\s*==|hasPermission|@RequiresRole|@PreAuthorize|authorize|cancan|pundit" --type-add 'code:*.{py,js,ts,java,rb,php,cs}' --type code

# Find endpoints without auth middleware
rg -n "app\.(get|post|put|delete)\(" --type js --type ts | grep -v "auth\|authenticate\|protect\|verify"

# IDOR-prone patterns (direct object reference without ownership check)
rg -n "findById\(.*req\.params|User\.find\(.*params\[" --type-add 'code:*.{py,js,ts,java,rb,php,cs}' --type code
```

---

## Phase 6: Business Logic Review

### Payment and Financial Logic

```bash
# Find price/payment/discount handling
rg -n "price|amount|total|discount|coupon|payment|charge|refund|credit|balance" --type-add 'code:*.{py,js,ts,java,rb,php,cs}' --type code | grep -i "function\|def \|class \|module\|controller"

# Check for client-side price validation only
rg -n "price.*req\.|amount.*req\.|total.*body\." --type-add 'code:*.{py,js,ts,java,rb,php,cs}' --type code

# Negative value handling
rg -n "quantity|amount|count" --type-add 'code:*.{py,js,ts,java,rb,php,cs}' --type code | grep -v "test\|spec\|mock"
```

### Race Condition Opportunities

```bash
# Find non-atomic operations on shared resources
rg -n "balance|stock|inventory|quantity|count|credits|votes" --type-add 'code:*.{py,js,ts,java,rb,php,cs}' --type code | grep -i "update\|decrement\|increment\|save\|write"

# Check for missing locks/transactions and TOCTOU patterns
rg -n "BEGIN.*TRANSACTION|LOCK|atomic|synchronized|mutex|semaphore" --type-add 'code:*.{py,js,ts,java,rb,php,cs,sql}' --type code
rg -n "if.*exists.*then.*create|if.*find.*then.*update|check.*then" --type-add 'code:*.{py,js,ts,java,rb,php,cs}' --type code
```

### Workflow State Machines

```bash
# Find state/status transitions and check server-side validation
rg -n "status|state|workflow|transition" --type-add 'code:*.{py,js,ts,java,rb,php,cs}' --type code | grep -i "change\|update\|set\|transition"
rg -n "status.*=.*req\.|state.*=.*body\." --type-add 'code:*.{py,js,ts,java,rb,php,cs}' --type code
```

---

## Phase 7: Configuration Security

### Database Connection Strings and CORS

```bash
# Find hardcoded connection strings
rg -n "(DATABASE_URL|DB_HOST|DB_PASSWORD|MONGO_URI|REDIS_URL|connectionString|jdbc:)" --type-add 'all:*.{py,js,ts,java,rb,php,cs,go,yaml,yml,json,xml,properties,env,conf,cfg,ini}' --type all
rg -n "(mysql|postgres|mongodb|redis)://[^$]" --type-add 'code:*.{py,js,ts,java,rb,php,cs,go,yaml,yml,json}' --type code

# Wildcard CORS with credentials (vulnerability)
rg -n "cors|Access-Control-Allow-Origin" --type-add 'code:*.{py,js,ts,java,rb,php,cs,go,yaml,yml,json,xml}' --type code
rg -n "origin.*\*|allowOrigin.*\*|Access-Control-Allow-Origin.*\*" --type-add 'code:*.{py,js,ts,java,rb,php,cs}' --type code
```

### Security Headers and Debug Flags

```bash
# CSP and security headers
rg -n "Content-Security-Policy|X-Frame-Options|Strict-Transport-Security" --type-add 'code:*.{py,js,ts,java,rb,php,cs,go,yaml,yml,json,xml,conf}' --type code
rg -n "unsafe-inline|unsafe-eval" --type-add 'code:*.{py,js,ts,java,rb,php,cs,go,yaml,yml,json,xml,conf}' --type code

# Debug mode flags
rg -n "DEBUG\s*=\s*True|debug:\s*true|NODE_ENV.*development|FLASK_DEBUG|DJANGO_DEBUG" --type-add 'all:*.{py,js,ts,java,rb,php,cs,go,yaml,yml,json,xml,properties,env}' --type all

# Sensitive data in logs
rg -n "log.*(password|token|secret|key|credential|ssn|credit.card)" --type-add 'code:*.{py,js,ts,java,rb,php,cs,go}' --type code
```

---

## Quick Reference

### Dangerous Functions by Language

| Language | Code Execution | Command Injection | Deserialization | File Operations |
|----------|---------------|-------------------|-----------------|-----------------|
| PHP | `eval`, `assert`, `preg_replace /e` | `exec`, `system`, `passthru`, `shell_exec`, `popen` | `unserialize` | `include $var`, `file_get_contents $var` |
| Python | `eval`, `exec`, `compile` | `os.system`, `subprocess(shell=True)` | `pickle.loads`, `yaml.load` | `open($var)` |
| Java | `ScriptEngine.eval` | `Runtime.exec`, `ProcessBuilder` | `ObjectInputStream.readObject` | `new File(input)` |
| Node.js | `eval`, `Function()`, `vm.runInContext` | `child_process.exec` | `node-serialize` | `fs.readFile(input)` |
| C# | `CSharpCodeProvider` | `Process.Start` | `BinaryFormatter` | `File.ReadAllText(input)` |
| Ruby | `eval`, `send` | `system`, `` `backticks` ``, `exec` | `Marshal.load`, `YAML.load` | `File.read(input)` |

### SAST Tool Commands

| Tool | Language | Command |
|------|----------|---------|
| Semgrep | Multi | `semgrep --config=p/owasp-top-ten .` |
| Bandit | Python | `bandit -r . -f json` |
| Brakeman | Ruby | `brakeman --no-pager` |
| gosec | Go | `gosec ./...` |
| SpotBugs | Java | `mvn spotbugs:spotbugs` |
| PHPStan | PHP | `phpstan analyse src/ --level=max` |
| ESLint Security | JS/TS | `npx eslint --plugin security .` |
| Snyk Code | Multi | `snyk code test` |
| CodeQL | Multi | `codeql database analyze db queries` |

### Common Vulnerability Patterns

| Vulnerability | Pattern to Search |
|---------------|-------------------|
| SQL Injection | String concatenation in SQL queries |
| XSS | User input directly in HTML output |
| Command Injection | User input in system/exec calls |
| Path Traversal | User input in file path operations |
| SSRF | User input in URL/HTTP request functions |
| Insecure Deserialization | Deserialize user-controlled data |
| Hardcoded Secrets | API keys, passwords in source code |
| Broken Auth | Missing auth checks on endpoints |
| IDOR | Direct object access without ownership verification |
| Mass Assignment | User input directly updating model attributes |
