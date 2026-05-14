---
name: semgrep-security-scanning
description: >
  Use Semgrep for automated security code analysis including rule writing syntax,
  taint mode for data flow tracking, custom patterns per language, autofix rules,
  CI integration, OWASP rulesets, pattern combinators, and metavariable comparison.
  Use when using Semgrep for automated security code analysis.
---

# Semgrep Security Scanning

## Purpose

Use Semgrep as an automated static analysis tool for security code review, covering custom rule writing, taint-mode data flow analysis, language-specific patterns, CI integration, and leveraging community rulesets to detect vulnerabilities systematically across large codebases.

## Prerequisites

- Semgrep CLI installed (`pip install semgrep` or `brew install semgrep`)
- Access to the target codebase
- Understanding of the languages and frameworks in the target application
- Familiarity with YAML syntax for rule definitions

## Core Workflow

### Phase 1: Initial Scan with Community Rulesets

Run broad scans using curated security rulesets:

```bash
# Run all security-focused rules
semgrep --config=auto .

# OWASP Top 10 focused rules
semgrep --config=p/owasp-top-ten .

# Language-specific security rules
semgrep --config=p/javascript .
semgrep --config=p/python .
semgrep --config=p/java .
semgrep --config=p/golang .

# CI-specific rules
semgrep --config=p/ci .

# Secrets detection
semgrep --config=p/secrets .

# Multiple configs combined
semgrep --config=p/security-audit --config=p/secrets .

# Filter by severity
semgrep --config=auto --severity=ERROR .
```

Use `--json --output=results.json` for programmatic triage and `--exclude` flags to skip test files and vendor directories.

### Phase 2: Basic Pattern Writing

Write custom rules for project-specific vulnerabilities:

**Simple pattern matching:**
```yaml
rules:
  - id: hardcoded-jwt-secret
    patterns:
      - pattern: jwt.sign($PAYLOAD, "...")
    message: Hardcoded JWT secret detected. Use environment variable.
    languages: [javascript, typescript]
    severity: ERROR
    metadata:
      cwe: ["CWE-798"]
      confidence: HIGH

  - id: sql-string-concat
    patterns:
      - pattern: |
          $QUERY = "..." + $INPUT + "..."
      - metavariable-regex:
          metavariable: $QUERY
          regex: '.*(SELECT|INSERT|UPDATE|DELETE|FROM|WHERE).*'
    message: Potential SQL injection via string concatenation.
    languages: [javascript, typescript]
    severity: ERROR
```

**Metavariable patterns:**
```yaml
rules:
  - id: weak-hash-algorithm
    patterns:
      - pattern: hashlib.$ALGO(...)
      - metavariable-regex:
          metavariable: $ALGO
          regex: '(md5|sha1)'
    message: >
      Weak hash algorithm $ALGO detected. Use sha256 or stronger.
    languages: [python]
    severity: WARNING
    metadata:
      cwe: ["CWE-328"]
```

### Phase 3: Pattern Combinators

Use pattern operators for precise matching:

**pattern-either (match any of multiple patterns):**
```yaml
rules:
  - id: dangerous-deserialization
    pattern-either:
      - pattern: pickle.loads(...)
      - pattern: pickle.load(...)
      - pattern: yaml.load(..., Loader=yaml.Loader)
      - pattern: yaml.unsafe_load(...)
      - pattern: marshal.loads(...)
    message: Dangerous deserialization function used.
    languages: [python]
    severity: ERROR

  - id: xss-raw-output
    pattern-either:
      - pattern: |
          {{ $X | safe }}
      - pattern: |
          {!! $X !!}
      - pattern: Html.Raw($X)
    message: Raw/unescaped output detected. Verify input is not user-controlled.
    languages: [generic]
    severity: WARNING
```

**pattern-not (exclude false positives):**
```yaml
rules:
  - id: missing-csrf-protection
    patterns:
      - pattern: |
          @app.route("...", methods=["POST"])
          def $FUNC(...):
              ...
      - pattern-not: |
          @app.route("...", methods=["POST"])
          @csrf_protect
          def $FUNC(...):
              ...
      - pattern-not: |
          @app.route("...", methods=["POST"])
          @csrf_exempt  # Explicitly exempted (still flag separately)
          def $FUNC(...):
              ...
    message: POST route without CSRF protection decorator.
    languages: [python]
    severity: WARNING
```

**pattern-inside (scope to specific contexts):**
```yaml
rules:
  - id: eval-in-request-handler
    patterns:
      - pattern: eval(...)
      - pattern-inside: |
          @app.route(...)
          def $HANDLER(...):
              ...
    message: eval() inside request handler - high risk of code injection.
    languages: [python]
    severity: ERROR
```

### Phase 4: Taint Mode for Data Flow Tracking

Use Semgrep's taint analysis to track data from sources to sinks:

**Basic taint rule:**
```yaml
rules:
  - id: sqli-taint
    mode: taint
    message: User input flows to SQL query without parameterization.
    languages: [python]
    severity: ERROR
    metadata:
      cwe: ["CWE-89"]
    pattern-sources:
      - patterns:
          - pattern-either:
              - pattern: request.args.get(...)
              - pattern: request.form.get(...)
              - pattern: request.json.get(...)
              - pattern: request.args[...]
              - pattern: request.form[...]
    pattern-sinks:
      - patterns:
          - pattern-either:
              - pattern: cursor.execute($QUERY, ...)
              - pattern: db.engine.execute($QUERY)
              - pattern: db.session.execute($QUERY)
          - focus-metavariable: $QUERY
    pattern-sanitizers:
      - pattern: parameterize(...)
      - pattern: escape_sql(...)
```

**JavaScript taint rule for XSS:**
```yaml
rules:
  - id: xss-taint-express
    mode: taint
    message: User input flows to response without encoding.
    languages: [javascript, typescript]
    severity: ERROR
    pattern-sources:
      - patterns:
          - pattern-either:
              - pattern: req.query.$PARAM
              - pattern: req.body.$PARAM
              - pattern: req.params.$PARAM
              - pattern: req.headers[...]
    pattern-sinks:
      - patterns:
          - pattern-either:
              - pattern: res.send($X)
              - pattern: res.write($X)
          - focus-metavariable: $X
    pattern-sanitizers:
      - pattern: escapeHtml(...)
      - pattern: DOMPurify.sanitize(...)
      - pattern: encode(...)
```

Apply the same taint pattern for command injection (`os.system`, `subprocess.call/run/Popen` with `shell=True` as sinks, `shlex.quote` as sanitizer) and path traversal (`open()` as sink, `os.path.abspath` as sanitizer).

### Phase 5: Metavariable Comparison and Advanced Features

Use metavariable operations for complex checks:

**Metavariable comparison:**
```yaml
rules:
  - id: weak-bcrypt-rounds
    patterns:
      - pattern: bcrypt.hashpw($PASS, bcrypt.gensalt(rounds=$ROUNDS))
      - metavariable-comparison:
          metavariable: $ROUNDS
          comparison: $ROUNDS < 12
    message: Bcrypt rounds ($ROUNDS) is below recommended minimum of 12.
    languages: [python]
    severity: WARNING

  # Also use metavariable-comparison for string length checks
  # e.g., session secret length < 32 characters
```

Use `metavariable-pattern` for nested matching (e.g., matching a specific value inside a larger object pattern like CORS config with `credentials: true` and `origin: "*"`).

### Phase 6: Autofix Rules

Write rules that suggest or apply fixes:

```yaml
rules:
  - id: use-parameterized-query
    patterns:
      - pattern: cursor.execute("..." + $VAR + "...")
    message: Use parameterized query instead of string concatenation.
    languages: [python]
    severity: ERROR
    fix: cursor.execute("... %s ...", ($VAR,))

  - id: replace-md5-with-sha256
    patterns:
      - pattern: hashlib.md5($DATA)
    message: Replace MD5 with SHA-256 for cryptographic hashing.
    languages: [python]
    severity: WARNING
    fix: hashlib.sha256($DATA)

  - id: add-httponly-cookie
    patterns:
      - pattern: |
          response.set_cookie($NAME, $VALUE)
    message: Cookie set without httpOnly flag.
    languages: [python]
    severity: WARNING
    fix: |
      response.set_cookie($NAME, $VALUE, httponly=True, secure=True, samesite='Lax')
```

Use `semgrep --autofix --dryrun` to preview and `semgrep --autofix` to apply fixes.

### Phase 7: CI Integration and Reporting

Integrate Semgrep into CI/CD pipelines:

**GitHub Actions integration:**
```yaml
name: Semgrep Security Scan
on: [push, pull_request]
jobs:
  semgrep:
    runs-on: ubuntu-latest
    container:
      image: semgrep/semgrep
    steps:
      - uses: actions/checkout@v4
      - run: |
          semgrep ci \
            --config=p/security-audit \
            --config=p/secrets \
            --config=.semgrep/ \
            --sarif --output=semgrep.sarif
      - uses: github/codeql-action/upload-sarif@v3
        with:
          sarif_file: semgrep.sarif
```

Organize custom rules into category files (`.semgrep/auth-rules.yml`, `injection-rules.yml`, etc.). Use `--baseline-commit` for diff-only PR scanning and `--sarif` output for GitHub Security tab integration.

## Quick Reference

| Feature | Syntax | Use Case |
|---------|--------|----------|
| Exact match | `pattern: func(...)` | Find specific function calls |
| Metavariable | `$VAR` | Capture and reference code elements |
| Pattern-either | `pattern-either:` | Match any of multiple patterns |
| Pattern-not | `pattern-not:` | Exclude false positives |
| Pattern-inside | `pattern-inside:` | Scope to containing context |
| Taint mode | `mode: taint` | Track data flow source to sink |
| Metavariable-regex | `metavariable-regex:` | Match metavar against regex |
| Metavariable-comparison | `metavariable-comparison:` | Numeric/length comparisons |
| Focus-metavariable | `focus-metavariable:` | Narrow match to specific variable |
| Autofix | `fix:` | Suggest or apply code changes |

## Constraints

- Semgrep is intra-file analysis by default; taint mode can cross function boundaries but not file boundaries without join mode
- Taint rules require explicit source, sink, and sanitizer definitions; missing sanitizers cause false positives
- Performance degrades on very large rules files; split rules by category
- Metavariable-comparison works with numeric values and string lengths, not arbitrary expressions
- Generic language mode (`languages: [generic]`) has limited pattern matching compared to language-specific parsers
- Autofix rules should be reviewed before applying; they may not handle all edge cases
- Community rules may have false positives specific to your codebase; tune with pattern-not exclusions
