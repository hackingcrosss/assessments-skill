---
name: codeql-analysis
description: >
  Use CodeQL for deep security code analysis including database creation, QL query
  writing, taint tracking, data flow analysis, custom queries per language, variant
  analysis, and GitHub code scanning integration. Use when using CodeQL for deep
  security code analysis.
---

# CodeQL Security Analysis

## Purpose

Use CodeQL as a semantic code analysis engine for deep security review, covering database creation from source code, writing QL queries for vulnerability detection, taint tracking for data flow analysis, variant analysis for finding related vulnerabilities, and integration with GitHub Advanced Security for continuous scanning.

## Prerequisites

- CodeQL CLI installed (`gh extension install github/gh-codeql` or download from GitHub)
- CodeQL standard libraries for target languages
- Sufficient disk space for database creation (can be several GB for large projects)
- Understanding of the target language and its security-relevant APIs
- Familiarity with logic programming concepts (predicates, classes, recursion)

## Core Workflow

### Phase 1: Database Creation

Create a CodeQL database from the target source code:

```bash
# JavaScript/TypeScript (no build required)
codeql database create js-db --language=javascript --source-root=./src

# Python (no build required)
codeql database create py-db --language=python --source-root=.

# Java (requires build)
codeql database create java-db --language=java \
  --command='mvn clean compile -DskipTests' \
  --source-root=.

# Go (requires build)
codeql database create go-db --language=go \
  --command='go build ./...' \
  --source-root=.

# C# (requires build)
codeql database create csharp-db --language=csharp \
  --command='dotnet build' \
  --source-root=.

# Multi-language database
codeql database create multi-db \
  --language=javascript,python \
  --source-root=.
```

Verify database creation with `codeql database analyze` and `codeql database index-files` to confirm source extraction.

### Phase 2: Running Built-in Security Queries

Execute CodeQL's standard security query suites:

```bash
# Run all security queries for a language
codeql database analyze js-db \
  codeql/javascript-queries:codeql-suites/javascript-security-extended.qls \
  --format=sarif-latest \
  --output=results.sarif

# Python security suite
codeql database analyze py-db \
  codeql/python-queries:codeql-suites/python-security-extended.qls \
  --format=sarif-latest \
  --output=results.sarif

# Java security and quality
codeql database analyze java-db \
  codeql/java-queries:codeql-suites/java-security-and-quality.qls \
  --format=csv \
  --output=results.csv

# Run specific CWE query
codeql database analyze js-db \
  codeql/javascript-queries:Security/CWE-079/XssWithAdditionalSources.ql \
  --format=sarif-latest \
  --output=xss-results.sarif
```

Available security suites per language: `javascript-security-extended.qls`, `python-security-extended.qls`, `java-security-extended.qls`, `go-security-extended.qls`, `csharp-security-extended.qls`. Use `codeql resolve queries` to list all available queries.

### Phase 3: Basic QL Query Writing

Write custom queries for project-specific patterns:

**Basic query structure:**
```ql
/**
 * @name Hardcoded API key in source
 * @description Finds hardcoded API key patterns in string literals
 * @kind problem
 * @problem.severity error
 * @security-severity 8.0
 * @precision high
 * @id custom/hardcoded-api-key
 * @tags security
 *       external/cwe/cwe-798
 */

import javascript

from StringLiteral s
where
  s.getValue().regexpMatch("(?i)(sk_live_|AKIA|ghp_|glpat-|xox[bps]-)[a-zA-Z0-9]{10,}")
select s, "Potential hardcoded API key: " + s.getValue().substring(0, 10) + "..."
```

**Finding dangerous function calls (Python):**
```ql
/**
 * @name Use of eval with potential user input
 * @kind problem
 * @problem.severity error
 * @id custom/eval-usage
 * @tags security
 */

import python
import semmle.python.dataflow.new.DataFlow

from Call call, Name func
where
  func = call.getFunc() and
  func.getId() = "eval"
select call, "eval() usage detected. Verify input is not user-controlled."
```

**Finding missing authorization (Java):**
```ql
/**
 * @name REST endpoint without authorization annotation
 * @kind problem
 * @problem.severity warning
 * @id custom/missing-auth-annotation
 */

import java

from Method m, Annotation httpAnnotation
where
  (
    httpAnnotation.getType().hasQualifiedName("org.springframework.web.bind.annotation", "PostMapping") or
    httpAnnotation.getType().hasQualifiedName("org.springframework.web.bind.annotation", "PutMapping") or
    httpAnnotation.getType().hasQualifiedName("org.springframework.web.bind.annotation", "DeleteMapping")
  ) and
  m.getAnAnnotation() = httpAnnotation and
  not exists(Annotation auth |
    m.getAnAnnotation() = auth and
    auth.getType().hasQualifiedName("org.springframework.security.access.prepost", "PreAuthorize")
  )
select m, "REST endpoint " + m.getName() + " lacks @PreAuthorize annotation."
```

### Phase 4: Taint Tracking Queries

Write data flow and taint tracking queries:

**SQL injection taint tracking (JavaScript):**
```ql
/**
 * @name SQL injection via user input
 * @kind path-problem
 * @problem.severity error
 * @security-severity 9.8
 * @id custom/sql-injection
 * @tags security
 *       external/cwe/cwe-089
 */

import javascript
import semmle.javascript.security.dataflow.SqlInjectionQuery
import DataFlow::PathGraph

from SqlInjection::Configuration cfg, DataFlow::PathNode source, DataFlow::PathNode sink
where cfg.hasFlowPath(source, sink)
select sink.getNode(), source, sink,
  "This SQL query depends on a $@.", source.getNode(), "user-provided value"
```

Custom taint configs follow the same pattern for other vulnerability classes: extend `TaintTracking::Configuration`, define `isSource` (e.g., `RemoteFlowSource`), `isSink` (e.g., `FileSystemAccess` for path traversal, `CommandInjection` sinks for command injection), and `isSanitizer` (e.g., `os.path.abspath`, `shlex.quote`). Use `@kind path-problem` with `DataFlow::PathGraph` to show full flow paths.

### Phase 5: Variant Analysis

Use CodeQL for finding variants of known vulnerabilities:

**Step 1: Model the known vulnerability pattern:**
```ql
// Find all places where a specific dangerous pattern occurs
import javascript

// Example: find all uses of innerHTML assignment
from DomPropAssign assign
where assign.getPropertyName() = "innerHTML"
select assign, "innerHTML assignment - check for XSS"
```

**Step 2:** Expand to related patterns using the library's built-in sink definitions (e.g., `DomBasedXss::Configuration` for all DOM XSS sinks).

**Step 3:** Check consistency -- find request handlers that do not call the validation function that peer handlers use. Define a `RequestHandler` class, add a `callsValidator()` predicate, then select handlers where `not callsValidator()` but `exists(other | other.callsValidator())`.

### Phase 6: Language-Specific Security Queries

Security queries tailored to each language:

**JavaScript/TypeScript - Prototype pollution:**
```ql
import javascript

from AssignExpr assign, PropAccess access
where
  access = assign.getLhs() and
  access.getPropertyName() = "__proto__"
select assign, "Direct __proto__ assignment detected."
```

**Python - Insecure deserialization:**
```ql
import python

from Call call
where
  call.getFunc().(Attribute).getName() = "loads" and
  call.getFunc().(Attribute).getObject().(Name).getId() = "pickle"
select call, "pickle.loads() call - potential insecure deserialization."
```

For Java SSRF, import `semmle.java.security.RequestForgery` and use `RequestForgeryConfiguration`. For C# SQL injection, import `semmle.code.csharp.security.dataflow.SqlInjectionQuery`. Each language has pre-built security configurations in the standard library that can be used directly or extended.

### Phase 7: GitHub Code Scanning Integration

Set up CodeQL for continuous security analysis:

**GitHub Actions workflow:**
```yaml
name: CodeQL Analysis
on:
  push:
    branches: [main]
  pull_request:
    branches: [main]
  schedule:
    - cron: '0 8 * * 1'  # Weekly scan for new query updates

jobs:
  analyze:
    runs-on: ubuntu-latest
    permissions:
      actions: read
      contents: read
      security-events: write
    strategy:
      matrix:
        language: ['javascript', 'python']
    steps:
      - uses: actions/checkout@v4
      - uses: github/codeql-action/init@v3
        with:
          languages: ${{ matrix.language }}
          queries: +security-extended,+security-and-quality
          # Include custom queries
          config-file: .github/codeql/codeql-config.yml
      - uses: github/codeql-action/autobuild@v3
      - uses: github/codeql-action/analyze@v3
        with:
          category: "/language:${{ matrix.language }}"
```

Configure CodeQL via `.github/codeql/codeql-config.yml` to specify query suites (`security-extended`, `security-and-quality`), custom query paths (`./custom-queries`), scanned paths, and exclusions. Organize custom queries into a query pack with `qlpack.yml` declaring dependencies on language-specific CodeQL libraries (`codeql/javascript-all`, `codeql/python-all`, etc.).

## Quick Reference

| Feature | Command/Syntax | Purpose |
|---------|---------------|---------|
| Create database | `codeql database create` | Build queryable code representation |
| Run query suite | `codeql database analyze` | Execute security query pack |
| Run single query | `codeql query run` | Test individual query |
| SARIF output | `--format=sarif-latest` | GitHub Security tab integration |
| Taint tracking | `TaintTracking::Configuration` | Source-to-sink data flow |
| Path problem | `@kind path-problem` | Show full data flow path |
| Variant analysis | Model known vuln, search variants | Find similar vulnerability patterns |
| Query filters | `--query-filter` | Include/exclude specific queries |

## Constraints

- CodeQL database creation requires the full build process for compiled languages (Java, Go, C#, C++)
- Database creation can be slow and disk-intensive for large projects (10+ GB)
- Custom taint tracking queries require understanding of the language's standard library modeling
- QL has a learning curve; start with modifying existing queries before writing from scratch
- CodeQL is free for open source; private repositories require GitHub Advanced Security license
- Query results should be triaged for false positives; security-extended suite has higher coverage but lower precision
- Databases are point-in-time snapshots; re-create after significant code changes
- Multi-language analysis requires separate databases per language (or multi-language database creation)
