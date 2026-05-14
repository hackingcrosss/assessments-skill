---
name: run-code-review
description: "Orchestrate a full source code security review using the code-reviewer and report-writer agents. Use when the user asks to 'review this code for security', 'source code audit', 'security review the codebase', or 'find vulnerabilities in this code'."
---

# Run Source Code Security Review

Full-lifecycle source code security review orchestration. Spawns code-reviewer agents in focused batches to maximize skill coverage without blowing context windows.

## Context Management Rules

- **Max 8 skill files per agent spawn.** Each skill is ~400 lines. 8 skills = ~3200 lines = ~16K tokens, leaving room for code analysis and conversation.
- **Read one skill, apply it, then read the next.** Do NOT `cat` all skills first. Read -> grep/search -> analyze -> read next.
- **Adaptive loading.** Only load language/framework skills matching what's actually in the codebase.
- **Write findings incrementally.** Each agent appends to evidence files.

## User Input

The user should provide:
- Repository or directory to review
- Languages and frameworks (or let Claude detect them)
- Priority areas (optional): auth, crypto, input handling, etc.

## Execution Flow

Execute all phases in order. Each numbered step is a separate agent spawn. Pass findings forward.

---

### Phase 1: Scoping and Threat Model

**Spawn `code-reviewer`:**

> Assess this codebase for a security review. Read this skill first:
> 1. `cat .claude/skills/06-source-code-review/methodology/source-code-review-methodology/SKILL.md`
>
> Then:
> - List all languages and frameworks detected (with file counts)
> - Map entry points: routes, API endpoints, CLI handlers, event listeners
> - Identify trust boundaries and data flows
> - List high-risk areas: auth, crypto, database queries, file ops, external calls, deserialization
> - Note any secrets, hardcoded credentials, or debug flags found during scan
> - Produce a prioritized review plan
>
> Write to $CLAUDE_PROJECT_DIR/evidence/review-plan.md

Read the plan output. Use it to determine which language and framework skills to load in subsequent phases.

---

### Phase 2: Language-Specific Review (1-2 agent spawns)

Load ONLY the skills matching languages detected in Phase 1. If more than 4 languages, split into two spawns.

**Spawn 2a — `code-reviewer` — Language review (primary languages):**

> Perform language-specific security review. Review plan: [reference evidence/review-plan.md]
> Read each skill ONE AT A TIME, apply its patterns (grep for dangerous functions, check sinks), then next:
>
> Load ONLY for detected languages (max 4 per spawn):
> - If Python: `cat .claude/skills/06-source-code-review/language-review/python-security-review/SKILL.md`
> - If Java: `cat .claude/skills/06-source-code-review/language-review/java-security-review/SKILL.md`
> - If JS/TS: `cat .claude/skills/06-source-code-review/language-review/javascript-security-review/SKILL.md`
> - If PHP: `cat .claude/skills/06-source-code-review/language-review/php-security-review/SKILL.md`
> - If Go: `cat .claude/skills/06-source-code-review/language-review/go-security-review/SKILL.md`
> - If Ruby: `cat .claude/skills/06-source-code-review/language-review/ruby-security-review/SKILL.md`
> - If C#/.NET: `cat .claude/skills/06-source-code-review/language-review/csharp-dotnet-security-review/SKILL.md`
> - If Rust: `cat .claude/skills/06-source-code-review/language-review/rust-security-review/SKILL.md`
>
> For each finding: file path, line number, dangerous function/pattern, severity, fix.
> Write to $CLAUDE_PROJECT_DIR/evidence/review-language.md

**Spawn 2b (conditional) — `code-reviewer` — Language review (additional languages):**

> Only spawn if there are 5+ languages. Load the remaining language skills.
> Write to $CLAUDE_PROJECT_DIR/evidence/review-language-2.md

---

### Phase 3: Framework-Specific Review (1-2 agent spawns)

Load ONLY the skills matching frameworks detected in Phase 1.

**Spawn 3a — `code-reviewer` — Framework review:**

> Perform framework-specific security review. Prior findings: [reference evidence/review-language.md]
> Read each skill ONE AT A TIME, check for misconfigurations, disabled security middleware, ORM injection, CSRF bypass:
>
> Load ONLY for detected frameworks (max 5 per spawn):
> - If Django: `cat .claude/skills/06-source-code-review/framework-review/django-security-review/SKILL.md`
> - If Flask: `cat .claude/skills/06-source-code-review/framework-review/flask-security-review/SKILL.md`
> - If Spring Boot: `cat .claude/skills/06-source-code-review/framework-review/spring-boot-security-review/SKILL.md`
> - If Express: `cat .claude/skills/06-source-code-review/framework-review/express-security-review/SKILL.md`
> - If React: `cat .claude/skills/06-source-code-review/framework-review/react-frontend-security-review/SKILL.md`
> - If Rails: `cat .claude/skills/06-source-code-review/framework-review/rails-security-review/SKILL.md`
> - If Laravel: `cat .claude/skills/06-source-code-review/framework-review/laravel-security-review/SKILL.md`
> - If Next.js: `cat .claude/skills/06-source-code-review/framework-review/nextjs-security-review/SKILL.md`
> - If Angular: `cat .claude/skills/06-source-code-review/framework-review/angular-frontend-security-review/SKILL.md`
> - If Vue: `cat .claude/skills/06-source-code-review/framework-review/vue-frontend-security-review/SKILL.md`
>
> Write to $CLAUDE_PROJECT_DIR/evidence/review-framework.md

---

### Phase 4: Vulnerability Pattern Review (2 agent spawns)

Cross-cutting patterns applied regardless of language/framework. Split into two focused batches.

**Spawn 4a — `code-reviewer` — Input/output and injection patterns:**

> Review codebase for input validation, output encoding, and injection vulnerabilities.
> Prior findings: [reference evidence/review-language.md and evidence/review-framework.md]
> Read each skill ONE AT A TIME, apply, then next:
> 1. `cat .claude/skills/06-source-code-review/vulnerability-review/input-validation-review/SKILL.md`
> 2. `cat .claude/skills/06-source-code-review/vulnerability-review/output-encoding-review/SKILL.md`
> 3. `cat .claude/skills/06-source-code-review/vulnerability-review/sql-query-review/SKILL.md`
> 4. `cat .claude/skills/06-source-code-review/vulnerability-review/database-interaction-review/SKILL.md`
> 5. `cat .claude/skills/06-source-code-review/vulnerability-review/file-handling-code-review/SKILL.md`
> 6. `cat .claude/skills/06-source-code-review/vulnerability-review/serialization-deserialization-review/SKILL.md`
> 7. `cat .claude/skills/06-source-code-review/vulnerability-review/api-endpoint-code-review/SKILL.md`
>
> Write to $CLAUDE_PROJECT_DIR/evidence/review-vuln-input.md

**Spawn 4b — `code-reviewer` — Auth, crypto, and implementation patterns:**

> Review codebase for auth, crypto, session, and implementation flaws.
> Prior findings: [reference previous evidence files]
> Read each skill ONE AT A TIME, apply, then next:
> 1. `cat .claude/skills/06-source-code-review/vulnerability-review/authentication-code-review/SKILL.md`
> 2. `cat .claude/skills/06-source-code-review/vulnerability-review/authorization-code-review/SKILL.md`
> 3. `cat .claude/skills/06-source-code-review/vulnerability-review/cryptographic-implementation-review/SKILL.md`
> 4. `cat .claude/skills/06-source-code-review/vulnerability-review/session-management-code-review/SKILL.md`
> 5. `cat .claude/skills/06-source-code-review/vulnerability-review/error-handling-code-review/SKILL.md`
> 6. `cat .claude/skills/06-source-code-review/vulnerability-review/race-condition-code-review/SKILL.md`
> 7. `cat .claude/skills/06-source-code-review/vulnerability-review/logging-code-review/SKILL.md`
>
> Write to $CLAUDE_PROJECT_DIR/evidence/review-vuln-auth.md

---

### Phase 5: Infrastructure Review

**Spawn `code-reviewer`:**

> Review infrastructure, CI/CD, and dependencies.
> Read each skill ONE AT A TIME, apply, then next:
> 1. `cat .claude/skills/06-source-code-review/infrastructure-review/dockerfile-security-review/SKILL.md`
> 2. `cat .claude/skills/06-source-code-review/infrastructure-review/ci-cd-pipeline-security-review/SKILL.md`
> 3. `cat .claude/skills/06-source-code-review/infrastructure-review/dependency-vulnerability-review/SKILL.md`
> 4. `cat .claude/skills/06-source-code-review/infrastructure-review/configuration-file-review/SKILL.md`
> 5. `cat .claude/skills/06-source-code-review/tooling/semgrep-security-scanning/SKILL.md`
> 6. `cat .claude/skills/06-source-code-review/tooling/codeql-analysis/SKILL.md`
>
> Write to $CLAUDE_PROJECT_DIR/evidence/review-infra.md

---

### Phase 6: Report Compilation

**Spawn `report-writer`:**

> Compile a source code security review report. Read all evidence files:
> - evidence/review-plan.md
> - evidence/review-language.md (and review-language-2.md if exists)
> - evidence/review-framework.md
> - evidence/review-vuln-input.md
> - evidence/review-vuln-auth.md
> - evidence/review-infra.md
>
> Read these skills ONE AT A TIME for formatting:
> 1. `cat .claude/skills/05-methodology-and-reference/vulnerability-scoring-guide/SKILL.md`
> 2. `cat .claude/skills/05-methodology-and-reference/pentest-report-writing/SKILL.md`
> 3. `cat .claude/skills/05-methodology-and-reference/remediation-guidance/SKILL.md`
>
> Follow the finding format in .claude/rules/reporting-standards.md
> Write to $CLAUDE_PROJECT_DIR/evidence/code-review-report.md

---

## Agent and Skill Budget

| Spawn | Agent | Skills (max) | Focus |
|-------|-------|-------------|-------|
| 1 | code-reviewer | 1 | Scoping and threat model |
| 2a | code-reviewer | up to 4 | Language review (primary) |
| 2b | code-reviewer | up to 4 (conditional) | Language review (additional) |
| 3a | code-reviewer | up to 5 | Framework review |
| 4a | code-reviewer | 7 | Input/output/injection patterns |
| 4b | code-reviewer | 7 | Auth/crypto/implementation |
| 5 | code-reviewer | 6 | Infrastructure and SAST |
| 6 | report-writer | 3 | Report compilation |
| **Total** | **7-8 spawns** | **~33-37 skills** | **Max 7 per spawn** |

## Evidence Files

```
evidence/
├── review-plan.md            # Phase 1
├── review-language.md        # Phase 2a
├── review-language-2.md      # Phase 2b (conditional)
├── review-framework.md       # Phase 3
├── review-vuln-input.md      # Phase 4a
├── review-vuln-auth.md       # Phase 4b
├── review-infra.md           # Phase 5
├── code-review-report.md     # Phase 6
└── audit.log                 # Auto-generated
```
