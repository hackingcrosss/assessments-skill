---
paths:
  - ".claude/skills/**"
---

# Skill File Conventions

## Frontmatter

- Frontmatter must contain exactly two fields: `name` and `description`
- `name`: lowercase-kebab-case, must match the skill's directory name, max 64 characters
- `description`: must include a "Use when..." trigger clause, max 1024 characters
- Do not add `version`, `tags`, or any other frontmatter fields

## Directory Structure

- Skills go in `.claude/skills/<category>/<skill-name>/SKILL.md`
- Each skill lives in its own directory under the appropriate category
- Categories 00-06 are web-focused; 07-red-team is supplementary
- `03-vulnerability-assessment/` has subcategories: `injection/`, `authentication-and-session/`, `authorization/`, `api-security/`, `file-inclusion/`, `business-logic/`
- `06-source-code-review/` has subcategories: `language-review/`, `framework-review/`, `vulnerability-review/`, `implementation-review/`, `infrastructure-review/`, `methodology/`, `tooling/`
- `07-red-team/` has subcategories: `reconnaissance/`, `enumeration/`, `exploitation/`, `methodology-and-tools/`

## Content Structure

Skill files must follow this section order:

1. **Purpose** -- What the skill accomplishes
2. **Prerequisites** -- Required tools, access, or prior steps
3. **Core Workflow** -- Phased execution with numbered phases
4. **Quick Reference** -- Cheat-sheet of key commands or patterns
5. **Constraints** -- Scope limits, safety boundaries, known limitations
6. **Troubleshooting** -- Common issues and their resolutions

## Quality Requirements

- Target under 500 lines per skill file
- Include actionable commands, payloads, and tool usage -- not theoretical descriptions
- Code blocks must specify a language identifier (bash, python, sql, etc.)
- Every command or payload should be copy-paste ready for authorized testing
- Cross-reference the `tool-reference` skill for detailed tool installation and setup
