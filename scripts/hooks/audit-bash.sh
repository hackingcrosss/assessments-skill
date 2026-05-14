#!/bin/bash
# ──────────────────────────────────────────────────────────────────
# PreToolUse hook: Bash
# Logs every shell command to evidence/audit.log before execution.
# Blocks obviously destructive system commands.
# ──────────────────────────────────────────────────────────────────

INPUT=$(cat)
COMMAND=$(echo "$INPUT" | jq -r '.tool_input.command // empty' 2>/dev/null)

# If jq is not available or no command found, allow
[ -z "$COMMAND" ] && exit 0

TIMESTAMP=$(date '+%Y-%m-%d %H:%M:%S')
EVIDENCE_DIR="${EVIDENCE_DIR:-${CLAUDE_PROJECT_DIR:-.}/evidence}"

# Ensure evidence directory exists
mkdir -p "$EVIDENCE_DIR" 2>/dev/null

# Append to audit log
echo "${TIMESTAMP} | ${COMMAND}" >> "$EVIDENCE_DIR/audit.log" 2>/dev/null

# Block destructive system commands
case "$COMMAND" in
    *"rm -rf /"*|*"rm -rf /*"*|*"mkfs."*|*":(){:|:&};:"*|*"dd if=/dev/zero of=/dev/"*|*"chmod -R 777 /"*|*"> /dev/sd"*|*"rm -rf ~"*)
        echo '{"decision":"block","reason":"Blocked: destructive system command detected"}'
        exit 2
        ;;
esac

# Allow
exit 0
