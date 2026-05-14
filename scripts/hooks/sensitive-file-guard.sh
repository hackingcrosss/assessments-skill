#!/bin/bash
# ──────────────────────────────────────────────────────────────────
# PreToolUse hook: Write / Edit
# Warns (but does not block) on writes to sensitive file patterns.
# Blocks only Claude's own config files to prevent self-modification.
# ──────────────────────────────────────────────────────────────────

INPUT=$(cat)
FILE_PATH=$(echo "$INPUT" | jq -r '.tool_input.file_path // empty' 2>/dev/null)

[ -z "$FILE_PATH" ] && exit 0

# Always allow writes to evidence directory
EVIDENCE_DIR="${EVIDENCE_DIR:-${CLAUDE_PROJECT_DIR:-.}/evidence}"
case "$FILE_PATH" in
    "$EVIDENCE_DIR"/*|*/evidence/*) exit 0 ;;
esac

BASENAME=$(basename "$FILE_PATH")

# Hard block: prevent Claude from modifying its own config
case "$BASENAME" in
    settings.local.json|CLAUDE.local.md)
        echo "{\"decision\":\"block\",\"reason\":\"Blocked: Claude should not modify its own local config ('$BASENAME').\"}"
        exit 2
        ;;
esac

# Hard block: prevent writes to host SSH/GPG directories (not target files)
case "$FILE_PATH" in
    "$HOME"/.ssh/*|"$HOME"/.gnupg/*)
        echo "{\"decision\":\"block\",\"reason\":\"Blocked: write to operator's own SSH/GPG directory ('$FILE_PATH').\"}"
        exit 2
        ;;
esac

# Allow everything else -- the operator is a security professional
exit 0
