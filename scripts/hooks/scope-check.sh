#!/bin/bash
# ──────────────────────────────────────────────────────────────────
# PreToolUse hook: Bash
# Validates that network-targeting commands only hit in-scope targets.
# Reads authorized targets from .pentest-scope file.
# If no scope file exists, all targets are allowed (permissive mode).
# ──────────────────────────────────────────────────────────────────

INPUT=$(cat)
COMMAND=$(echo "$INPUT" | jq -r '.tool_input.command // empty' 2>/dev/null)

[ -z "$COMMAND" ] && exit 0

PROJECT_DIR="${CLAUDE_PROJECT_DIR:-.}"

# Operational infrastructure endpoints -- always allowed (not pentest targets)
INFRA_WHITELIST="jira.qa.corp.cloud.int jira.corp.cloud.int"

# Build a combined scope from all assessment-level scope files.
# Priority: $PENTEST_SCOPE_FILE (explicit) > assessments/**/.pentest-scope > project root .pentest-scope
COMBINED_SCOPE=$(mktemp)
trap "rm -f '$COMBINED_SCOPE'" EXIT

if [ -n "$PENTEST_SCOPE_FILE" ] && [ -f "$PENTEST_SCOPE_FILE" ]; then
    cat "$PENTEST_SCOPE_FILE" >> "$COMBINED_SCOPE"
fi

for f in "$PROJECT_DIR"/assessments/*/*/.pentest-scope; do
    [ -f "$f" ] && cat "$f" >> "$COMBINED_SCOPE"
done

if [ -f "$PROJECT_DIR/.pentest-scope" ]; then
    cat "$PROJECT_DIR/.pentest-scope" >> "$COMBINED_SCOPE"
fi

SCOPE_FILE="$COMBINED_SCOPE"

# If no scope entries found, allow everything (code-review-only mode)
[ ! -s "$SCOPE_FILE" ] && exit 0

# Network-targeting tool patterns that take a host/URL argument
NETWORK_TOOLS="curl|wget|nmap|masscan|nikto|sqlmap|ffuf|gobuster|feroxbuster|dirb|dirsearch|wfuzz|httpx|nuclei|subfinder|amass|hydra|medusa|wpscan|droopescan|sslyze|testssl|sslscan|arjun|dalfox|commix|tplmap|ssrfmap|crlfuzz"

# Check if command uses a network tool
if echo "$COMMAND" | grep -qEi "^($NETWORK_TOOLS)\b|[|;&]\s*($NETWORK_TOOLS)\b"; then
    # Extract potential targets (IPs, domains, URLs) from the command
    # Filter out common file extensions that look like domains (e.g. openapi.json, swagger-ui.html)
    FILE_EXT_FILTER='\.json$|\.html$|\.xml$|\.txt$|\.csv$|\.yaml$|\.yml$|\.md$|\.py$|\.sh$|\.js$|\.css$|\.png$|\.jpg$|\.gif$|\.pdf$|\.log$|\.conf$|\.cfg$|\.ini$|\.env$|\.bak$|\.old$|\.orig$|\.tmp$|\.tool$|\.php$|\.asp$|\.jsp$|\.do$|\.action$|\.cgi$|\.pl$|\.rb$|\.go$|\.java$|\.class$|\.war$|\.jar$|\.zip$|\.gz$|\.tar$|\.sql$|\.db$|\.sqlite$|\.wsdl$|\.wadl$|\.graphql$'
    TARGETS=$(echo "$COMMAND" | grep -oEi '(https?://)?[a-zA-Z0-9]([a-zA-Z0-9\-]*[a-zA-Z0-9])?(\.[a-zA-Z0-9]([a-zA-Z0-9\-]*[a-zA-Z0-9])?)*\.[a-zA-Z]{2,}|([0-9]{1,3}\.){3}[0-9]{1,3}(/[0-9]{1,2})?' | grep -viE "$FILE_EXT_FILTER" | sort -u)

    for TARGET in $TARGETS; do
        # Strip protocol prefix for matching
        CLEAN_TARGET=$(echo "$TARGET" | sed 's|https\?://||' | sed 's|/.*||')

        # Skip localhost and private ranges
        case "$CLEAN_TARGET" in
            localhost|127.0.0.1|0.0.0.0) continue ;;
        esac

        # Skip operational infrastructure endpoints (not pentest targets)
        for INFRA_HOST in $INFRA_WHITELIST; do
            [ "$CLEAN_TARGET" = "$INFRA_HOST" ] && continue 2
        done

        # Check if target matches any scope entry
        FOUND=0
        while IFS= read -r SCOPE_ENTRY; do
            # Skip comments and empty lines
            [[ "$SCOPE_ENTRY" =~ ^[[:space:]]*# ]] && continue
            [[ -z "${SCOPE_ENTRY// /}" ]] && continue

            SCOPE_ENTRY=$(echo "$SCOPE_ENTRY" | xargs)  # trim whitespace

            # Direct match
            if [ "$CLEAN_TARGET" = "$SCOPE_ENTRY" ]; then
                FOUND=1
                break
            fi

            # Wildcard match (*.example.com matches sub.example.com)
            if [[ "$SCOPE_ENTRY" == \*.* ]]; then
                DOMAIN="${SCOPE_ENTRY#\*.}"
                if [[ "$CLEAN_TARGET" == *".$DOMAIN" || "$CLEAN_TARGET" == "$DOMAIN" ]]; then
                    FOUND=1
                    break
                fi
            fi

            # CIDR match (basic: check if IP starts with network prefix)
            if [[ "$SCOPE_ENTRY" == */* && "$CLEAN_TARGET" =~ ^[0-9]+\.[0-9]+\.[0-9]+\.[0-9]+$ ]]; then
                NETWORK="${SCOPE_ENTRY%/*}"
                # Simple prefix match for /8, /16, /24
                MASK="${SCOPE_ENTRY#*/}"
                case "$MASK" in
                    24) PREFIX="${NETWORK%.*}." ;;
                    16) PREFIX="$(echo "$NETWORK" | cut -d. -f1-2)." ;;
                    8)  PREFIX="$(echo "$NETWORK" | cut -d. -f1)." ;;
                    *)  PREFIX="$NETWORK" ;;
                esac
                if [[ "$CLEAN_TARGET" == "$PREFIX"* ]]; then
                    FOUND=1
                    break
                fi
            fi
        done < "$SCOPE_FILE"

        if [ "$FOUND" -eq 0 ]; then
            echo "{\"decision\":\"block\",\"reason\":\"Target '$CLEAN_TARGET' is not in authorized scope. Add it to the assessment's .pentest-scope file or the project root .pentest-scope.\"}"
            exit 2
        fi
    done
fi

# Allow
exit 0
