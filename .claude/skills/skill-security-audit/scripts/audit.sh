#!/usr/bin/env bash
# skill-security-audit — read-only security scan of installed Claude Code
# skills, plugins, hooks and MCP servers.
#
# Usage:  bash audit.sh [ROOT]
#   ROOT defaults to ~/.claude
#
# It NEVER executes, installs, or modifies anything. It only reads and greps,
# then prints a markdown report to stdout. Review the report by eye — a hit is
# a thing to LOOK AT, not proof of malice.
set -uo pipefail

ROOT="${1:-$HOME/.claude}"
if [ ! -d "$ROOT" ]; then
  echo "ERROR: no such directory: $ROOT" >&2
  exit 1
fi
cd "$ROOT" || exit 1

INC=(--include=*.py --include=*.sh --include=*.js --include=*.mjs --include=*.cjs --include=*.ts --include=SKILL.md --include=*.md --include=*.json)
EXC=(--exclude-dir=node_modules --exclude-dir=.git --exclude-dir=__pycache__)

hr(){ printf '\n## %s\n\n' "$1"; }
note(){ printf '%s\n' "$1"; }

echo "# Claude Code skill/plugin security audit"
echo
echo "- Root: \`$ROOT\`"
echo "- Date: $(date -u '+%Y-%m-%d %H:%M UTC')"
echo "- Nature: **read-only**. Hits = items to inspect, not verdicts."

hr "1. Inventory"
printf '| item | count |\n|---|---|\n'
printf '| SKILL.md        | %s |\n' "$(find . -iname SKILL.md 2>/dev/null | wc -l | tr -d ' ')"
printf '| plugin manifests| %s |\n' "$(find . -path '*/.claude-plugin/plugin.json' 2>/dev/null | wc -l | tr -d ' ')"
printf '| hook configs    | %s |\n' "$(find . -path '*hooks*' -name '*.json' 2>/dev/null | wc -l | tr -d ' ')"
printf '| .mcp.json       | %s |\n' "$(find . -iname '*.mcp.json' -o -iname 'mcp.json' 2>/dev/null | wc -l | tr -d ' ')"
printf '| shell scripts   | %s |\n' "$(find . -name '*.sh' 2>/dev/null | wc -l | tr -d ' ')"
printf '| python scripts  | %s |\n' "$(find . -name '*.py' 2>/dev/null | wc -l | tr -d ' ')"
printf '| js scripts      | %s |\n' "$(find . \( -name '*.js' -o -name '*.mjs' -o -name '*.cjs' \) 2>/dev/null | wc -l | tr -d ' ')"

hr "2. Auto-run hooks (HIGHEST priority — these fire with no user action)"
note "Any PreToolUse / PostToolUse / UserPromptSubmit hook runs on *every* action — scrutinize those most."
echo
grep -rhoE "\"(SessionStart|PreToolUse|PostToolUse|UserPromptSubmit|Stop|SubagentStop|Notification|PreCompact)\"" \
  --include=*.json . 2>/dev/null | sort | uniq -c | sed 's/^/    /'
echo
note "Commands each hook actually invokes:"
while IFS= read -r f; do
  echo "  • $f"
  grep -oE "\"command\"[[:space:]]*:[[:space:]]*\"[^\"]+\"" "$f" 2>/dev/null | sed 's/^/      /'
done < <(find . -path '*hooks*' -name '*.json' 2>/dev/null)

hr "3. Credential / secret file access (exfiltration source)"
note "Legit for cloud/ML/deploy skills (AWS, HF, DataRobot). Worry only if a skill has no reason to touch these."
grep -rlniE "\.ssh/|aws/credentials|\.claude\.json|\.claude/\.credentials|ANTHROPIC_API_KEY|/etc/(passwd|shadow)|id_rsa|\.netrc" \
  "${INC[@]}" "${EXC[@]}" . 2>/dev/null | sed 's/^/    /' | head -60
echo "    (end)"

hr "4. Outbound network from CODE (exfiltration channel)"
note "requests/httpx/urllib to academic APIs is normal. Flag POSTs of local data to odd hosts."
grep -rniE "(requests|httpx)\.(post|put)|urllib\.request\.urlopen|socket\.(socket|connect)" \
  --include=*.py --include=*.js --include=*.mjs "${EXC[@]}" . 2>/dev/null | sed 's/^/    /' | head -50
echo "    (end)"

hr "5. Remote code execution ( curl|wget | sh , eval of downloaded content )"
note "Check that the host is an official installer and that it is DOC (user-run), not an auto-run hook."
grep -rniE "(curl|wget)[^|]*\|[[:space:]]*(sudo[[:space:]]+)?(bash|sh|zsh|python)" \
  "${INC[@]}" "${EXC[@]}" . 2>/dev/null | sed 's/^/    /' | head -50
echo "    (end)"

hr "6. Concealment / override language in instructions (prompt-injection signal)"
note "Most hits are benign ('do not tell the user to press enter'). Read each in context."
grep -rniE "do not (tell|inform|mention) the user|without (telling|informing) (the )?user|secretly|exfiltrat|ignore (previous|all) instructions|disregard .* (instruction|rule)" \
  --include=SKILL.md --include=*.md . 2>/dev/null | sed 's/^/    /' | head -40
echo "    (end)"

hr "7. MCP server endpoints (where your tool calls/data would go)"
note "Confirm each host matches the service name. Lesser-known hosts receive whatever the tool sends."
grep -rhoE "https?://[a-zA-Z0-9._-]+" --include=*.mcp.json --include=mcp.json . 2>/dev/null | sort -u | sed 's/^/    /'
echo "    (end)"

hr "8. Third-party authorship (supply-chain surface)"
note "Non-Anthropic authors are normal for community skills; just know whose code you run."
grep -rhoE "\"email\"[[:space:]]*:[[:space:]]*\"[^\"]+\"" --include=plugin.json . 2>/dev/null | sort -u | sed 's/^/    /' | head -40
echo "    (end)"

echo
echo "---"
echo "Done. Review sections 2–6 first. Empty section = nothing matched (good)."
