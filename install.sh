#!/usr/bin/env bash
# Restore WorkBuddy AI config from this repo into $WB_HOME (default ~/.workbuddy-ai).
# Usage: ./install.sh [--dry-run]
set -euo pipefail

REPO_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
WB_HOME="${WB_HOME:-$HOME/.workbuddy-ai}"
DRY_RUN=0
[ "${1:-}" = "--dry-run" ] && DRY_RUN=1

run() {
  if [ "$DRY_RUN" = "1" ]; then echo "[dry-run] $*"; else "$@"; fi
}

TS="$(date +%Y%m%d-%H%M%S)"
BACKUP="$WB_HOME/backup-$TS"

# --- resolve personal identity dir ---
PERSONAL_DIR=""
if [ -n "${WB_UID:-}" ]; then
  PERSONAL_DIR="$WB_HOME/user-${WB_UID}-personal"
elif compgen -G "$WB_HOME/user-*-personal" > /dev/null 2>&1; then
  PERSONAL_DIR="$(ls -dt "$WB_HOME"/user-*-personal | head -1)"
else
  PERSONAL_DIR="$WB_HOME/user-personal"
fi

echo "Target : $WB_HOME"
echo "Identity: $PERSONAL_DIR"
echo "Backup : $BACKUP"

run mkdir -p "$WB_HOME" "$WB_HOME/plugins" "$WB_HOME/memory" "$PERSONAL_DIR"

# --- backup what exists ---
for f in "$WB_HOME/settings.json" "$WB_HOME/mcp-tool-list.json" "$WB_HOME/plugin-status-daily.json" \
         "$WB_HOME/plugins/installed_plugins.json" "$WB_HOME/plugins/configured-plugins.json" \
         "$WB_HOME/plugins/known_marketplaces.json"; do
  [ -f "$f" ] || continue
  run mkdir -p "$BACKUP/$(dirname "${f#$WB_HOME/}")"
  run cp "$f" "$BACKUP/${f#$WB_HOME/}"
done
if [ -d "$WB_HOME/skills" ]; then
  run mkdir -p "$BACKUP"
  run cp -R "$WB_HOME/skills" "$BACKUP/skills"
fi

# --- restore ---
run cp "$REPO_DIR/settings/settings.json"                "$WB_HOME/settings.json"
run cp "$REPO_DIR/settings/mcp-tool-list.json"           "$WB_HOME/mcp-tool-list.json"
run cp "$REPO_DIR/settings/plugin-status-daily.json"     "$WB_HOME/plugin-status-daily.json"
run cp "$REPO_DIR/settings/plugins/installed_plugins.json"   "$WB_HOME/plugins/installed_plugins.json"
run cp "$REPO_DIR/settings/plugins/configured-plugins.json"  "$WB_HOME/plugins/configured-plugins.json"
run cp "$REPO_DIR/settings/plugins/known_marketplaces.json"  "$WB_HOME/plugins/known_marketplaces.json"

run mkdir -p "$WB_HOME/skills"
run cp -R "$REPO_DIR/skills/." "$WB_HOME/skills/"

for f in SOUL.md IDENTITY.md USER.md BOOTSTRAP.md workspace-state.json; do
  [ -f "$REPO_DIR/identity/$f" ] && run cp "$REPO_DIR/identity/$f" "$PERSONAL_DIR/$f"
done

for f in "$REPO_DIR"/memory/*.md; do
  [ -f "$f" ] || continue
  run cp "$f" "$WB_HOME/memory/$(basename "$f")"
done

if [ ! -f "$WB_HOME/models.json" ]; then
  run cp "$REPO_DIR/settings/models.example.json" "$WB_HOME/models.json"
  echo "WARN: models.json created from example — replace REPLACE_WITH_YOUR_API_KEY with a real key."
elif grep -q "REPLACE_WITH_YOUR_API_KEY" "$WB_HOME/models.json" 2>/dev/null; then
  echo "WARN: existing models.json still contains placeholder key."
fi

echo "Done. Restart the app. Connectors must be re-authorized on this machine."
