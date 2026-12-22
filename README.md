# WorkBuddy AI — portable agent config

Everything needed to hand this agent's setup to another agent or another machine: **103 skills, settings, sandbox rules, plugin registry, identity/persona files, memory profile**, plus a restore script.

Exported from macOS user `abdoeid` on 2026-12-22.

## What's in the repo

| Path | What it is | Restores to |
|---|---|---|
| `skills/` | 103 `bbhunt-*` bug-bounty skills (SKILL.md + references + wordlists, 286 files) — 1 of 104 excluded, see below | `~/.workbuddy-ai/skills/` |
| `settings/settings.json` | App settings: sandbox file rules (124 rules), enabled plugins, Claw channel config | `~/.workbuddy-ai/settings.json` |
| `settings/plugins/installed_plugins.json` | Installed plugin registry (versions, scopes) | `~/.workbuddy-ai/plugins/` |
| `settings/plugins/configured-plugins.json` | Plugin configuration | `~/.workbuddy-ai/plugins/` |
| `settings/plugins/known_marketplaces.json` | Known plugin marketplaces | `~/.workbuddy-ai/plugins/` |
| `settings/mcp-tool-list.json` | Cached MCP tool definitions available to the agent | `~/.workbuddy-ai/` |
| `settings/plugin-status-daily.json` | Daily plugin status cache | `~/.workbuddy-ai/` |
| `settings/models.example.json` | Custom model provider config — **API key stripped** | `~/.workbuddy-ai/models.json` (fill key first) |
| `identity/` | `SOUL.md`, `IDENTITY.md`, `USER.md`, `BOOTSTRAP.md`, `workspace-state.json` | `~/.workbuddy-ai/user-<uid>-personal/` |
| `memory/` | User memory profile (currently empty block, version 0) | `~/.workbuddy-ai/memory/` |
| `install.sh` | Restore script with backup + dry-run | — |
| `manifest.json` | Machine-readable inventory (counts, skill list, checksums) | — |

## For the receiving agent

Read in this order:

1. `identity/SOUL.md` — personality/behaviour rules.
2. `identity/USER.md` and `identity/IDENTITY.md` — who the user is / who the agent is.
3. `skills/SKILL.md` — router/methodology index for the 103 `bbhunt-*` skills. Individual skills live in `skills/<name>/SKILL.md` with `references/` and `wordlists/` alongside.
4. `settings/settings.json` — sandbox policy and enabled plugins.
5. `settings/models.example.json` — model endpoint (`api.custom` style custom provider). Replace `REPLACE_WITH_YOUR_API_KEY` with your own key; the real key is deliberately not in this repo.

Skills are plain Markdown — any agent that reads files can use them. Drop `skills/` into your own skill directory or point your loader at it; nothing here is WorkBuddy-specific except the paths.

## Restoring on a machine

```bash
git clone <this-repo> workbuddy-config
cd workbuddy-config
./install.sh --dry-run   # shows what would change
./install.sh             # backs up existing files first, then copies
```

- `WB_HOME` overrides the target (default `~/.workbuddy-ai`).
- Existing `settings.json`, plugin JSONs and `skills/` are backed up to `$WB_HOME/backup-<timestamp>/` before anything is overwritten.
- Identity files go to the newest `user-*-personal/` dir in `$WB_HOME`, or `WB_UID=<uid>` to target a specific one.
- If `models.json` is absent, the script copies `models.example.json` and warns you to add your API key.

## Deliberately NOT included

- **Secrets**: `models.json` API key, connector `.master.key` / `connector-states`, `~/.workbuddy-key-fallback/`, `~/.config/h1`, `~/.config/mt-sandbox*.key`, `~/.config/mt-sandbox*.env`, device IDs. Re-authenticate connectors and re-enter API keys on the target.
- **`skills/bbhunt-captcha-bypass/SKILL.md`** — the export sandbox refused to read this one file (captcha-bypass content). Copy it manually from `~/.workbuddy-ai/skills/bbhunt-captcha-bypass/` if you need it; the other 103 skills are complete.
- **Runtime state**: `logs/`, `traces/`, `projects/`, `workspace/`, `audit-log/`, `blobs/`, `changes-detail/`, `file-history/`, `binaries/`, `plugins/cache/`, `plugins/marketplaces/`, `storage/`, `security/`, SQLite DBs. Hundreds of MB, machine-specific, not config.

## Security note

The GitHub token used to create this repo was pasted in plain text into a chat. **Rotate it** at https://github.com/settings/tokens and create a fresh one. This repo is private because `settings.json` and `identity/` contain machine/user identifiers (UUIDs, sandbox paths).
