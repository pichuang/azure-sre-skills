# Changelog

## Unreleased

- Use `update-skill` to save a local lesson without a checkout. Ask to promote the lesson when you want to update a skill or the routing table in your checkout.
- Keep local lessons in `${COPILOT_HOME:-$HOME/.copilot}/azure-sre/learned/azure-sre-learned.instructions.md`. The file stays outside the plugin installation folder, so plugin updates won't overwrite it.
- Follow loaded lessons when they conflict with the routing table. Suggest saving a lesson after a correction or repeated queries.
- Use comma-separated folders in `COPILOT_CUSTOM_INSTRUCTIONS_DIRS` to load the routing table and local lessons in Copilot CLI.

## 0.3.0

- Removed the Claude Code manifests (`.claude-plugin/`). The plugin targets GitHub Copilot only.
- Added `.gitattributes` so Windows checkouts keep LF line endings. A CRLF checkout made two azops tests fail and would send `\r` in Run Command shell scripts to Linux VMs.
- Documented that Copilot CLI loads a local marketplace in place, so the extracted directory must stay where it is.

## 0.2.0

- Moved the plugin into `.github/plugins/azure-sre` and added marketplace manifests for GitHub Copilot and Claude Code.
- Added `update-skill` to capture lessons as local skill or routing edits and regression cases.
- Added offline installation instructions and a packaging script.

## 0.1.0

- Released five read-only skills: `azops`, `azure-daily-ops`, `azure-net-debug`, `azure-resource-investigate`, and `entra-signin-debug`.
