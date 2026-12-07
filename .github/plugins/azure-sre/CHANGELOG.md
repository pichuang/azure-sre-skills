# Changelog

## Unreleased

- Renamed the marketplace from `azure-sre-skills` to `pichuang`. The plugin now installs as `azure-sre@pichuang`.
- Removed the Claude Code manifests (`.claude-plugin/`). The plugin targets GitHub Copilot only.
- Added `.gitattributes` so Windows checkouts keep LF line endings. A CRLF checkout made two azops tests fail and would send `\r` in Run Command shell scripts to Linux VMs.
- Documented that Copilot CLI loads a local marketplace in place, so the extracted directory must stay where it is.

## 0.2.0

- Moved the plugin into `.github/plugins/azure-sre` and added marketplace manifests for GitHub Copilot and Claude Code.
- Added `update-skill` to capture lessons as local skill or routing edits and regression cases.
- Added offline installation instructions and a packaging script.

## 0.1.0

- Released five read-only skills: `azops`, `azure-daily-ops`, `azure-net-debug`, `azure-resource-investigate`, and `entra-signin-debug`.
