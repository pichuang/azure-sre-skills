# Changelog

## Unreleased

- Added installers for `azops`: `scripts/install.sh` for macOS and Linux, and `scripts/install.ps1` for Windows PowerShell 5.1 and PowerShell 7. They pick the release for your OS and CPU, check its SHA256, install without administrator rights, and upgrade or uninstall on request. Both take the same options and use the same exit codes. They don't change your `PATH` or shell startup files, and print the line to add instead.
- Added `azops` release builds for `osx-arm64`, `osx-x64`, `linux-x64`, `linux-arm64`, `win-x64`, and `win-arm64`. A release workflow attaches the archives, their `.sha256` files, and `SHA256SUMS` to a draft release when a `v*` tag is pushed. It doesn't change a release that's already published.
- Fixed `azops` on Windows: it finds `az.cmd`, expands `~\` in profile paths, and writes UTF-8 to the console. `--auth sp` now says that it needs macOS Keychain when you run it on Linux or Windows.
- `dotnet publish` on `AzOps.csproj` now builds a self-contained executable for the current OS and CPU and rejects unsupported runtime identifiers. `build.ps1` tests and publishes on every platform, and `build.sh` forwards to it, so `build.sh` now needs PowerShell 7.
- Added a CI workflow that tests, builds, and installs `azops` on Linux, macOS, and Windows.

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
