# Changelog

## Unreleased

- Added installers for `azops`: `scripts/install.sh` for macOS and Linux, and `scripts/install.ps1` for Windows PowerShell 5.1 and PowerShell 7. They pick the release for your OS and CPU, check its SHA256, install without administrator rights, and upgrade or uninstall on request. Both take the same options and use the same exit codes. They don't change your `PATH` or shell startup files, and print the line to add instead.
- Added `azops` release builds for `osx-arm64`, `osx-x64`, `linux-x64`, `linux-arm64`, `win-x64`, and `win-arm64`. A release workflow attaches the archives, their `.sha256` files, and `SHA256SUMS` to a draft release when a `v*` tag is pushed. It doesn't change a release that's already published.
- Fixed `azops` on Windows: it finds `az.cmd`, expands `~\` in profile paths, and writes UTF-8 to the console. `--auth sp` now says that it needs macOS Keychain when you run it on Linux or Windows.
- `dotnet publish` on `AzOps.csproj` now builds a self-contained executable for the current OS and CPU and rejects unsupported runtime identifiers. `build.ps1` tests and publishes on every platform, and `build.sh` forwards to it, so `build.sh` now needs PowerShell 7.
- Added a CI workflow that tests, builds, and installs `azops` on Linux, macOS, and Windows.
- Added four preview skills that work as slash commands and as plain questions: `az-conn`, `az-check`, `az-run` (preview only), and `az-help`.
- Added `azops conn`, `azops check`, and `azops run`. They need no profile, find firewalls, flow logs, and workspaces with Resource Graph, and report the conclusion, basis, unknowns, next steps, and elapsed time. `azops run` only previews; it has no code path that sends Run Command.
- Added name resolution shared by the three commands. A name is used only when exactly one resource has it and the search covered every subscription; otherwise azops lists up to 10 candidates and never guesses.
- Added `azops preview-capability` and `azops conn --proto`. The preview skills use a copy of `azops` only when it prints the expected capability ID.
- `azops check` counts Activity Log operations and events without an operation ID apart, and places an alert in the period only when it has a start time. An alert marked Fired is reported as a finding to confirm and never as the current state, except that an Activity Log alert, which is known to keep no state, counts only as history from the period; an alert that started after the check is left out. `azops conn` and `azops run` check every resource ID against `--sub` before the first read.
- The preview commands exit with 0 when every planned source finished, 1 when the run is incomplete, and 2 when there is no result. Their output never contains a command built from the input, an Azure error message, or the text of a script.
- The preview skills check each value against a list of allowed characters before they run `azops`, use the copy of `azops` in the plugin first, and stop when `azops` isn't available. They have no fallback queries. On Windows they have PowerShell steps for finding `azops.exe`, quoting, and the temporary script file; these steps haven't been run on a Windows machine yet. The capability ID is now `azure-sre-preview-6`.
- Fixed `azops` reporting `FAILED: not signed in` when the Azure CLI failed for another reason, as it can when two commands run at the same time and one reads the token cache while the other updates it. azops now says `not signed in` only when the Azure CLI says there is no account or the sign-in expired. Other failures are `FAILED: could not read the sign-in state` with a category and exit code 1, after at most two more tries when the failure is one that can pass; requests for the same token take turns and share the result. The preview skills answer such an error in the user's language under the same five headings.
- `azops conn`, `check`, and `run` now ask for a token before their first read and report a failed token request the way the other commands do, with fixed wording and no report. Each Activity Log request of `check` counts toward the limit of 50 in 30 seconds, and `check` doesn't follow an Activity Log link to another path. `check` counts an Activity Log record that has no resource ID and marks the report `Partial`; it no longer takes the record's `authorization.scope` as its resource. `run --file` expands a leading `~`. Ctrl-C during a read cancels the command with no report, an error is printed as JSON only when the parsed command asked for JSON, and a Resource Graph reply in an unexpected format is one failed source.
- `azops check` now says `Available when read` where it said `Available now`.
- `azops check` now reports the latest change record and the latest write in the Activity Log as two sentences, lists a write that was only accepted with its status, and says when the two do not agree. The account on a change record is reported as where the record is filed; the report compares it only with writes and deletes on the same resource, says how far away the nearest one is, and never takes closeness in time as proof of who made the change. A status that isn't final is marked as not confirmed as completed. The counts moved to the basis.
- `azops check` names callers through Microsoft Graph and shows one application once with both of its IDs when the directory or an app-only request shows they are one application, reads whether `Microsoft.ResourceHealth` is registered when Resource Health fails and gives it as the cause only when the failed read says so, reports diagnostic settings as not applicable for a type that answers HTTP 400 `ResourceTypeNotSupported`, shows the Azure Arc agent status, and starts with "Can't yet tell" whenever something wasn't read. A name lookup that fails or runs out of time never stops the report or makes it partial.
- `azops run` reports `TargetTypeUnsupported` and names what it found when a target isn't an Azure VM, and prints the script and risk lines on every report.
- `azops conn` no longer suggests a longer time range when no log was queried. When neither address is readable, it tells you to check the addresses, the tenant and subscription, and the other network.
- Name problems now give a ready command with the resource ID when exactly one resource name contains the input, and list up to three similar names when nothing is found. None of them is used without your choice.
- The text reports name the subscriptions that were searched, and `Elapsed` is now `Total time`. The capability ID is `azure-sre-preview-6`.
- The preview skills answer entirely in your language, give status words in plain words, call the plugin's `azops` by its full path without looking for it first, and send "who changed it" questions to `/az-check`. The README starts with the command list and has a section for Claude Code with permission rules for the `preview-capability`, `conn`, and `check` subcommands only.
- Removed the `net-path` and `--include-children` steps from the routing instructions and skills, and replaced `az resource show` with Resource Graph.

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
