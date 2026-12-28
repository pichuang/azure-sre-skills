# Changelog

## Unreleased

### What's new

- **`/az-check` adds a security part.** After the health result is final, `azops check` reads five more sources for the resource: the subscription's Microsoft Defender for Cloud plan settings, Defender assessments, Defender alerts that name the resource by its Azure resource ID, Azure Policy states, and role assignments at or above the resource. The report gets a `Security` section after `Still unknown`, the answer gets a 資安檢查 part before the next steps, and `--json` gets a `security` object.
  - It can't change the health result, the first line of the report, or the exit code. Read the first line under `Security` (`Complete`, `Partial`, or `NotChecked`) for the state of the security reads.
  - An unhealthy assessment of severity High or Critical is listed as confirmed risk. Medium and Low assessments and policy states that aren't compliant are listed as needing confirmation. At most five items are listed in the text; the rest are counted, and the JSON has all of them.
  - A source that returned nothing is reported as not checked, never as "none found": the cause can be a missing permission. The report never says a resource is secure or compliant and gives no score.
  - Everything is read-only. It reads names, statuses, severities, and times, and no secret, key, or setting value. Names from Azure are cleaned and masked before they are printed, and a value outside the lists `azops` knows is printed as `Unrecognized`. A built-in policy definition is named by a GUID, which is masked; `azops` reads its display name with one GET per definition (five at most; `Coverage` says how many more were left without one) and, when it can't, says the name is masked and numbers the item.
  - A Resource Graph result counts as read to the end only when the reply proves it; otherwise the source is `PagingIncomplete` and nothing is said about what wasn't found.
  - `azops` turns off the Azure SDK's request log and trace for all its requests: they record request paths, which hold the subscription ID and resource names.
  - **Setting checks for four kinds of resource.** For a storage account, a key vault, an App Service app (web app, function app, or deployment slot), and an Azure SQL logical server or database, `azops check` also reads the resource's own settings. It lists 21 rules and compares the settings with 20 of them; the 21st, SQL auditing (Q5), is never run and is always reported as not checked. The rules cover: secure transfer, anonymous blob access, network rules, minimum TLS versions, shared key access, soft delete and purge protection, Azure RBAC on a vault, audit logs, HTTPS only, FTPS, remote debugging, managed identity, public network access, Microsoft Entra-only authentication, and SQL auditing. The `azops` README lists each rule: the field it reads, the values that are a hit, and the official page for the field.
    - A hit is listed with the field and the value that were read. A field that is missing or holds an unknown value is listed under `Not checked` as `FieldUnknown`; `azops` never fills in a default and never reports a missing field as safe.
    - It adds one Resource Graph query; for a key vault one GET (its diagnostic settings), for a SQL server or database one GET (the server's firewall rules), and for an App Service app or slot a second Resource Graph query and no GET. It never calls `listKeys` or reads app settings, connection strings, publishing credentials, or anything in a vault. Of a reply only the named fields are kept, and network rules, access policies, and firewall rules are reported as counts.
    - It sends no request whose documented reply has a field for a secret. So it doesn't send `GET config/web` (the reply model has a storage access key): the TLS, FTPS, and remote debugging settings of an app come from the `appserviceresources` table of Resource Graph, where the query names the four fields, and they can be older than the live setting. It doesn't send `GET auditingSettings` of a SQL server either (the reply model has a storage account key): SQL auditing (Q5) is always listed under `Not checked`, with the way to look at it in the portal.
    - A "no hit" and a disagreement with Defender need a reply that was read to the end, with every row used and one row for the resource. From a reply that isn't whole, a value that meets a rule is still reported and says what is missing; the other rules of that reply are `Not checked`. Two rows for the resource that differ are `ConflictingRows`, in whichever order they came.
    - `SecuredByPerimeter` on a storage account, a key vault, or a SQL server needs confirmation: `azops` doesn't read the rules of a network security perimeter.
    - A setting lowers an unhealthy Defender verdict (a disagreement) only when the Defender assessments were also read to the end with every row used. Otherwise the item keeps Defender's severity, and the setting's value is shown beside the verdict with a line that says the two weren't compared.
    - A key vault with an enabled audit log and another log that can't be judged is `FieldUnknown`, with the audit log shown as found and the number of logs that couldn't be judged.
    - When setting checks are listed under `Not checked`, the first line of `Security` gives their number (`settingsNotChecked` in the JSON), so SQL auditing shows there too.
    - A key vault whose settings came back without `enablePurgeProtection`, and a SQL server whose `minimalTlsVersion` is `None`, are listed as needing confirmation, with the reason and the way to confirm. Neither is reported as a confirmed risk or as safe.
    - A SQL database is judged by its server, and `Coverage` says that the settings read are the server's. Deployment slots are tested with synthetic replies only. Other resource types have no setting checks, and `Not checked` says so.
  - A row of the assessments, alerts, or policy states is used only when it names the resource that was asked about, and that is checked before duplicates are dropped and before a policy display name is asked for. A row that names something else, or that isn't a JSON object, is counted and not used; the rows beside it are kept. The source is then `RowsNotUsed` and the section `Partial`, and `Not checked` lists the rows as `NotThisResource`.
  - When more than one Defender assessment has the key of a setting check, none is tied to the setting, and `Not checked` says so (`AmbiguousAssessment`).
  - A row that comes back twice is handled per kind of row; the `azops` README has the table. One role assignment ID is one assignment whatever its description or times; copies that differ in scope, role, or principal are a conflict, are in no number, and make the source `RowsNotUsed`. A role assignment row is used only when its ID and type fit the scope it gives. One alert ID is one alert; records that differ are said on the alert, which is shown by the record that is still active and most severe, or by the most severe one when none is still active. Assessments and policy states that disagree are all kept. Role numbers are given when the list was read to the end, with the rows that weren't used counted beside them; in the JSON, `roleAssignments.countsComplete` is `false` then.
  - The plan of the resource type is named only when the plan list was read to the end.
- Use `update-skill` to save a local lesson without a checkout. Ask to promote the lesson when you want to update a skill or the routing table in your checkout.
- Keep local lessons in `${COPILOT_HOME:-$HOME/.copilot}/azure-sre/learned/azure-sre-learned.instructions.md`. The file stays outside the plugin installation folder, so plugin updates won't overwrite it.
- Follow approved local lessons when they conflict with default routing. Suggest saving a lesson after a correction or repeated queries.
- Use comma-separated folders in `COPILOT_CUSTOM_INSTRUCTIONS_DIRS` to load the routing table and local lessons in Copilot CLI.

### Known limitations

- Three cases of the security part were verified with test data only, not in a real environment: a sign-in with no permission on the resource, a sign-in with read-only permission, and a sign-in that can see the resource but not its security data. The real runs all used a sign-in with Owner on the subscription.
- The setting checks of a deployment slot were also verified with test data only. That includes the slot's configuration row in Resource Graph (`microsoft.web/sites/slots/config`): the documentation lists it, and it wasn't read in a real environment.
- SQL auditing (Q5) isn't read, so `azops` never says whether it is on.
- The TLS, FTPS, and remote debugging settings of an App Service app are read from Resource Graph and can be older than the live setting.
- A SQL server whose `minimalTlsVersion` is `None` was verified with test data only.

### Upgrade from 0.4.0

1. Update the plugin and install the matching `azops`. `/az-conn`, `/az-check`, and `/az-run` now use a copy of `azops` only when `azops preview-capability` prints exactly `azure-sre-preview-7`; a 0.4.0 build prints `azure-sre-preview-6` and is refused. With the plugin updated and `azops` still at 0.4.0, the three skills stop before they run anything, say which copies they tried and what each printed, and give the install commands. They don't run the 0.4.0 build, so `/az-check` never reports a security check that wasn't made. The installer installs the latest published release: until a release with this change is published, it installs 0.4.0 again, and the way to get a matching `azops` is to build it from source (`bash tools/azops/build.sh` in the plugin folder).
2. A sign-in that can read the resource but not the Defender or Policy data still gets the health report as before. The security part then says which sources returned nothing or were denied. It hasn't been tested with a sign-in that has less than Owner on the subscription.
3. If you parse the JSON of `check`, the existing fields keep their names and structure. One sentence in `unknown`, about role assignments above the resource, has new wording: it now ends by saying that the current role assignments are reported under `Security`, so don't compare that text with a fixed string. `security` is a new top-level object.
4. `check` sends five more read requests for each run, and up to five more for the display names of policy definitions. A storage account adds one more; a key vault, an App Service app or slot, and a SQL server or database add two. Measured against one VM, 20 runs each: the median run went from 3.0 to 4.9 seconds and the 95th percentile from 4.2 to 5.5 seconds. The security reads stop after 30 seconds at most.

## 0.4.0

This release adds four preview commands for everyday Azure questions and the first `azops` builds that you can install without building them yourself.

### What's new

- **Four preview commands.** They work as slash commands and as plain questions in GitHub Copilot CLI. `/az-conn`, `/az-check`, and `/az-run` only read from Azure, use your current `az login`, and need no profile. `/az-help` answers from its own page: it needs no sign-in and no `azops`.

  | Command | What it answers |
  | --- | --- |
  | `/az-conn <src> <dst> [port] [time range]` | Was traffic between two addresses blocked, would it be blocked now, and do the forward and return routes differ? |
  | `/az-check <resource ID or name> [time range]` | What state is one resource in: does it exist, is it healthy, what changed and which account the change is filed under, which alerts fired, and where do its logs go? |
  | `/az-run <VM or scope> <script>` | A preview of a script for Azure VMs: the targets, the risk category, and the expected time. It never runs the script. |
  | `/az-help [command]` | The commands, with usage and examples. |

  Each answer of `/az-conn`, `/az-check`, and `/az-run` has the same five parts: conclusion, basis, what is still unknown, next steps, and total time. A source that wasn't logged, wasn't evaluated, was denied, or failed is reported as such, and never as "not blocked" or "healthy".
- **Installers for macOS, Linux, and Windows.** One command downloads `azops` for your OS and CPU, checks its SHA256, and installs it into your user profile. You don't need administrator rights, .NET, or PowerShell 7. See the quick start in the repository README.
- **`azops` builds for six platforms:** `osx-arm64`, `osx-x64`, `linux-x64`, `linux-arm64`, `win-x64`, and `win-arm64`.
- **Offline install packages for all six platforms.** Each archive includes `azops`, the `azure-sre` plugin, and both installers. The installers in an archive install only from it and never download. Azure CLI and GitHub Copilot CLI aren't included or downloaded. See [Install in an offline or restricted environment](../../../README.md#install-in-an-offline-or-restricted-environment).

### Upgrade from 0.3.0

1. Update the plugin: `copilot plugin update azure-sre@pichuang`.
2. Install `azops` with the quick start command in the README. Release 0.3.0 had no `azops` builds, so there's no earlier installed version to remove.
3. If you built `azops` from source before, build it again or remove the old copy. `/az-conn`, `/az-check`, and `/az-run` try the plugin folder first and `PATH` second. They use a copy only when `azops preview-capability` exits with code 0 and prints exactly `azure-sre-preview-6`. They stop only if neither copy passes. In that case, they give the install command first and the build from source second, and run neither.
4. If you copied `azure-sre.instructions.md` into a repository, compare it with the new file and merge the changes. It no longer starts with `net-path`: that command now runs only after the user approves the step separately. The `--include-children` steps are gone from it.
5. `build.sh` now needs PowerShell 7, because it forwards to `build.ps1`. The installers don't.

### Known limitations

- The four commands are a preview. Read the basis and verify the result before you act on it.
- In the release rehearsal before this version, the `osx-arm64`, `linux-x64`, and `win-x64` builds were installed and started on GitHub-hosted runners. The `osx-x64`, `linux-arm64`, and `win-arm64` builds were built and their archives were checked, but that rehearsal didn't start them.
- On Windows, CI runs the `azops` unit tests and the installer tests on GitHub-hosted runners, the installer with Windows PowerShell 5.1 and PowerShell 7. No preview command has been run against Azure from Windows, and the PowerShell steps in the skills haven't been run on a Windows machine yet.
- Linux builds need glibc, so Alpine and other musl-based distributions aren't supported.
- `/az-run` only previews, and only for Azure VMs. It has no way to run a script.
- `/az-conn` works with IPv4 only; a VM or NIC name stands for its IPv4 address. From flow logs it reads virtual network flow logs that send to Traffic Analytics, not NSG flow logs, and it reads no flow record when one address is public. It queries at most five log workspaces and says which ones it left out. It doesn't follow a route through a virtual network gateway, which includes a Virtual WAN secured hub.
- `/az-check` reads role assignments made on the resource itself, not the ones it inherits from its resource group, subscription, or management group.
- `azops --auth sp` works only on macOS.
- `/az-user` isn't available yet. Ask sign-in questions in plain words, and the `entra-signin-debug` skill handles them. This release has nothing for Azure SRE Agent.

### All changes

- Added installers for `azops`: `scripts/install.sh` for macOS and Linux, and `scripts/install.ps1` for Windows PowerShell 5.1 and PowerShell 7. They pick the release for your OS and CPU, check its SHA256, install without administrator rights, and upgrade or uninstall on request. Both take the same options and use the same exit codes. They don't change your `PATH` or shell startup files, and print the line to add instead.
- Added `azops` release builds for `osx-arm64`, `osx-x64`, `linux-x64`, `linux-arm64`, `win-x64`, and `win-arm64`. A release workflow attaches the archives, their `.sha256` files, and `SHA256SUMS` to a draft release when a `v*` tag is pushed. It doesn't change a release that's already published.
- Fixed `azops` on Windows: it finds `az.cmd`, expands `~\` in profile paths, and writes UTF-8 to the console. `--auth sp` now says that it needs macOS Keychain when you run it on Linux or Windows.
- `dotnet publish` on `AzOps.csproj` now builds a self-contained executable for the current OS and CPU and rejects unsupported runtime identifiers. `build.ps1` tests and publishes on every platform, and `build.sh` forwards to it, so `build.sh` now needs PowerShell 7. `global.json` at the repository root selects the .NET 10 SDK when a newer SDK is installed next to it, and `build.ps1` runs `dotnet` from its own folder so that this applies wherever it is called from; a `DOTNET` or `-Output` given as a relative path still refers to the caller's folder.
- Added a CI workflow that tests, builds, and installs `azops` on Linux, macOS, and Windows.
- Added four preview skills that work as slash commands and as plain questions: `az-conn`, `az-check`, `az-run` (preview only), and `az-help`.
- Added `azops conn`, `azops check`, and `azops run`. They need no profile, find firewalls, flow logs, and workspaces with Resource Graph, and report the conclusion, basis, unknowns, next steps, and elapsed time. `azops run` only previews; it has no code path that sends Run Command.
- Fixed `azops conn` for virtual network flow logs: it reads a flow log's enabled state when Resource Graph returns `1` or `0`, finds the NIC a Traffic Analytics record was captured at from `FlowDirection` and the NIC columns when `FlowCapturedAtResourceId` is empty, and matches the short forms of `FlowLogResourceId`. A record whose two ends, capture resource ID, or flow direction disagree with the NICs that were asked about decides nothing. An NSG deny in such a flow log is now reported as a block with its rule. A state that can't be read is reported as unknown, not as disabled.
- Fixed `azops check` to read the current Resource Health status with one GET of `availabilityStatuses/current`. The list of status records is used for the history only, so a list entry without a state no longer leaves the current state unread, and a failed single read is reported as not read. A resource that is Unavailable because of a user's action (a stopped VM, for example) gets the verdict `UnavailableByUserAction` and isn't reported as a problem or as healthy. A status time that is the time of the read is no longer given as the start.
- `azops conn` now prints the NIC and VM of both ends right under the answer, puts the records that match the question first in `Basis`, reads the `VirtualNetwork` service tag as matching when both NICs are in one virtual network, reports an effective route or NSG read that Azure gives only for a NIC on a running VM as not applicable and not as a failed read, mentions application rule Deny records from the same source, and says when flow records of the last hour may be missing.
- `azops check` now counts failed rows of the Policy category apart from failed operations, says how many failed operations carry `RequestDisallowedByPolicy`, no longer calls an accepted operation unfinished when its end is logged under another operation ID, names another record as an operation's end only when the match is one to one, reports the latest action and the role assignment writes and deletes on the resource by outcome, and says first that a VM is stopped.
- Partial name matches that start with the name and are resources of their own are listed first. `azops run` no longer counts a trailing newline as a line of the script.
- Added name resolution shared by the three commands. A name is used only when exactly one resource has it and the search covered every subscription; otherwise azops lists up to 10 candidates and never guesses.
- Added `azops preview-capability` and `azops conn --proto`. The `az-conn`, `az-check`, and `az-run` skills use a copy only when the capability check exits with code 0 and prints exactly `azure-sre-preview-6`. They stop only if neither copy passes.
- `azops check` counts Activity Log operations and events without an operation ID apart, and places an alert in the period only when it has a start time. An alert marked Fired is reported as a finding to confirm and never as the current state, except that an Activity Log alert, which is known to keep no state, counts only as history from the period; an alert that started after the check is left out. `azops conn` and `azops run` check every resource ID against `--sub` before the first read.
- `azops conn`, `check`, and `run` exit with 0 when every planned source finished, 1 when the run is incomplete or the sign-in state couldn't be read, and 2 when there is no result. Their output never contains a command built from the input, an Azure error message, or the text of a script.
- The `az-conn`, `az-check`, and `az-run` skills check each value against a list of allowed characters before they run `azops`, use the copy of `azops` in the plugin first, and stop when `azops` isn't available. They have no fallback queries. The `az-help` skill runs no command. On Windows they have PowerShell steps for finding `azops.exe`, quoting, and the temporary script file; these steps haven't been run on a Windows machine yet. The capability ID is now `azure-sre-preview-6`.
- Fixed `azops` reporting `FAILED: not signed in` when the Azure CLI failed for another reason, as it can when two commands run at the same time and one reads the token cache while the other updates it. azops now says `not signed in` only when the Azure CLI says there is no account or the sign-in expired. Other failures are `FAILED: could not read the sign-in state` with a category and exit code 1, after at most two more tries when the failure is one that can pass; requests for the same token take turns and share the result. The `az-conn`, `az-check`, and `az-run` skills answer such an error in the user's language under the same five headings.
- `azops conn`, `check`, and `run` now ask for a token before their first read and report a failed token request the way the other commands do, with fixed wording and no report. Each Activity Log request of `check` counts toward the limit of 50 in 30 seconds, and `check` doesn't follow an Activity Log link to another path. `check` counts an Activity Log record that has no resource ID and marks the report `Partial`; it no longer takes the record's `authorization.scope` as its resource. `run --file` expands a leading `~`. Ctrl-C during a read cancels the command with no report, an error is printed as JSON only when the parsed command asked for JSON, and a Resource Graph reply in an unexpected format is one failed source.
- `azops check` now says `Available when read` where it said `Available now`.
- `azops check` now reports the latest change record and the latest write in the Activity Log as two sentences, lists a write that was only accepted with its status, and says when the two do not agree. The account on a change record is reported as where the record is filed; the report compares it only with writes and deletes on the same resource, says how far away the nearest one is, and never takes closeness in time as proof of who made the change. A status that isn't final is marked as not confirmed as completed. The counts moved to the basis.
- `azops check` names callers through Microsoft Graph and shows one application once with both of its IDs when the directory or an app-only request shows they are one application, reads whether `Microsoft.ResourceHealth` is registered when Resource Health fails and gives it as the cause only when the failed read says so, reports diagnostic settings as not applicable for a type that answers HTTP 400 `ResourceTypeNotSupported`, shows the Azure Arc agent status, and starts with "Can't yet tell" whenever something wasn't read. A name lookup that fails or runs out of time never stops the report or makes it partial.
- `azops run` reports `TargetTypeUnsupported` and names what it found when a target isn't an Azure VM, and prints the script and risk lines on every report.
- `azops conn` no longer suggests a longer time range when no log was queried. When neither address is readable, it tells you to check the addresses, the tenant and subscription, and the other network.
- Name problems now give a ready command with the resource ID when exactly one resource name contains the input, and list up to three similar names when nothing is found. None of them is used without your choice.
- The text reports name the subscriptions that were searched, and `Elapsed` is now `Total time`. The capability ID is `azure-sre-preview-6`.
- The preview skills answer entirely in your language. The `az-conn`, `az-check`, and `az-run` skills give status words in plain words, call the plugin's `azops` by its full path without looking for it first, and send "who changed it" questions to `/az-check`. The README starts with the command list and has a section for Claude Code with permission rules for the `preview-capability`, `conn`, and `check` subcommands only.
- The routing instructions no longer start with `net-path`: it runs only after the user approves that step separately. Removed the `--include-children` steps from the routing instructions and skills, and replaced `az resource show` with Resource Graph.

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
