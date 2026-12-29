---
name: az-run
description: "Preview a script before anyone runs it on Azure VMs: the targets, the script's size and hash, the risk category, and the expected time with its confidence. Arguments: <VM or scope> <script>. Preview only; this skill never runs anything on a VM. Use for /az-run and for questions such as '我想在這台 VM 跑這段指令，先幫我看會影響什麼', 'preview this script for these VMs', or 'what would this command do on vm-app-01'."
argument-hint: "<VM or scope> <script>"
---

# Preview a script for VMs

Arguments from the slash command: `$ARGUMENTS`

This skill previews. It doesn't run the script, and it doesn't give the user a command that would run it. If the user asks you to run the script, say that this trial version only previews.

## 1. Get the arguments

| Argument | Required | Format |
| --- | --- | --- |
| VM or scope | Yes | A VM resource ID or name, several separated by commas (up to 50), or a resource group ID such as `/subscriptions/<subscription-id>/resourceGroups/<resource-group>` for every VM in it. |
| Script | Yes | The text to preview. Everything after the first argument. It can hold any character, because it never goes on the command line. |

If one is missing, ask for that one only and show the example `/az-run vm-app-01 systemctl status nginx`.

## 2. Run azops

Before step 1, find azops and run the capability check ([Find azops](#find-azops)). Create no file and no folder until a copy has passed it: when none passes, or the check is refused, stop there with nothing to remove.

The script can hold secrets, so it goes in a private folder outside the repository and is removed on every path out of this skill. If the session is ended from outside, the file can remain; the removal step can't cover that.

1. Make the folder. `mktemp -d` creates it for the current user only, under the system's temporary folder:

   ```bash
   d="$(mktemp -d)" && chmod 700 "$d" && cd -P "$d" && pwd -P
   ```

   If the printed path is inside the current repository or working tree, don't use it: remove it and stop.

   In PowerShell on Windows, run this block as one command. It stops before it creates anything when a folder on the way to the temporary folder is a link, or when the new folder would be inside the repository or the working folder (compared by whole folder names). It then creates the folder, limits it to the current user, and reads the permissions back:

   ```powershell
   $ErrorActionPreference = 'Stop'
   $d = [System.IO.Path]::GetFullPath((Join-Path ([System.IO.Path]::GetTempPath()) ([System.IO.Path]::GetRandomFileName())))
   for ($p = Split-Path -Parent $d; $p; $p = Split-Path -Parent $p) { if ((Get-Item -LiteralPath $p -Force).Attributes -band [System.IO.FileAttributes]::ReparsePoint) { throw "stop: $p is a link" } }
   $roots = @((Get-Location).ProviderPath); try { $top = & git rev-parse --show-toplevel 2>$null; if ($LASTEXITCODE -eq 0 -and $top) { $roots += $top } } catch { }
   foreach ($r in $roots) { $root = [System.IO.Path]::GetFullPath($r).TrimEnd('\', '/') + '\'; if (($d + '\').StartsWith($root, [System.StringComparison]::OrdinalIgnoreCase)) { throw 'stop: the folder would be inside the repository or the working folder' } }
   $me = [System.Security.Principal.WindowsIdentity]::GetCurrent().User
   $acl = New-Object System.Security.AccessControl.DirectorySecurity
   $acl.SetAccessRuleProtection($true, $false)
   $acl.AddAccessRule((New-Object System.Security.AccessControl.FileSystemAccessRule($me, 'FullControl', 'ContainerInherit,ObjectInherit', 'None', 'Allow')))
   New-Item -ItemType Directory -Path $d | Out-Null
   try { Set-Acl -LiteralPath $d -AclObject $acl; $now = Get-Acl -LiteralPath $d; $others = @($now.GetAccessRules($true, $true, [System.Security.Principal.SecurityIdentifier]) | Where-Object { $_.IdentityReference -ne $me }); if (-not $now.AreAccessRulesProtected -or $others.Count -gt 0) { throw 'stop: the folder is not private' } } catch { [System.IO.Directory]::Delete($d, $false); throw }
   $d
   ```

   If the block stops with an error, or prints anything other than one folder path, don't write the script anywhere. Quote the error and stop.
2. Write the script to `<that folder>/script.txt` exactly as the user gave it. Use the file-writing tool, not a shell command, so the text never passes through the shell. Then limit the file to the current user:

   ```bash
   chmod 600 '<that folder>/script.txt'
   ```

   On Windows, the file is `<that folder>\script.txt` and this step is skipped.

3. Run the preview:

   ```bash
   azops run '<VM or scope>' --file '<that folder>/script.txt'
   ```

   ```powershell
   & '<full path to azops.exe>' run '<VM or scope>' --file '<that folder>\script.txt'
   ```

4. Remove the file and the folder. Do this after the run, and also when you stop early for any reason after step 1: azops isn't available, the input is refused, the run fails, or the user cancels.

   ```bash
   rm -f '<that folder>/script.txt' && rmdir '<that folder>'
   ```

   ```powershell
   $d = '<that folder>'; $f = Join-Path $d 'script.txt'; try { if (Test-Path -LiteralPath $f) { Remove-Item -LiteralPath $f -Force -ErrorAction Stop }; [System.IO.Directory]::Delete($d, $false); 'removed' } catch { "not removed: $($_.Exception.Message)" }
   ```

   The PowerShell line skips a file that was never written, stops when an existing file can't be removed, and removes the folder only when it is empty.

   If the removal fails or the environment blocks it, don't try another way to delete it. Tell the user that the script is still at that path, give the path, and ask them to delete it.

Don't use `--script` from this skill. `--rg '<resource-group>'` or `--sub '<subscription-id>'` narrows a name search.

azops reads the targets from Resource Graph and sends nothing to any VM. A target found by name always needs the user's confirmation: show its full resource ID and ask whether it is the VM they mean. A partial name match is never a target.

In the answer, put these under 結論. The targets stay first, because this preview is what the user reads before anything is run: the first sentence of 結論 names the targets and says that nothing was sent, and the lines right after it give each target's full resource ID, type, resource group, subscription, and reported power state. Then the script (kind when azops names one, line count, SHA-256), the risk level with the matched categories, and the expected time as a range with its confidence.

- `TargetTypeUnsupported`: azops found the name or was given a resource ID, but it isn't an Azure VM. Say what was found, with its type and resource ID as azops printed them, and that `/az-run` only supports Azure VMs (an Azure Arc machine isn't one). When azops adds that the lookup was cut short or didn't cover every subscription, say that too: other resources with the name may exist. Don't tell the user to check the spelling.
- Always report the script's risk category even when no target was accepted: azops prints the `Script` and `Risk` lines on every report, also when the name wasn't found, needs a choice, or is another type.
- Don't show the script text in the answer, and don't quote parts of it. azops prints only its line count, size, hash, and risk categories, and so do you.
- `NoChangePatternFound` is a text check. It doesn't prove the script is read-only, so don't call the script safe.
- A reported power state isn't readiness. azops doesn't check the VM agent, so don't say the script would succeed or fail on a target.
- When the targets mix operating systems or one doesn't report its OS, the script kind is undetermined. Don't guess it.

<!-- shared:az-rules -->
## Check the input before you run anything

Do this for every value that goes on the command line. Check the user's own text; don't clean it up or guess what they meant.

| Value | Allowed |
| --- | --- |
| IP address | Four decimal numbers from 0 to 255 separated by dots, with no leading zero: `10.0.1.4` |
| Name or resource ID | Letters, digits, and `/ . _ - ( )` only. A list of `/az-run` targets may also use commas. |
| Port | Digits only, 1 to 65535 |
| Time range | Digits followed by one of `m`, `h`, `d` |
| Subscription ID | A GUID |
| Protocol (`/az-conn` only) | `tcp`, `udp`, or `icmp` |

- If a value has any other character (a space, a quote, `$`, `;`, `|`, `&`, `<`, `>`, a backtick, a backslash, or a line break), don't run azops. Tell the user which value isn't accepted, show the allowed characters, and ask for it again.
- A name can't start with `-`. azops refuses a name that looks like an option.
- Put each accepted value in single quotes as its own argument. The allowed characters contain no quote, so nothing needs escaping. Never build the command with `eval`, `sh -c`, a here-document, or command substitution, and never join values into one string.
- A folder or file path that you put on the command line isn't user input, but it can contain a single quote. Inside the single quotes, write each one as `'\''`. Change nothing else in the path.
- In PowerShell the same rules hold, with three differences. Start the line with the call operator and the full path, `& '<full path to azops.exe>'`, because a quoted path alone is only a string. Inside the single quotes, write a single quote in a path as `''`. Never build the command with `Invoke-Expression`, `cmd /c`, `Start-Process`, or a string that is run later, and don't use double quotes, which expand `$` and backticks. In `cmd`, start `powershell` or `pwsh` first; there are no steps for `cmd` quoting.
- If the user gives a resource ID together with a subscription, the two must agree. azops checks every resource ID in the command first and refuses a mismatch before it reads anything; pass that on and ask which one is right.
- azops checks the values again. If it refuses one, quote its message and ask the user for the value.

## Find azops

Use the bash steps on macOS and Linux. On Windows, use the PowerShell steps, in Windows PowerShell 5.1 or PowerShell 7, where the executable is `azops.exe`. The PowerShell steps haven't been run on a Windows machine yet. If one of them fails, quote the error, say that the Windows steps of this preview are untested, and stop. Don't try another way. A copy that isn't there, or a copy that fails the capability check, isn't a failed step: go on to the next candidate.

Use the first copy that passes the capability check. When the plugin has no copy, or its copy prints another capability ID or exits with another code, try the copy on `PATH` next. Don't build or install anything without being asked.

1. The copy in this plugin. Don't run a command to find it. This file is `<plugin folder>/skills/<skill name>/SKILL.md`, so the plugin's copy is `<plugin folder>/tools/azops/out/azops`: take the folder your tool gave you for this skill, drop its last two parts, and add `tools/azops/out/azops`. Write it as one absolute path with no `..` in it, and go straight to the capability check below with that path. Don't run `cd`, `ls`, `command -v`, or `which` first: the capability check is also the test that the file is there, and each extra command is one more thing the user has to approve.

   If the capability check says there is no such file and the skill folder is under `.github/skills`, the folder is a link into the plugin. Only then resolve the link, and use the folder this prints:

   ```bash
   cd -P '<folder that holds this SKILL.md>' && cd -P ../../tools/azops/out && pwd -P
   ```

   In PowerShell, this line follows the link first when the skill folder is one, and prints the full path of the plugin's `azops.exe`, or `no copy in the plugin`:

   ```powershell
   $s = Get-Item -LiteralPath '<folder that holds this SKILL.md>' -Force; if ($s.LinkType) { $t = @($s.Target)[0]; if (-not [System.IO.Path]::IsPathRooted($t)) { $t = Join-Path $s.Parent.FullName $t }; $s = Get-Item -LiteralPath $t -Force }; $exe = [System.IO.Path]::GetFullPath((Join-Path $s.FullName '../../tools/azops/out/azops.exe')); if (Test-Path -LiteralPath $exe -PathType Leaf) { $exe } else { 'no copy in the plugin' }
   ```

   If that folder has an executable `azops` (`azops.exe` on Windows), it is a candidate. Call it by that full path.
2. `azops` on `PATH` is the second candidate. In bash, run the capability check with the bare name `azops`; don't look it up first. In PowerShell, look for `azops.exe` by that name, so a `.cmd` or `.bat` file is never taken, and call it by the full path this prints:

   ```powershell
   (Get-Command azops.exe -CommandType Application -ErrorAction SilentlyContinue | Select-Object -First 1).Source
   ```

The capability check is the same for both. Run the candidate with the one argument `preview-capability`:

```bash
'<full path to azops>' preview-capability
```

In PowerShell, print the exit code on the next line:

```powershell
& '<full path to azops.exe>' preview-capability; "exit code $LASTEXITCODE"
```

Use the candidate only when the exit code is 0 and the output is exactly `azure-sre-preview-7`. Any other output or exit code means an older or different build, even when `--help` works: an older preview build prints script text and gives different answers. Don't use it.

If no candidate passes, tell the user which copies you tried and what each printed. A copy in the plugin folder is tried first, and when it is missing or fails the check the copy on `PATH` is tried next, so an older build in the plugin folder doesn't hide a newer installed copy. Then give the user these two ways to get azops, in this order. Give the commands only: don't run them yourself.

1. Install the release. It needs no .NET SDK and no administrator rights. On macOS or Linux:

   ```bash
   sh -c 'f="$(mktemp)" || exit; curl --proto "=https" --proto-redir "=https" -fsSLo "$f" https://raw.githubusercontent.com/pichuang/azure-sre-skills/main/scripts/install.sh && sh "$f" "$@"; s=$?; rm -f "$f"; exit "$s"' install.sh
   ```

   On Windows, in PowerShell:

   ```powershell
   irm https://raw.githubusercontent.com/pichuang/azure-sre-skills/main/scripts/install.ps1 | iex
   ```

   The installer installs the latest published release. If no release with `azops` is published yet, or the installed copy still fails the capability check, use the build from source below. The installer doesn't change `PATH`: when its folder isn't on `PATH`, it prints the line to add. Start a new terminal after adding it.
2. Or build from source: `bash tools/azops/build.sh` in the plugin folder builds azops with the .NET 10 SDK and PowerShell 7 (the first build downloads packages and takes a few minutes). On Windows, `.\tools\azops\build.ps1` run from PowerShell in the plugin folder does the same.

Then stop. Don't answer the question with Azure CLI, Resource Graph, or KQL queries of your own, and don't answer from memory.

A command that your client refused to run is not a copy that failed the check. When the capability check or azops itself is refused (a permission request that was denied, or that nobody could answer in a non-interactive session), say that the client didn't allow the command, quote its message, and tell the user to allow `azops` in the client's permission settings. In GitHub Copilot CLI's non-interactive mode a resource ID that starts with `/` is also checked as a file path: giving the resource by name avoids that, and the repository's README has the option for a full ID and what it removes. Don't tell the user to allow all paths or all tools yourself. Don't give the install commands for that: installing azops again changes nothing.

When the user has already installed azops in this conversation and the check still fails, don't give the same install commands again. Say what the copy printed and what this skill expects. A different ID means the plugin and azops are different versions: the user updates the one that is behind (`copilot plugin update azure-sre@pichuang` for the plugin), or builds from source when no release has a matching azops yet. The same ID from a copy that wasn't used means another copy was tried first; name it.

## Read the result

Run azops once, in text mode, with a tool time limit of at least 180 seconds. In bash, run it as a command on its own: don't add `; echo`, `&&`, a pipe, or a redirect to it. Your tool reports the exit code, and a command with a second part needs a second approval. It uses the current Azure CLI sign-in and needs no profile. Don't sign in, switch tenants, or change the default subscription.

The exit code says how the run went. The report says what was found. Read both.

| Exit code | Meaning | What to do |
| --- | --- | --- |
| 0 | Every planned source finished. For `/az-check`, that means the health sources; the security part has its own status on the first line under `Security`. | Answer from the report. The verdict can still be inconclusive or unhealthy. |
| 1 | The run is incomplete: a source failed, was cut short, was skipped, or the time limit passed; or azops got no token and couldn't tell why, as when it couldn't read the sign-in state. | If a report was printed, answer from it first, then say which sources are missing. If only an error was printed and its first line starts with `FAILED:`, follow the `FAILED:` rule below. If the time limit passed before azops found the resources to query, only an error is printed: quote it and stop. |
| 2 | No result for what was asked: bad input, a resource ID and subscription that disagree, a name that needs a choice or wasn't found, a sign-in the Azure CLI says is missing or expired or a credential that can't be used, the resource to check wasn't found or can't be read, or `run` found none of the VMs that were named. | If a report was printed, answer from it. If only an error was printed and its first line starts with `FAILED:`, follow the `FAILED:` rule below. Otherwise the input was wrong: quote the error and explain the format. |

`Complete` on the first line means every planned read finished. It doesn't mean healthy, and it doesn't mean not blocked. A `Complete` report can still have a verdict of `Inconclusive`, `Unknown`, or `NoIssueFound (partial coverage)`. An empty resource group in `/az-run` is a report with exit code 0.

- `PARTIAL:` on the second line: answer from the report, and say in the first sentence that the result isn't final and covers only what was read. A report that already contains a known failure or a Deny keeps that as its first statement; the gap comes second. Never say "no block was recorded", "healthy", or "nothing changed" from a partial report. Only when the report says the time limit passed, you may run the same command once more with the same arguments and `--timeout 10m` added, with a tool time limit above 600 seconds, and answer from that run. If you don't, tell the user to ask again and allow up to 10 minutes, or to use a shorter time range. A source that failed for another reason fails again, so don't rerun for it.
- `NeedsInput` with a candidate list: show the list as it is (name, type, resource group, subscription, region, and the total) and ask the user to choose one. Never choose for the user, and never use a partial match. After the user chooses, run the same command again with that candidate's resource ID, so the user doesn't retype it.
- `NeedsInput` with one candidate: azops still didn't choose it, and neither do you. When its next step gives that candidate's resource ID, give the user the slash command with that resource ID filled in, ready to copy, such as `/az-check /subscriptions/<subscription-id>/resourceGroups/<resource-group>/providers/Microsoft.Compute/virtualMachines/vm-app-01`, and ask whether that is the one. Use the resource ID and not the name, so that the command reads that resource and no other with the same name. Run it only after the user says yes.
- `NeedsInput` without candidates: quote the message. "Not found" means not found in the subscriptions this sign-in can read. Don't say the resource doesn't exist.
- `Similar names (not matches; none was used)`: list at most the three names azops printed and say they are 只是相近 (only similar), not matches. Don't run anything with one of them until the user picks it. When azops prints no such list, don't suggest a name of your own.
- A resolved name: name the resource and its type in the first sentence, and give its full resource ID, resource group, and subscription on the line right after it, before 依據. A name that matched more than one resource gets no conclusion: show the candidates and ask the user to choose, as above.
- `FAILED:` on the first line and no report (exit code 1 or 2): azops got no token and read nothing. Still write the answer in the user's language under the five headings. 結論 says that nothing was checked and why, from azops's first two lines. Say 未登入 only for `FAILED: not signed in`. For `FAILED: could not read the sign-in state`, say 讀不到登入狀態 and that it doesn't show the user is signed out; you may run the same command once more, and don't tell the user to sign in again. For any other `FAILED:` line, give the cause azops names. 依據 is the lines azops printed, 還不知道的事 is everything that was asked, 下一步 is azops's last line, and 總耗時 is 沒有回報. Never sign in for the user. A report that names a failed token request for one of its sources isn't this case: answer from the report.
- An error shows a status and an error code only. Don't guess the cause beyond the hint azops prints. `PermissionDenied` means the service answered 401 or 403; the cause can be a missing role or a network rule such as Private Link, so don't say the user lacks a role unless the error code says so.
- azops never repeats an unknown option in its error. Don't repeat it either.

## Write the answer

Write the whole answer in the user's language, the next steps included. azops prints English; translate its sentences and keep their meaning. Leave commands, resource names, IDs, rule names, and times as they are. Use these five headings in this order; in Traditional Chinese they are 結論、依據、還不知道的事、下一步、總耗時.

1. **結論 (Conclusion).** The first sentence is the conclusion. It answers the question in plain words, taken from the first line under `Conclusion`, and names what was asked about: the resource and its type, the targets of `/az-run`, or the source and the destination of `/az-conn`. The lines right after it give the full resource ID, resource group, and subscription of each resource azops resolved; when it resolved none, leave them out. Then the main points of the other lines. Name the subscription or subscriptions azops says it searched or read.
2. **依據 (Basis).** The records and settings under `Basis`, and the status of each source under `Sources`. Counts belong under 依據, not under 結論.
3. **還不知道的事 (Still unknown).** Everything under `Still unknown`.
4. **下一步 (Next steps).** What `Next steps` says, in the user's language, with nothing added and nothing left out. Don't write a shell command that contains the user's values. If the user should run something again, give the slash command form.
5. **總耗時 (Total time).** The time azops printed under `Total time`. It is the whole run of the azops command, from start to report, and not only the time Azure took to answer. It isn't the time the user waited.

Say each fact once. When the same thing is under `Conclusion`, `Basis`, and `Still unknown`, say it where it first belongs and don't repeat it in the other parts.

Give status words in plain words, with the azops word once in brackets the first time:

| azops prints | Say |
| --- | --- |
| `Complete` | 每個來源都讀完了（不代表正常，也不代表沒被擋） |
| `Partial` | 結果不完整 |
| `Inconclusive`, `Unknown` | 無法判斷 |
| `NotEvaluated` | 沒有檢查 |
| `NotLogged` | 沒有送到可以查的紀錄 |
| `NotApplicable` | 不適用 |
| `PermissionDenied` | 被拒絕（HTTP 401 或 403） |
| `QueryFailed` | 查詢失敗 |
| `notFoundInAzure` | 在可讀的 Azure 範圍內找不到 |

In another language, use the same meanings.

Keep these rules:

- Copy every time, count, rule name, resource ID, caller, protocol, port, and status from the azops output. Times are already Taiwan time (UTC+8); don't convert them again.
- `NotLogged`, `NotEvaluated`, `PermissionDenied`, and `QueryFailed` are four different things. Report each as it is. None of them means "not blocked" or "healthy".
- Logs and history describe the past. Effective rules, routes, and the current state describe now. Keep them in separate sentences, and never use a past record as the present state.
- A line under `Basis` that starts with `[does not decide` is listed for reference. Don't use it to change the conclusion.
- If two sources disagree, list both. Don't pick one. If azops says it can't tell, the answer is 無法判斷 (can't tell).
- Don't add causes, numbers, or advice that the output doesn't contain.

Before you send the answer, check each number, time, and name in it against the azops output. Remove or correct anything that isn't there.
<!-- /shared:az-rules -->
