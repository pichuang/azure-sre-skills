---
name: az-check
description: "Check the state of one Azure resource: whether it exists, its provisioning state, Resource Health, recent changes, alerts, and diagnostic settings. Arguments: <resource-id or name> [time range]. Use for /az-check and for questions such as '這台 VM 現在正常嗎', '這個資源最近有人改過嗎', 'is this resource healthy', or 'what changed on this resource'. For a deeper investigation of one failure, use azure-resource-investigate."
argument-hint: "<resource-id or name> [time range]"
---

# Check one resource

Arguments from the slash command: `$ARGUMENTS`

Read-only. azops asks Resource Graph for the resource's row along with the other sources and says so when there is none, because an empty change list for a mistyped ID proves nothing.

## 1. Get the arguments

| Argument | Required | Format |
| --- | --- | --- |
| Resource | Yes | Input that starts with `/subscriptions/` is a resource ID. Anything else is a name. Write a child resource as `<parent>/<child>`. A name with three or more parts (`<a>/<b>/<c>`) isn't supported; use the resource ID. |
| Time range | No | A number with `m`, `h`, or `d`. Without it, Resource Health covers 24 hours and changes and alerts cover 7 days. |

If the resource is missing, ask for it only and show the example `/az-check vm-app-01 7d`.

## 2. Run azops

```bash
azops check '<resource-id or name>' [time range]
```

- `--type '<namespace/type>'`, `--rg '<resource-group>'`, or `--sub '<subscription-id>'` narrows a name search.
- `--children` adds child resources, such as VM extensions. It reads the whole resource group, so azops limits the change period to one day at most. Use it only when the user asks about child resources.
- Advisor recommendations aren't alerts. azops doesn't read them, and you shouldn't report them as alerts.

When you report the result:

- Say the resource is healthy only when the verdict is `Healthy`. `AvailableWithFindings`, `FindingsFound (partial coverage)`, and `NoIssueFound (partial coverage)` aren't clean results. Keep the order of azops's first sentence: failed operations first, then alerts marked Fired, then what wasn't read. With `FindingsFound (partial coverage)`, say findings were recorded (有發現); don't call an unconfirmed alert a problem. Don't say "no problem found" when a failure is listed.
- A subnet can't be checked by name, and Resource Graph has no row of its own for a subnet ID, so azops reports it as not confirmed. A Run Command child resource ID is refused; use the VM's ID.
- azops reads its sources at the same time. When it can't confirm that the resource exists, it still lists what the other sources returned; that list isn't evidence about the resource.
- Resource Health history isn't the current state. Only the current status says what is true, and it is the state when azops read it. When azops says it started after the cut-off time of the check, report it as the state when read, with its start time; it still decides the verdict.
- Report alerts in the groups azops prints: marked Fired and not confirmed, resolved, fired by a rule that keeps no state, and not classified. `Fired` is the recorded condition, not the current state: azops can't tell whether the alert rule resolves its alerts on its own. When the answer says alerts are marked Fired, put that in the first sentence, after any failed operations, with the count and the latest one's severity and start time. Call an alert the latest only as azops does: when some alerts have no start time, say "在有開始時間的告警中最新的一筆是…" and how many have none and can't be ordered; when none has a start time, don't name a latest one. Then say "無法確認現在是否仍成立", and tell the user to check Alerts in the Azure portal. Don't call the resource degraded because of an alert; `Degraded` comes from Resource Health only.
- A resolved alert is history. So is an alert from a rule that keeps no state (an Activity Log alert). When azops says alerts were left out of the counts (older stateless alerts, resolved alerts it can't place in the period, or any alert that started after the check), report that count too.
- Say "沒有可判定為現況的 Fired 告警" only when azops prints `No alert marked Fired can be read as the current state.` When it doesn't print that sentence, report what it says about Fired or unclassified alerts instead. Never say that no alert is marked Fired. An alert that couldn't be classified, including a stateless one without a start time, is unknown, not healthy. Alerts are kept for 30 days; for a longer time range, say that older alerts couldn't be read.
- For each failed operation, take the operation, time, caller, and error code from the same line. Don't pair a failure with the caller or time of another event. Events without an operation ID are listed one by one and counted as events, not operations; don't merge them yourself, and don't add the two counts into one number of operations.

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

Use the bash steps on macOS and Linux. On Windows, use the PowerShell steps, in Windows PowerShell 5.1 or PowerShell 7, where the executable is `azops.exe`. The PowerShell steps haven't been run on a Windows machine yet. If one of them fails, quote the error, say that the Windows steps of this preview are untested, and stop. Don't try another way.

Use the first copy that passes the capability check. Don't build or install anything without being asked.

1. The copy in this plugin. Resolve the real folder of this file first, because the skill can be reached through a symlink:

   ```bash
   cd -P '<folder that holds this SKILL.md>' && cd -P ../../tools/azops/out && pwd -P
   ```

   In PowerShell, this line follows the link first when the skill folder is one, and prints the full path of the plugin's `azops.exe`, or `no copy in the plugin`:

   ```powershell
   $s = Get-Item -LiteralPath '<folder that holds this SKILL.md>' -Force; if ($s.LinkType) { $t = @($s.Target)[0]; if (-not [System.IO.Path]::IsPathRooted($t)) { $t = Join-Path $s.Parent.FullName $t }; $s = Get-Item -LiteralPath $t -Force }; $exe = [System.IO.Path]::GetFullPath((Join-Path $s.FullName '../../tools/azops/out/azops.exe')); if (Test-Path -LiteralPath $exe -PathType Leaf) { $exe } else { 'no copy in the plugin' }
   ```

   If that folder has an executable `azops` (`azops.exe` on Windows), it is a candidate. Call it by that full path.
2. `azops` on `PATH` is the second candidate. In PowerShell, look for `azops.exe` by that name, so a `.cmd` or `.bat` file is never taken, and call it by the full path this prints:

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

Use the candidate only when the exit code is 0 and the output is exactly `azure-sre-preview-5`. Any other output or exit code means an older or different build, even when `--help` works: an older preview build prints script text and gives different answers. Don't use it.

If no candidate passes, tell the user which copies you tried and what each printed, and that `bash tools/azops/build.sh` in the plugin folder rebuilds azops with the .NET 10 SDK (the first build downloads packages and takes a few minutes). On Windows, `.\tools\azops\build.ps1` run from PowerShell in the plugin folder does the same. Then stop. Don't answer the question with Azure CLI, Resource Graph, or KQL queries of your own, and don't answer from memory.

## Read the result

Run azops once, in text mode, with a tool time limit of at least 180 seconds. It uses the current Azure CLI sign-in and needs no profile. Don't sign in, switch tenants, or change the default subscription.

The exit code says how the run went. The report says what was found. Read both.

| Exit code | Meaning | What to do |
| --- | --- | --- |
| 0 | Every planned source finished. | Answer from the report. The verdict can still be inconclusive or unhealthy. |
| 1 | The run is incomplete: a source failed, was cut short, was skipped, or the time limit passed. | If a report was printed, answer from it first, then say which sources are missing. If the time limit passed before azops found the resources to query, only an error is printed: quote it and stop. |
| 2 | No result for what was asked: bad input, a resource ID and subscription that disagree, a name that needs a choice or wasn't found, a sign-in problem, the resource to check wasn't found or can't be read, or `run` found none of the VMs that were named. | If a report was printed, answer from it. Otherwise quote the error and explain the format. |

`Complete` on the first line means every planned read finished. It doesn't mean healthy, and it doesn't mean not blocked. A `Complete` report can still have a verdict of `Inconclusive`, `Unknown`, or `NoIssueFound (partial coverage)`. An empty resource group in `/az-run` is a report with exit code 0.

- `PARTIAL:` on the second line: answer from the report, and say in the first sentence that the result isn't final and covers only what was read. A report that already contains a known failure or a Deny keeps that as its first statement; the gap comes second. Never say "no block was recorded", "healthy", or "nothing changed" from a partial report. Only when the report says the time limit passed, you may run the same command once more with the same arguments and `--timeout 10m` added, with a tool time limit above 600 seconds, and answer from that run. If you don't, tell the user to ask again and allow up to 10 minutes, or to use a shorter time range. A source that failed for another reason fails again, so don't rerun for it.
- `NeedsInput` with a candidate list: show the list as it is (name, type, resource group, subscription, region, and the total) and ask the user to choose one. Never choose for the user, and never use a partial match. After the user chooses, run the same command again with that candidate's resource ID, so the user doesn't retype it.
- `NeedsInput` without candidates: quote the message. "Not found" means not found in the subscriptions this sign-in can read. Don't say the resource doesn't exist.
- A resolved name: state the full resource ID, type, resource group, and subscription before the conclusion.
- An error shows a status and an error code only. Don't guess the cause beyond the hint azops prints. `PermissionDenied` means the service answered 401 or 403; the cause can be a missing role or a network rule such as Private Link, so don't say the user lacks a role unless the error code says so.
- azops never repeats an unknown option in its error. Don't repeat it either.

## Write the answer

Answer in the user's language. Use these five headings in this order; in Traditional Chinese they are 結論、依據、還不知道的事、下一步、耗時.

1. **結論 (Conclusion).** The first sentence answers the question in plain words, taken from the first line under `Conclusion`. Then the other lines.
2. **依據 (Basis).** The records and settings under `Basis`, and the status of each source under `Sources`.
3. **還不知道的事 (Still unknown).** Everything under `Still unknown`.
4. **下一步 (Next steps).** The sentences under `Next steps`, unchanged. Don't write a shell command that contains the user's values. If the user should run something again, give the slash command form.
5. **耗時 (Elapsed).** The elapsed time azops printed.

Keep these rules:

- Copy every time, count, rule name, resource ID, caller, protocol, port, and status word from the azops output. Times are already Taiwan time (UTC+8); don't convert them again.
- `NotLogged`, `NotEvaluated`, `PermissionDenied`, and `QueryFailed` are four different things. Report each as it is. None of them means "not blocked" or "healthy".
- Logs and history describe the past. Effective rules, routes, and the current state describe now. Keep them in separate sentences, and never use a past record as the present state.
- A line under `Basis` that starts with `[does not decide` is listed for reference. Don't use it to change the conclusion.
- If two sources disagree, list both. Don't pick one. If azops says it can't tell, the answer is 無法判斷 (can't tell).
- Don't add causes, numbers, or advice that the output doesn't contain.

Before you send the answer, check each number, time, and name in it against the azops output. Remove or correct anything that isn't there.
<!-- /shared:az-rules -->
