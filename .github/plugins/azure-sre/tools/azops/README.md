# azops: Azure operations CLI

`azops` uses the Azure SDK to query resources, workspace logs, and VM status. It also summarizes firewall denials, resource changes, and Windows VM network diagnostics. It runs on macOS, Linux, and Windows, on x64 and Arm64. Installing the plugin doesn't install the executable.

## Install azops

Install a release with the installer in the [repository README](../../../../../README.md#quick-start). It needs no administrator rights and no .NET. `azops` is the same command with the same options on every platform.

## Build azops

Use the .NET 10 SDK to build from the repository root:

```bash
dotnet build .github/plugins/azure-sre/tools/azops/AzOps.csproj
dotnet run --project .github/plugins/azure-sre/tools/azops -- --help
```

To test and publish a self-contained executable, run these commands on macOS, Linux, or Windows:

```text
dotnet test .github/plugins/azure-sre/tools/azops/tests/AzOps.Tests.csproj -c Release
dotnet publish .github/plugins/azure-sre/tools/azops/AzOps.csproj -c Release -o .github/plugins/azure-sre/tools/azops/out
```

Find the executable at `.github/plugins/azure-sre/tools/azops/out/azops`, or `azops.exe` on Windows. `dotnet publish` builds for the OS and CPU you run it on. To build for another one, add `-r` with `osx-arm64`, `osx-x64`, `linux-x64`, `linux-arm64`, `win-x64`, or `win-arm64`. Other runtime identifiers are rejected.

`build.ps1` in the tool folder runs both steps in PowerShell 7 or Windows PowerShell 5.1. It checks for the .NET 10 SDK and takes `-Rid`, `-Output`, and `-SkipTests`. If .NET 10 isn't on your `PATH`, set `DOTNET` to the path of the .NET 10 `dotnet` executable. `build.sh` forwards to `build.ps1` and needs PowerShell 7.

```text
pwsh .github/plugins/azure-sre/tools/azops/build.ps1
```

## Sign in

By default, `azops` uses your Azure CLI sign-in. Use `--subscription` to select the sign-in context. Use `--sub` or `--subs` to scope the query. You can omit `--subscription` when `--sub`, `--subs`, or the resource ID identifies a single subscription. The tool doesn't run `az account set`.

`arg` without `--subs` queries only the sign-in subscription. Earlier versions queried every subscription you can read. Pass `--subs all` to get that scope back. `arg` prints the scope it queried on stderr, and in the `scope` field with `--json`. With `--auth sp` there's no sign-in subscription, so `arg` without `--subs` still queries every readable subscription.

```bash
azops whoami --subscription '<subscription-id>'
azops vm-status '<vm-name>' --rg '<resource-group>' --sub '<subscription-id>'
azops kql @query.kql --subscription '<subscription-id>' --workspace '<workspace-customer-id>' --since 2h
```

`--auth sp` works only on macOS because it reads the certificate from macOS Keychain. On Linux and Windows, `azops` stops with a usage error that tells you to use `--auth cli` after `az login`. Use `--auth sp` if you have a generic password item in macOS Keychain for a certificate-based service principal. Set `AZOPS_TENANT_ID` and `AZOPS_CLIENT_ID` to the tenant and application GUIDs. Set `AZOPS_KEYCHAIN_ACCOUNT` and `AZOPS_KEYCHAIN_CERT_SERVICE` to the account and service names of the Keychain item. The item stores a Base64-encoded PEM with the certificate and matching private key. The tool loads it into memory only. Keep certificates and private keys out of the repository.

## Configure scenario queries

Copy the [JSON template](../../profiles/azops.example.json) outside the repository. Map `sandbox`, `connectivity`, and `management` to the workload, network, and monitoring subscriptions. You can use the same subscription for more than one purpose. Enter the firewall, policy, and workspace ARM IDs, the workspace `customerId`, at least one `hosts` entry, and the proxy address. Use IP addresses for the `hosts` keys and `proxy.ip`. You can leave `identities` as `{}` and omit `firewallDnsProxy`. Replace the placeholders before running the tool so it can validate the profile.

`fw-deny`, `changes`, and `net-path` select your profile from `--profile`, then `AZOPS_PROFILE`, then `~/.config/azops/profile.json`. On Windows, `~` is your user profile folder, so the default is `%USERPROFILE%\.config\azops\profile.json`. `fw-deny` and `net-path` need a profile. `changes` runs without one: it then looks up a resource name in every subscription you can read and shows callers as Azure reports them. A profile file that exists but can't be read is an error, for `changes` too. Use `fw-deny` and `changes` for read-only queries:

```bash
azops fw-deny --subscription '<subscription-id>' --since 2h --top 5 --json
azops changes '<resource-id>' --subscription '<subscription-id>' --days 7 --json
```

Review `result`, `issues`, and `evidence` in the JSON output. Report query failures, incomplete results, and zero matches separately.

`fw-deny` filters by `--src <ip>` (or `--source`), `--fqdn <name>`, `--dst <ip>`, and `--port <n>`. `--fqdn` reads only application rules and `--dst` reads only network rules, so you can't combine them. `--port` filters whichever rules are read. The output names the rules that were read, and says `not read` for rules whose query failed; JSON gives `selected` and `read` for each. `--src` and `--dst` take an IPv4 address written as four decimal numbers, or an IPv6 address. When no record matches, it also gives the time range, the firewall and workspace, and one command to run next. No matching record doesn't mean the traffic was allowed: `fw-deny` doesn't check NSG rules, routes, or the destination.

`changes` reads the resource before it reads the Activity Log. The first line of the output, and `result.status` in JSON, is one of these when the resource can't be read:

| Status | Meaning | Exit code |
| --- | --- | --- |
| `Deleted` | The GET for the resource returned 404, and the Activity Log of the last 90 days holds a successful delete of this ID. The line names the operation, the caller the event carries, and the time. A name your profile gives that caller is on its own line. | 0, or 1 if another source failed |
| `NotFound` | The GET for the resource returned 404, and the 90-day search found no successful delete of this ID. The ID may be mistyped, the delete may be older or may have left no event for this ID, or you may be signed in to another tenant. | 2 |
| `PermissionDenied` | You can't read the resource, or can't list the provider's resource types to find its API version. The line names the missing action. It doesn't show whether the resource exists. | 2 |
| `Unknown` | The read or the 90-day search failed or couldn't be judged, the provider gave no API version for the resource type, or the GET returned something other than the resource. Run the command again. | 1 |

`changes --include-children` reads the Activity Log one day at a time, newest first, because the query returns every event in the resource group. If a day fails or `--timeout` runs out, the output keeps the days that finished, marks the count `(partial)`, names the range that wasn't read, and prints the command to run next: a shorter `--days`, the same window with a longer `--timeout`, or the original command. The exit code is 1. A record that has no `resourceId` or `resourceUri` can't be tied to a resource: `changes` counts it (`unattributedRecords` in JSON), keeps the records it can tie to the resource, marks the count `(partial)` or `Unknown`, and exits with 1. `azops` sends at most 50 Activity Log requests in 30 seconds, so a long window on a busy resource group can take several minutes.

Before a command sends its first query, it asks for a token. The token is kept for the rest of the command. If the request fails, or a later token request fails before any data was read, the first line on stderr says why, and nothing that looks like a result is printed:

| First line | Meaning | Exit code |
| --- | --- | --- |
| `FAILED: not signed in` | The Azure CLI says it has no account, or that the sign-in expired. Run `az login`. | 2 |
| `FAILED: could not read the sign-in state` | The Azure CLI failed for a reason that doesn't show a missing account: a token cache that another command was updating or had locked, a cache or profile it couldn't read, or no answer in time. The second line ends with the category. This doesn't show that you are signed out: run the command again. | 1 |
| `FAILED: cannot use the cli credential` or `... the sp credential` | The Azure CLI is missing, the sign-in must be repeated for MFA or Conditional Access, or the cause isn't recognized. The next lines give the reason and the fix. | 2 |
| `FAILED: could not get a token` | The request timed out, the network failed, you pressed Ctrl-C, or the cause isn't recognized. Check the network and `--timeout`. | 1 |

The Azure SDK reports some Azure CLI errors as "no account" although an account is there, and passes others on with no cause azops knows. In both cases azops asks the Azure CLI for the same token once more with `--output none`, keeps only the category of the error, and decides from that. A missing Azure CLI, a time-out, a network error, a sign-in that must be repeated for MFA or Conditional Access, and any error that comes with an AADSTS number are reported without this second question; a number that means the sign-in expired is `FAILED: not signed in`. When the category is one another try can get past (the account wasn't found in the token cache, the cache was locked, or it couldn't be read), azops waits 250 ms and then 500 ms and asks for the token again, at most twice; each question to the Azure CLI has its own limit of 15 seconds, and `--timeout` still ends the command. Requests for the same token take turns: one asks, and the ones that waited get its token or its failure without asking again. A request that was cancelled or timed out passes nothing on. When the command is stopped while the Azure CLI is being asked, azops ends that Azure CLI process and waits up to 3 seconds for it before it exits. A token request that works is never slowed down by this. An error with no category keeps the line `FAILED: cannot use the cli credential`.

## Preview commands: conn, check, run

These three commands need no profile. They use the current Azure CLI sign-in, find firewalls, flow logs, and workspaces with Resource Graph, and only read. `--subscription` is optional and selects the sign-in context. They ask for a token before their first read; a failed token request is reported as in the table above and no report is printed. Activity Log requests count toward the same limit of 50 in 30 seconds. On Windows, the executable is `azops.exe`; these commands haven't been run on a Windows machine yet.

```bash
azops conn 10.0.1.4 10.0.2.5 443 2h
azops check '<resource-id or name>' 7d
azops run '<VM resource ID or name>' --file ./script.sh
```

| Command | What it reads | What it reports |
| --- | --- | --- |
| `conn <src> <dst> [port] [window] [--proto tcp\|udp\|icmp]` | Azure Firewall logs and Traffic Analytics (the past), effective NSG rules and effective routes on both NICs (now) | Whether a block was recorded for the pair, whether it would be blocked now, and whether the two routes differ. Other layers are listed as not evaluated. |
| `check <resource ID or name> [window] [--children]` | Resource Graph, Resource Health (24 hours), Activity Log and change records (7 days), alerts, diagnostic settings | The resource's state. It asks Resource Graph for the resource's row at the same time as the other sources, and says so when there is none. `--children` covers one day at most. |
| `run <VM or scope> (--script <text> \| --file <path>)` | Resource Graph only | A preview: targets with their reported power state, the script's line count, size and SHA-256, risk categories, and expected time. It sends nothing to any VM and never prints the script text. |

The output has the same parts each time: `Conclusion`, `Basis` with `Sources`, `Still unknown`, `Next steps`, and `Total time`. Total time is how long the command ran, from its start to the report; it isn't only the time Azure took to answer. Times are Taiwan time (UTC+8). Add `--json` for the same content as JSON. Each source has one status: `Queried`, `NotLogged`, `NotEvaluated`, `NotApplicable`, `QueryFailed`, or `PermissionDenied`. The text names the subscriptions a name was searched in, up to three and then the number of the rest, when their names could be listed. The JSON has the number searched and the subscription ID of each resource it names; it doesn't list the ID of every subscription searched.

Input that starts with `/subscriptions/` is a resource ID. Anything else is a name, which azops looks up in the subscriptions the sign-in can read. A name is used only when exactly one resource has it. Otherwise azops lists up to 10 candidates and exits with code 2 (`NameAmbiguous`, `NameNotFound`, `NameInvalid`, or `ResourceIdInvalid`). In a terminal, you can choose a candidate by number. Use `--type`, `--rg`, or `--sub` to narrow the search. When exactly one resource name contains the input, azops still doesn't use it; the next step gives that resource's ID in a command to copy, so the command reads that resource whatever `--sub`, `--rg`, or `--type` narrowed the search, and only when the ID passes the same character check as input. When nothing is found, azops lists up to three names within a small edit distance under `Similar names (not matches; none was used)`. They are in `issue.similar` in the JSON and are never used as a target.

`run` supports Azure virtual machines only. A resource ID of another type, or a name that only a resource of another type has, gives `TargetTypeUnsupported` with exit code 2: azops says what it found and its type. Every `run` report, this one and a name problem included, has the `Script` and `Risk` lines.

A name is never chosen when the search was cut short or couldn't cover every subscription, and azops says which part wasn't searched even when it found nothing. A name has one part, or two as `<parent>/<child>`, and can't start with `-`. For a deeper child resource, give the resource ID. A subnet can't be looked up by name, and Resource Graph has no row of its own for a subnet ID, so `check` reports a subnet as not confirmed. `check` refuses a Run Command child resource ID.

`--sub` must agree with every resource ID given with it. All IDs in a command are checked first, both ends of `conn` and the whole target list of `run`, so a mismatch in any position is refused before anything is read (exit code 2).

`azops preview-capability` prints `azure-sre-preview-6`. A caller that must not use an older build compares that line exactly and needs exit code 0. A build without this command exits with code 2; an earlier preview build that has it exits with code 0 and prints another ID.

How `conn` decides:

- A record decides the answer only when it comes from an Azure Firewall found in scope, or is a Traffic Analytics record captured at the source or destination NIC by a flow log that azops found and that targets that NIC, its subnet, or its virtual network. Other records are listed under `Basis` with `[does not decide: ...]`.
- Where a Traffic Analytics record was captured comes from `FlowCapturedAtResourceId` when it is filled in. When it is empty, `FlowDirection` picks the NIC: `Outbound` (or `O`) is the NIC of the record's source address (`SrcSubscription`, `SrcNic`), and `Inbound` (or `I`) the NIC of its destination address (`DestSubscription`, `DestNic`). The record's source and destination are first matched to the two addresses that were asked about. A record decides nothing when that NIC isn't named, when the other end's columns name another NIC (an empty column rules nothing out), when `FlowCapturedAtResourceId` is filled in and names another NIC, or when `FlowDirection` has any other value. `FlowLogResourceId` is matched in its full and short forms, and every part must be there, with nothing in front of a full ID. A short form without a subscription must name exactly one flow log among all that the sign-in can see, with or without `--sub`.
- A flow log's workspace is queried unless Resource Graph says the flow log or its Traffic Analytics is off. Resource Graph can return these as `1` and `0`. A value that reads as neither is reported under `Unknown`, which names whether it is the flow log's or its Traffic Analytics' state, not as disabled.
- A firewall record shows that the firewall saw the pair of addresses. It doesn't show that the traffic came from a given NIC or took a given path.
- `--sub` limits the NICs, firewalls, and flow logs that are used to one subscription, and the NIC lookup is sent to that subscription only. Workspaces aren't limited, because logs are often kept elsewhere.
- Logs are searched for any protocol, and the answer states the protocol and port of each record. With `--proto`, only records of that protocol decide; without a matching record the answer is that azops can't tell. A recorded protocol is matched against a fixed list (`T` or `TCP`, `U` or `UDP`, `ICMP`); any other value matches none. The NSG check is for TCP and isn't evaluated for another protocol, so azops asks for a port only when no protocol or TCP was named.
- An Allow answer, and an answer that azops can't tell, speak only for evidence that matches the question's direction, protocol, time range, and scope. Neither says that no Deny was recorded. Deny records that don't decide (the other direction, another protocol, outside the window, or not tied to the path) are counted in the answer. `Basis` lists at most 20 row groups, so they are in `Basis` or in the JSON output.
- Traffic Analytics rows count only when their processing intervals lie inside the window. Their times are interval bounds, not packet times. Traffic Analytics writes flow records after the traffic, an hour later or more at its default processing interval. When the time range includes the last hour, the answer says that the flow counts may be low, and when no flow record came back, that records of that hour may not be written yet.
- The two lines right under the answer name the source and the destination: the NIC and its VM, each with its name, type, full resource ID, resource group, and subscription, whether you gave an address or a name. An end that wasn't matched to a NIC says so.
- `Basis` lists at most 20 row groups. The ones that match the question come first, and the ones that are for reference (`[does not decide: ...]`) after them. The JSON output keeps every row group in order of time.
- An NSG rule that names the `VirtualNetwork` service tag is read as matching only when both NICs are in the same virtual network, because both addresses are then in that network's address space. Otherwise the tag isn't evaluated, and the current state stays `Unknown` unless Azure returned the tag's address ranges.
- Azure gives effective routes and NSG rules only for a NIC attached to a running VM. When it refuses the read for that reason (`NicMustBeAttachedToRunningVm`), the source is `NotApplicable` and the report isn't `Partial` because of it. Each read is reported for itself, so when only one of the two is refused, the answer says that the other one answered. The answer says whether Resource Graph lists a VM for the NIC (a private endpoint's NIC has none, for example); it doesn't read the VM's power state, so it doesn't say that the VM is stopped.
- Application rule logs record an FQDN and no destination address. When they hold Deny records from the same source, the conclusion says how many and that azops can't tell whether any of them is this connection. They don't decide the answer.
- Limitation: a route whose next hop is a virtual network gateway is not followed, and that includes the routes of a Virtual WAN secured hub. azops doesn't name the firewall in the hub as the hop, compares no forward and return path through it, and doesn't evaluate the destination's inbound NSG rules, even when that firewall's logs were read.
- An incomplete, truncated, failed, or skipped source makes the report `Partial` with exit code 1. That includes the table check, a workspace or firewall beyond the limits (5 and 10), and a tenant with more subscriptions than one Resource Graph query covers. An Allow record is never reported as "no block".
- Other rows in a Traffic Analytics table don't show that these NICs are being logged. The application rule query is a sample of at most 50 row groups and is for reference only.
- Routes are `Unknown` when a route lists several next hops, when routes of the same prefix and rank have different next hops, when more than one readable firewall uses the next hop address, or when translation can't be ruled out. Only a record from a firewall in scope, or legacy-format logs from a firewall that is a hop, can change the route judgement.
- Next hop None on the return route is stated in the first line. It is stated as a fact only when the forward path is direct and no translation was recorded; otherwise it reads "if replies go back to the original address".
- IPv4 addresses with a leading zero are rejected.
- When neither address is on a NIC, a firewall, or a public IP address that the sign-in can read, the next steps are to check the two addresses, to check the tenant and subscription of the sign-in, and to ask the people who run the other network. A longer time range is suggested only when at least one log query answered.

How `check` decides:

- With a gap, the first sentence starts with "Can't yet tell whether <name> is healthy" and says what is missing. It never starts with "No problem found".
- "Who changed it" is two sentences. `Latest change record` gives the time, the changed properties, and the account the record is filed under. `Latest write or delete with an Activity Log record` gives the operation, caller, time, and status, and a write that was only `Accepted` is listed with that status. When the two are more than 5 minutes apart, the next line says they do not agree. A status other than `Succeeded`, `Failed`, or `Canceled` is marked as not confirmed as completed. A change record never names who made the change. It is compared with the writes and deletes logged on the same resource, and nothing else: when one is within 5 minutes, the line gives it and says that being close in time doesn't show it made the change; otherwise it says none was logged within 5 minutes and how far away the nearest one is. When Activity Log records without a resource ID were read, "none" is said only of the records that name a resource. The counts are the first line of `Basis`.
- Caller IDs get a name from one Microsoft Graph lookup, the same one `changes` uses. The lookup is asked only for the callers of this resource's records. An application is shown once, with its object ID and application ID, only when exactly one object ID is shown to be that application: by a directory entry that is a service principal, or by a request the application sent with no user (`idtyp` is `app`). The `appid` claim of a user's request names the client the user signed in to, so it ties nothing, and two users of one client stay two callers. Callers are grouped by that verified ID and never by display name; an ID that two entries claim is left as it is, and azops says two IDs may be the same application without guessing. A failed lookup changes names only, whether it is a refused request, a token for Microsoft Graph that couldn't be had, or the time limit: it is listed as `NotEvaluated`, the report is still printed, and the run isn't incomplete because of it. The same holds for the subscription's name and for similar names. Ctrl-C and a failed sign-in still stop the command.
- When Resource Health can't be read, one more GET reads the subscription's registration of `Microsoft.ResourceHealth`. `NotRegistered` is given as the cause, with the step to ask a subscription administrator, only when the failed read itself says so (`MissingSubscriptionRegistration` or `SubscriptionNotRegistered`). With any other error, a 403 or a 409 for example, the registration state is reported on a line of its own as a second fact, and the cause is left unknown.
- Diagnostic settings that the service refuses with HTTP 400 and `ResourceTypeNotSupported` are `NotApplicable`. That isn't a gap. Any other failure of that read is, the same code on a 403 or a 500 included.
- For an Azure Arc machine, the conclusion has the agent's connection status and the time it last changed, as Resource Graph lists them. It isn't used for the verdict.

- `Healthy` needs a current Resource Health status of Available, every source read, no failed operation or event, no counted alert marked Fired, and no alert that couldn't be classified. Older health records aren't used as the current state. The current status is one GET of `availabilityStatuses/current`; the list of status records is read for the history only. When the single read fails, azops says Resource Health could not be read, whatever the list holds. When only the list fails, the current state stands and the answer says the history could not be read.
- `UnavailableByUserAction` means Resource Health reports Unavailable with a reason type of `User Initiated` or `Customer Initiated`: a user stopped or deallocated the resource, for example. The answer says it is stopped by a user's action only when the power state is `PowerState/stopped` or `PowerState/deallocated`; with any other power state (deallocating, for example) it says unavailable and gives that state. It isn't called a platform fault, and it isn't called healthy. Unavailable with any other reason type, or none, is `Unhealthy`, and the answer gives the reason type.
- `AvailableWithFindings` means Available when read with failed operations or events in the period, a stateless alert in the period, or an alert marked Fired that needs confirming. `Degraded` comes from Resource Health only. `NoIssueFound (partial coverage)` means something wasn't read. `FindingsFound (partial coverage)` means both: the answer starts with "Can't yet tell", then names the failures and alerts, then what wasn't read, and doesn't say the resource is available.
- Activity Log events are grouped by operation ID, and those groups are counted as operations. An event without one stays a line of its own and is counted as an event, because several such events can belong to one operation; a correlation ID is never used to merge events. The text names both counts, and the JSON has `activityOperations` and `activityEventsWithoutOperationId`, with `unit` on each row. A failure isn't replaced by a later success. Rows of the Policy category with the status Failed are counted apart from failed operations: the answer gives the number of failed operations, how many of them carry the error code `RequestDisallowedByPolicy`, and the number of failed Policy rows (`failedPolicyRows` in JSON). The number of operations (`activityOperations`) counts each resource and operation ID once, whatever the category of its rows, and the `operations` list has one row for each. The failure numbers are worked out apart from it: Policy rows are counted one by one from the log, and the outcomes given for operations are those of their rows outside the Policy category, so an operation ID that both kinds share hides neither and is still one operation. The two numbers aren't added and neither is taken off the other, because some Policy rows may be the evaluation records of the same write requests and the log doesn't say which. An operation whose last status is Accepted or Started isn't called unfinished: Azure can log its end under another operation ID. A correlation ID covers a whole larger action, so the text names another record with a final status only when the match is one to one: exactly one such row with the same correlation ID, resource, and operation name for this open row, this open row the only one for it, an operation ID on both, and no two known callers that differ. Otherwise it says that azops can't confirm whether the operation finished. Action rows that share a correlation ID and can't be matched are given as a number of records, not of actions.
- The conclusion also gives the latest action on record (a restart, for example), and role assignment writes and deletes on the resource itself when the Activity Log read already returned them, counted as succeeded, failed, or neither. Who has access now isn't read. Role assignments made on the resource group, the subscription, or a management group aren't checked, and `Still unknown` says so.
- A VM whose power state is `PowerState/stopped` or `PowerState/deallocated` is said to be stopped at the start of the answer. Who stopped it is said only when Resource Health names a user's action. A record that has no `resourceId` or `resourceUri` can't be tied to the resource: `check` counts it (`activityRecordsWithoutResourceId` in JSON), lists it under `Still unknown`, and marks the report `Partial`. The exit code is then 1 when the resource itself was found and could be read; a resource that wasn't found or can't be read still exits with 2. The latest successful write or delete is one original event, so its time and caller belong together. Error messages aren't printed.
- Alerts are reported as marked Fired and not confirmed, resolved, fired by a rule that keeps no state, or not classified. The query can't show whether a rule resolves its alerts on its own, so an alert marked Fired is never read as the current state and never makes the verdict `Degraded`. It rules out `Healthy`, and the first sentence gives the count, the latest one's severity and start time, and says to check Alerts in the Azure portal. "Latest" is said only among alerts that have a start time; the sentence says how many have none and can't be ordered, and names no latest alert when none has one. The count is `alertsFiredUnconfirmed` in the JSON. The first sentence lists failed operations first, then alerts.
- An Activity Log alert (named by `monitorService` or `signalType`) keeps no state and stays marked Fired, so it counts as history: inside the period it is a finding, before the period it is left out, and without a start time it is not classified, which rules out `Healthy`. A resolved alert counts when it started inside the period and is left out otherwise; one without a start time is reported as not placed. Any alert that started after the time of the check is left out, whatever its kind or state. Alerts left out are counted in the answer and listed in the JSON as `alertsExcluded`.
- The conclusion prints `No alert marked Fired can be read as the current state.` only when no counted alert is marked Fired or unclassified. It never says that nothing is marked Fired. Azure Monitor keeps alerts for 30 days; a longer period is reported as a gap.
- The cut-off time of the check is one instant taken before the first Azure read. It is the shared end of every period of records: changes, alerts, and Resource Health history. It isn't a snapshot of the past. The current Resource Health status, the provisioning state, and the power state are the state when they were read. Of the three, only the current Resource Health status has a time. It is given as the start (`since`) only when it is more than a minute before the cut-off. Resource Health can return the time of the read instead of the start, so a later time, or none, is reported as the time of the read and the start is said to be unknown. The same status in the list of records is then not counted as a record that started in the period. The status still decides the verdict. The sources are read at the same time. When the resource can't be confirmed, what the other sources returned is still listed and isn't evidence about the resource.

The default time limit is 150 seconds. When it passes while sources are being read, or when a source fails, azops prints what it has and marks the report `PARTIAL`. When it passes earlier, while azops is still finding the resources to query, there is no report, only an error. Run the same command again with `--timeout 10m`, or use a shorter time range. The output never contains a command built from your input. The KQL for these commands is in [`Kql/`](Kql), one file per query.

Errors show the HTTP status and error code only. `PermissionDenied` means the service answered 401 or 403; the cause can be a missing role or a network rule such as Private Link. An unknown option is never repeated in the error.

`Complete` means every planned read finished. It doesn't mean healthy or not blocked.

The exit code says how the run went. The report says what was found.

| Exit code | Meaning |
| --- | --- |
| 0 | Every planned source finished. The verdict can still be inconclusive or unhealthy. |
| 1 | The run is incomplete: a source failed, a result was cut short, a source was skipped, or the time limit passed. A report is printed when there is one. Also when no token was to be had and the cause is unknown, as with `FAILED: could not read the sign-in state`; then only the error is printed. |
| 2 | No result for what was asked: bad input, a resource ID and `--sub` that disagree, a name that needs a choice or wasn't found, a sign-in the Azure CLI says is missing or expired (`FAILED: not signed in`) or a credential that can't be used, the resource to check wasn't found or can't be read, or `run` found none of the VMs that were named. `run` on an empty resource group is a report with exit code 0. |

## Scope of VM Run Command

`runcmd` and `net-path` run commands in the guest and require additional VM permissions. These commands are outside the plugin's read-only workflows.

If you're authorized to run these commands separately, start with `azops --help`. On Windows, `net-path` sends direct and proxied HEAD requests as SYSTEM. Get approval for both paths and report the results as SYSTEM observations. `runcmd --managed` creates and cleans up a named Run Command child resource. `--full` writes results in chunks in the guest to retrieve long output. If cancellation or cleanup fails, use the tool's report to check for remaining resources or temporary files.
