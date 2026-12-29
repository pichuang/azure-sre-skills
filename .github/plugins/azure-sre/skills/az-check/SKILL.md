---
name: az-check
description: "Check the state of one Azure resource: whether it exists, its provisioning state, Resource Health, recent changes and who changed it, alerts, and diagnostic settings, plus a read-only security part (Defender for Cloud assessments and alerts, Azure Policy states, role assignment counts). Arguments: <resource-id or name> [time range]. Use for /az-check and for questions such as '這台 VM 現在正常嗎', '這個資源最近有人改過嗎', '誰改過這個資源', 'is this resource healthy', 'what changed on this resource', or 'who changed it'. For a deeper investigation of one failure, use azure-resource-investigate."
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
- `--children` adds child resources, such as VM extensions. It reads the whole resource group, so azops limits the change period to one day at most. Use it only when the user asks about child resources, and say in the answer that changes then cover one day.
- Advisor recommendations aren't alerts. azops doesn't read them, and you shouldn't report them as alerts.

When you report the result:

- azops's sentence for a clean health result is `No availability or operations problem found with <name>`. Keep that scope in your first sentence (可用性與操作方面沒有發現問題); don't shorten it to 「沒有問題」, because the security part is a separate result.
- When the first line starts with `Azure has no Resource Health for the type of`, the verdict is `NoIssueFound (no Resource Health for this type)` or `FindingsFound (no Resource Health for this type)`: this resource type has no Resource Health, and the `Resource Health` source is `NotApplicable`. Say 這種資源沒有 Resource Health，無法判斷可用狀態 first, then what the other sources show. It isn't a failed read and it isn't healthy: don't say 健康, and don't suggest a role, a registration, or a retry for it.
- When the first line under `Conclusion` starts with `Can't yet tell`, start your answer with 「還不能判斷是否健康」 and what is missing, in that order. Don't open with "no problem found" or with anything that reads as healthy. Findings, when there are any, come next, and then the rest of what wasn't read.
- Who changed it. `Latest change record` and `Latest write or delete with an Activity Log record` are two different things. Report them as two sentences and never merge them: 「最新的變更紀錄」 with its time, what changed, and the account the record is filed under; and 「最近一次有操作紀錄的寫入」 with its time, caller, and status. Don't leave out a write because its status is `Accepted` or another status that isn't final; give the status and say 「未確認是否完成」. `Succeeded`, `Failed`, and `Canceled` are final, so don't add that to them. When azops says the two do not agree, say so in the same paragraph. Then give the callers azops lists, with how many writes and the latest one for each.
- For the account on a change record, say 「紀錄掛在某某名下」. Never write that someone changed the resource from a change record alone. azops compares the record only with writes and deletes on the same resource. When it says none was logged within 5 minutes, say 「5 分鐘內沒有對應的寫入，不能據此認定是本人修改」, and when it names the nearest write, say 相差幾分鐘 as azops gives it; a change that the platform or an agent on the machine reports is also filed under an account. When azops says a write was logged close to the record, give that write's caller, status, and how far apart they are, and say 「時間接近，不能據此認定是這次操作或本人修改」. When azops says some records have no resource ID, say that "none" covers only the records that name a resource.
- azops gives a caller a name when it could read one, and shows one application once with its object ID and application ID only when the directory or the request itself shows that the two IDs are one application. Copy that, and never join two IDs yourself: the application ID on a user's request is the program the user signed in to, not the user. When it says two IDs may be the same application, say that and don't decide. When the names couldn't be read, show the IDs; that changes nothing else in the answer.
- Resource Health that couldn't be read: say that it failed because the subscription has not registered the Microsoft.ResourceHealth resource provider only when azops says so in its first sentence, and pass on its step to ask a subscription administrator. When azops instead reports the registration state on a line of its own, say it as a second fact: the provider isn't registered, and whether that is why the read failed isn't confirmed. In every other case give the status and error code azops printed and say the cause isn't known. Don't suggest registering it, a missing role, or a retry yourself.
- `NotApplicable` for diagnostic settings means the resource type has none. Say 不適用. It isn't a gap and doesn't make the result incomplete.
- For an Azure Arc machine, azops prints `Azure Arc agent` with the connection status and the time it last changed. Put it in 結論 as the agent's connection to Azure. It isn't proof that the machine is healthy, so don't call the machine healthy because of it.
- Say the resource is healthy only when the verdict is `Healthy`. `AvailableWithFindings`, `FindingsFound (partial coverage)`, `NoIssueFound (partial coverage)`, and the two `(no Resource Health for this type)` verdicts aren't clean results. Keep the order of azops's first sentence: with a gap, that the state can't be told yet; then failed operations, then alerts marked Fired, then what wasn't read. With `FindingsFound (partial coverage)`, say findings were recorded (有發現); don't call an unconfirmed alert a problem. Don't say "no problem found" when a failure is listed.
- A subnet can't be checked by name, and Resource Graph has no row of its own for a subnet ID, so azops reports it as not confirmed. A Run Command child resource ID is refused; use the VM's ID.
- azops reads its sources at the same time. When it can't confirm that the resource exists, it still lists what the other sources returned; that list isn't evidence about the resource.
- Resource Health history isn't the current state. Only the current status says what is true, and it is the state when azops read it. Say `since` only when azops does. When azops says the time is the time of the read, report it as the state when read and say the start is unknown; it still decides the verdict.
- `UnavailableByUserAction`: say the resource is stopped because of a user's action only when azops says stopped; when it says unavailable, say unavailable and give the power state it names. Don't call it a platform fault, and don't call it healthy. Here azops puts failed operations and alerts marked Fired after `Also recorded`: keep that order, with the stop first, and report both.
- When azops prints `Latest action with an Activity Log record` or `Role assignment operations on this resource`, report it: a restart and a change of role assignments are things the user wants to know. Give the counts as azops does (succeeded, failed, neither). When none has the status Succeeded, say so; never say that access changed, because the health part doesn't read who has access now; whether the current role assignments were read is in the security part. Failed operations and failed rows of the Policy category are two numbers: give both as azops does, don't add them, and say that some Policy rows may belong to the same write requests and that this can't be confirmed row by row. When the first sentence starts with `is stopped` and failed operations, alerts, or missing reads follow, keep that order: stopped first, then the findings, then what wasn't read. Say that the health part didn't check changes to role assignments made on the resource group or above, as azops does; don't say those assignments weren't read, because the security part counts the current ones when it could read them. Say an operation didn't finish only when azops does; "can't confirm whether it finished" is not the same thing.
- Report alerts in the groups azops prints: marked Fired and not confirmed, resolved, fired by a rule that keeps no state, and not classified. `Fired` is the recorded condition, not the current state: azops can't tell whether the alert rule resolves its alerts on its own. When the answer says alerts are marked Fired, put that in the first sentence, after any failed operations, with the count and the latest one's severity and start time. Call an alert the latest only as azops does: when some alerts have no start time, say "在有開始時間的告警中最新的一筆是…" and how many have none and can't be ordered; when none has a start time, don't name a latest one. Then say "無法確認現在是否仍成立", and tell the user to check Alerts in the Azure portal. Don't call the resource degraded because of an alert; `Degraded` comes from Resource Health only.
- A resolved alert is history. So is an alert from a rule that keeps no state (an Activity Log alert). When azops says alerts were left out of the counts (older stateless alerts, resolved alerts it can't place in the period, or any alert that started after the check), report that count too.
- Say "沒有可判定為現況的 Fired 告警" only when azops prints `No alert marked Fired can be read as the current state.` When it doesn't print that sentence, report what it says about Fired or unclassified alerts instead. Never say that no alert is marked Fired. An alert that couldn't be classified, including a stateless one without a start time, is unknown, not healthy. Alerts are kept for 30 days; for a longer time range, say that older alerts couldn't be read.
- For each failed operation, take the operation, time, caller, and error code from the same line. Don't pair a failure with the caller or time of another event. Events without an operation ID are listed one by one and counted as events, not operations; don't merge them yourself, and don't add the two counts into one number of operations.

## 3. Report the security part

`azops check` also prints a `Security` section after `Still unknown`. It starts its security reads only after the health result is final, and they can't change the health result, the first line of the report, or the exit code. It reads five sources for the resource: Microsoft Defender for Cloud plan settings of the subscription, Defender assessments, Defender alerts, Azure Policy states, and role assignments at or above the resource. It reads names, statuses, and times only, and no secret, key, or setting value.

For `/az-check`, the answer has a sixth part, 資安檢查 (Security check), between 還不知道的事 and 下一步. Write it from the `Security` section, in this order: 涵蓋範圍, Defender 告警, 確認的風險, 需要確認, 已檢查未發現, 未檢查, 在此範圍以上的角色指派. Leave out a part that azops didn't print. [security-examples.md](security-examples.md) has three examples, all synthetic data.

- Only a copy of `azops` that passes the capability check below has a security part. A 0.4.0 build prints an older capability ID, fails the check, and is never run: stop there and give the install commands, as for any copy that fails. Don't run the older build for the health part, don't make security queries of your own in its place, and don't write 資安檢查 or say that a security check was done unless the report you got has a `Security` section.
- The second line under `Conclusion` starts with `Security, a separate part:`. It gives the numbers of confirmed risk items, items that need confirmation, setting checks that were not checked, and entries under `Not checked`, and says that the other lines cover availability and operations only. Put it as the second sentence of 結論, right after the health sentence. Don't merge it into the health conclusion, and don't let it change it. A resource can be healthy and have confirmed risk; say both.
- A setting check and a Defender item can name each other: `Defender's verdict for the same check is Unhealthy: see item N` on a line under `Checked, none found` or `Not checked`, and a `Setting read this time` line on the item. Report both sides together and keep Defender's verdict and severity as printed. When azops gives a reason why the two can differ, and a link, pass them on. Don't decide which side is right.
- The number in front of an item is its number in the JSON too. Numbers can skip when some items aren't listed; keep them as printed.
- `Risk level` isn't the severity. The severity in brackets is the one Defender gives the recommendation; `Risk level` is Defender's rating of this resource in its environment. Give both as printed and don't replace one with the other.
- Start 資安檢查 with the first line under `Security`. `Complete` means the reads finished for what this sign-in can see, and it gives the number of sources that returned no data. `Partial` means a source was denied, timed out, failed, wasn't read to the end, was limited in scope, or returned rows that weren't used. `NotChecked` means no security read was made; give the reason azops printed. None of the three says what was found. When the line ends with a number of setting checks that were not checked (`1 setting check not checked`, for example), pass it on with the status: `Complete` then means the reads finished, and that many checks of this resource were still not made. Name them from `Not checked`.
- Never write that the resource is secure, safe, or compliant, that it passed, or that it has no security problem, and never give a score. Say what was read and what it returned.
- 確認的風險 (`Confirmed risk`) means the record is as stated and its severity is High or Critical. It doesn't mean an attack is possible; say so once when there is such an item. 需要確認 (`Needs confirmation`) covers Medium and Low items, policy states that aren't compliant, and items whose evidence disagrees.
- Copy each item's name, severity, status, and times as azops prints them. `[masked]` in a name replaced something that looked like an address, an ID, or a secret; keep it as it is and don't guess what was there. When `Coverage` has a `Policy display names` line, pass on its number: that many policy definitions were left without a display name because azops asks for five at most. A policy item that says the name of the definition is masked or can't be shown has no name to copy: say 原則定義名稱已遮蔽, give the item's number in the report and the assignment name, and don't make up a name. `Unrecognized` means Azure returned a value azops doesn't know; say 無法辨識 and give the count.
- When azops prints `Not listed`, give its numbers and say where the full list is. Don't say the listed items are all there is.
- 已檢查未發現 (`Checked, none found`): use only the sentences azops printed, with their counts. "None is unhealthy" covers the assessments Defender returned for this resource, and "all compliant" covers the policy states that were returned. Don't widen either.
- `ZeroRows` means no data was returned. The cause can be a missing permission, data that doesn't exist yet, or data that was removed, and azops can't tell which. Don't say there is none, and don't say the user lacks a role.
- Alerts: azops matches an alert only by the Azure resource ID. One alert ID is one alert; when a line says the reply held several different records with the alert's ID, say so, and pass on what the line says about the record shown: either that it is the one still active and most severe, or that none of the records is still open and it is the most severe of them. Never call an alert active when its line gives the status Resolved or Dismissed. When none matched, say so and say that it doesn't mean there is no alert related to the resource. Don't mix these alerts with the Azure Monitor alerts of the health part.
- A plan setting of Free or Standard is a fact about the subscription. Don't conclude from it that assessments or alerts exist or don't, and don't suggest turning on a paid plan.
- Role assignments: give the counts as azops does and say it isn't a list of who has access. When the line gives rows that were not used (rows that share an assignment ID and differ, rows whose ID or type doesn't fit their scope, rows that weren't objects), pass on the three numbers and say that no number of the line is known to be whole, a 0 included. In the JSON this is `roleAssignments.countsComplete`: `false` means the numbers are only of the rows that could be used, so `owner: 0` is not "no Owner"; when there is no `roleAssignments` object, either the reply was empty (`ZeroRows`) or the list wasn't read to the end; `sources` and `notChecked` say which. When the read was denied, say that and give no number; never say 0. Give `role not identified` when it is above 0, and then don't say a role has none. A number such as `Owner 0` counts only the rows that were confirmed to apply to the resource. While the number of rows with a scope azops can't recognize is above 0, or `role not identified` is above 0, never write that there is no Owner (or no other role): write that among the rows confirmed to apply there are 0, and that so many rows couldn't be classified. The counts are of the assignments that apply to the resource: on it, on a parent resource, or above. The line also gives two numbers of rows that are in none of these numbers: rows with a scope that is not this resource or above it, and rows with a scope azops can't recognize. When either is above 0, pass it on, and don't add those rows to a total or to a role. The sentence under `Still unknown` about role assignments above the resource says that the health part did not check changes to them, and ends with the same words whatever happened to that read: `Whether the current role assignments were read, and their numbers if they were, is under Security.` Keep it there and don't take it to mean the assignments were read. Whether they were is in 資安檢查: counts when the read worked, and the reason when it didn't.
- Setting checks: for a storage account, a key vault, an App Service app or slot, an Azure SQL server or database, a virtual machine, a network interface, and a public IP address, azops reads the resource's own settings and prints `Setting check` items with the rule's ID (such as S1, K4, A2, Q1, V1). Copy the field and the value as printed, for example `supportsHttpsTrafficOnly = false`. A setting check with a severity of High is a confirmed risk; Medium, Low, and `no severity` need confirmation. Three fixed words can stand in place of a value: `NotReturned` (the field was missing), `Unrecognized` (a value azops doesn't know), and `NotChecked` (that read didn't work). None of them is a finding. A check listed under `Not checked` as `FieldUnknown` was not judged: say 欄位沒有回傳或值無法辨識，無法判斷, and never say the setting is on, off, safe, or a default. A setting line under `Checked, none found` is what azops read this time and not Defender's verdict; say so, and don't turn it into "the resource is secure". When an item says the setting and Defender disagree, give both lines and say it needs confirmation. When a Defender item has a setting line that says the Defender assessments were not read whole, keep Defender's severity and class, give the value that was read, and say that azops could not set the two against each other; don't call it a disagreement and don't lower it. When K5 is listed as `FieldUnknown` with `enabled audit log = found`, say that an enabled audit log was found and that so many other logs could not be judged; don't say audit logging is fully on.
- Setting checks report network rules, access policies, and firewall rules as counts only. Don't ask for or guess the addresses. For a SQL database the settings are those of its server; pass on the `Coverage` line that says so and the line that says the database's own firewall rules and auditing weren't read. When K1 says a key vault's `enablePurgeProtection` was not returned, or Q4 says a SQL server sets no minimum TLS version, the item needs confirmation: say that azops read no value that proves the setting, pass on the way to confirm that azops printed, and don't say purge protection is off or that old TLS versions are accepted. `NotThisResource` means a reply, or some of its rows, weren't whole or couldn't be tied to this resource and weren't used; the source's `Coverage` line then says `RowsNotUsed` with the number. Pass on the count and don't treat those rows as findings or as proof of none. When a setting line ends with "The read of the settings was not complete", say that the value is only what was read and that the reply may hold more. `ConflictingRows` means two replies for the resource disagreed, so nothing was judged. `AmbiguousAssessment` means more than one Defender assessment has the key of a check, so azops tied none to the setting; report the setting and the assessments separately. `SecuredByPerimeter` on a storage account, a key vault, or a SQL server needs confirmation: say that a network security perimeter decides access and azops didn't read its rules, and don't say the resource is open or closed. For an App Service app, the TLS, FTPS, and remote debugging settings come from Resource Graph and can be older than the live setting; say so when you report them. SQL auditing (Q5) is never read and is listed as `Withheld`: pass on the way to check it that azops printed, and don't say auditing is on or off. On a setting item, `Defender verdict for "..."` gives Defender's own name for its check; keep both names. For any other resource type, azops prints that it has no setting checks for the type: say that, and don't imply the settings were reviewed.
- Network checks (V1, V2, V4, V5) of a virtual machine, a network interface, or a public IP: azops read the NSG of the subnet and the NSG of the network interface for each IP configuration that has a public IP attached directly. Use only these wordings, as azops printed them for each network interface, IP configuration, IP version, and port: `NSG settings allow any Internet source` is "NSG 設定允許任何網際網路來源"; `NSG settings need confirmation` is "NSG 設定需要確認"; `NSG settings not decided` is "NSG 設定無法判定"; `NSG settings show no allow for any Internet source` is "NSG 設定未見允許". Name the rule and the layer (subnet NSG, network interface NSG) as printed. Never write that the machine can or can't be reached from the Internet, that a port is open or closed, or that it is safe, exposed, or protected: azops read settings and made no connection.
- Network checks, needs confirmation or not checked: `need confirmation` means a rule that azops read allows something (some source addresses, part of the ports, a service tag or application security group it can't size), or no NSG filters at all; it is an item under 需要確認 with its severity. `not decided` means nothing that azops read allows anything and nothing denies all of it; the check is under 未檢查 as `NotDecided`, has no severity, and is counted in the number of setting checks not checked on the first line. Report it there, not under 需要確認, and never as 未見允許 or as a pass. When the reason is the default rules, pass on the three things azops says: no rule of the NSG itself allows the flow; its default rules decide; the default rule AllowVnetInBound uses the VirtualNetwork tag, whose range depends on routes, and azops doesn't read routes ([service tags](https://learn.microsoft.com/azure/virtual-network/service-tags-overview#available-service-tags)). Then give the way to confirm that azops printed: the network interface's Effective security rules, or Network Watcher IP flow verify.
- Network checks, V2 under another name: when a rule allows any Internet source to only part of the TCP ports, azops prints `V2 "An NSG rule allows any Internet source to part of the TCP ports"` with severity High under 需要確認. Use that name, give the rule's name, and say "只涵蓋部分 TCP 連接埠". Don't write "all network ports" or 全部連接埠 for it, and don't play it down: the part can be nearly every port. When V1 is also listed for the same rule, report both.
- Network checks, lines put together: azops prints one line for several IP configurations that say the same about the same ports, such as `3 IP configurations on 2 network interfaces, TCP 22 = ...`. Keep the two numbers. A hit always has its own line with the network interface and the IP configuration. The JSON has each one.
- Network checks, what wasn't read: every such report has a `Not checked` line for Virtual Network Manager security admin rules, load balancer and application gateway front ends, Azure Firewall DNAT rules, routes, UDP, and scale sets. Pass it on every time, with the sentence that the NSG lines say what the NSG settings allow and not whether a connection can be made. With no NSG at either layer, give the public IP SKU azops printed and draw no conclusion from it.
- Network checks, one check in two places: azops gives each entry (one IP configuration and one set of ports; for V4, one network interface) exactly one result. When part of V1, V2, or V4 is a hit or needs confirmation and another part wasn't read or isn't decided, azops prints both: an item under 已確認風險 or 需要確認, and a line for the same check under `Not checked`. A hit doesn't cancel the second, and the first line counts the check once. Report both, each in its own place, with the counts azops printed: `IP configuration and port entries (count)` and the count of each result (`where NSG settings allow`, `that need confirmation`, `not decided`, `not checked`, `where NSG settings show no allow`). They add up; don't change them or add your own. When azops prints `IP configuration and port entries of what was not read = not known`, say 「已知 N 個需要確認；其餘 IP 設定與連接埠的數量未知」 with the number azops printed, and never 0 for the rest. Don't fold the second place into the first, and don't drop it.
- Network checks, both layers: a line can say what each NSG layer does, such as `subnet NSG: rule "a" allows any Internet source; network interface NSG: rule "b" denies it`, or name what is missing and then what the other layer does. Pass on both parts. A line that starts `NotChecked: the read was not whole, so nothing is concluded for this entry`, or that says the attachment is known from the network interface only and `nothing is said about the NSG settings`, is 未檢查 even though it names a rule that denies: give the rule name and don't report it as 未見允許. azops prints it for every such entry of a check as soon as anything the check depends on is missing, on that IP configuration or on another one. When azops prints `network interfaces not read because the list has more than 50 (count)`, say that number of network interfaces wasn't read because of the limit, and that the number of their IP configurations and ports isn't known. A line such as `rule "no-ssh" denies part of it before rule "open", which allows all of it` is 需要確認: give both rule names.
- Network checks, attachment: when a line says `the attachment of the public IP does not agree`, say 「公有 IP 與 IP 設定的附掛資訊不一致，未檢查」. When a line ends with `the attachment is known from the network interface only`, keep the finding and add 「附掛關係沒有雙向確認」. When a line says a row `is not one of its own rules`, a priority is outside 100 to 4096, or a list `was not returned`, the NSG wasn't read: say 未檢查, not 未見允許 and not 沒有 NSG.
- Network checks, more than one allow rule: a line such as `rule "x" allows any Internet source and covers only part of the TCP ports; 1 more rule allows some source addresses` names one rule and counts the others. Give the named rule and the counts as printed.
- Network checks, lines left out: the text prints 12 lines for one item at most, so a check that is in two places can have 12 in each. When it prints `not listed in the text: <kind> (entries not listed of all) = n of m`, say how many entries of that kind aren't shown and that the JSON (`--json`) has every one. Don't describe the ones that aren't shown.
- Network checks, what isn't whole: when V1, V2, or V4 is under `Not checked`, say which part is missing as azops printed it (a network interface, a virtual network, an NSG, a public IP, or a read that didn't finish), and don't say "no public IP", "no NSG", "未見允許", or a count of 0 for it. The two counts `network interfaces in the machine's list` and `network interfaces that came back whole` go together: when they differ, no other number of the check is whole. A hit whose line says the read wasn't complete is still a hit; pass on both. An IP configuration that was read whole and has no NSG at either layer stays under 需要確認 when another network interface didn't come back; say that fact and that the read as a whole wasn't complete. For V4, when a network interface didn't come back and another has a value azops doesn't recognize, give both reasons and both numbers as printed. This kind of `Not checked` (something wasn't read) is not the `NotDecided` kind above (everything was read and it doesn't decide); give the reason azops printed for each. azops prints no IP address for these checks; don't add one from another source. A Windows machine has no V5 line; don't report V5 for it. These four checks are azops's own reading and are never Defender's verdict: when Defender has an assessment with the same name, report the two apart.
- When azops prints security lines under `Next steps`, put them after the health steps.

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
