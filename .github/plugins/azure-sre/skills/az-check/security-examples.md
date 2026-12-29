# Security part of az-check: three examples

**All three examples are synthetic data.** The resource names, recommendation names, policy names, times, and counts were made up to show the format. None of them comes from a real environment.

Each example has two parts: what `azops check` prints for the security part, and the 資安檢查 part of the answer written from it. The health parts of the report and of the answer don't change and are left out. The tests of `azops` build each example again and compare it with the block here, so the numbers in a block are what `azops` gives for that data.

## Example 1: a VM with risk (synthetic data)

Synthetic data: Defender returned 20 assessments for the resource (9 unhealthy: 2 High, 3 Medium, 4 Low; 8 healthy; 3 not applicable). 15 policy states, 2 of them not compliant. No alert matched the resource. 12 role assignments. The machine has one network interface with one IP configuration and a public IP; the NSG of its subnet has one rule, which denies everything, and the network interface has no NSG. Within one severity the items have the same risk level, so the newest status change comes first.

```text
Conclusion (the line azops adds, the second of the conclusion)
  Security, a separate part: confirmed risk items 2; items that need confirmation 9; setting checks not checked 0; entries under Not checked 3. See Security. The other lines of this conclusion cover availability and operations only.

Security
  Security: Complete (reads finished; 1 source returned no data)
  Complete and Partial describe the reads only: what this sign-in could see was read to the end, or not. Neither says what was found.
  Coverage
  - Defender plan settings: Complete, 3 rows in 1 page.
  - Defender assessments: Complete, 20 rows in 1 page.
  - Defender alerts: ZeroRows, 0 rows in 1 page. No data was returned; the cause can be a missing permission, data that does not exist yet or data that was removed, and azops can't tell which.
  - Policy states: Complete, 15 rows in 1 page.
  - Role assignments at or above this scope: Complete, 12 rows in 1 page.
  - Settings of the resource (Resource Graph): Complete, 1 row in 1 page.
  - Network interfaces (Resource Graph): Complete, 1 row in 1 page.
  - Virtual networks, public IP addresses and NSGs that the network interfaces name (Resource Graph): Complete, 2 rows in 1 page.
  - NSGs of the subnets (Resource Graph): Complete, 1 row in 1 page.
  - Assessment rows by status: Unhealthy 9, Healthy 8, NotApplicable 3, Unrecognized 0.
  - Policy state rows by value: NonCompliant 2, Compliant 13, Conflict 0, Exempt 0, Unknown 0, Error 0, Protected 0, Unrecognized 0. Only Compliant counts as compliant.
  - Subscription-level Defender plan settings that were read: 2 Standard, 1 Free, 0 not recognized. The plan for this resource type (VirtualMachines) is Standard. A plan setting is not evidence that assessments or alerts exist or can be read, and a setting on the resource itself can differ.
  - Defender and Policy data is not real time. Each item gives the time its status last changed; everything here was read at 2026-01-15 10:00:00.
  Defender alerts
  - No alert record was returned that matches this resource by Azure resource ID (period 7d). That does not mean there is no alert related to this resource.
  Confirmed risk (2 items, all listed)
  1. "Example high severity recommendation A" [High]
     Defender verdict: Unhealthy; status last changed 2026-01-10 08:00:00; read 2026-01-15 10:00:00.
  2. "Example high severity recommendation B" [High]
     Defender verdict: Unhealthy; status last changed 2026-01-03 08:00:00; read 2026-01-15 10:00:00.
  Needs confirmation (9 items, 3 listed)
  3. "Example medium severity recommendation A" [Medium]
     Defender verdict: Unhealthy; status last changed 2026-01-12 08:00:00; read 2026-01-15 10:00:00.
  4. "Example medium severity recommendation B" [Medium]
     Defender verdict: Unhealthy; status last changed 2026-01-08 08:00:00; read 2026-01-15 10:00:00.
  5. "Example medium severity recommendation C" [Medium]
     Defender verdict: Unhealthy; status last changed 2026-01-05 08:00:00; read 2026-01-15 10:00:00.
  Not listed: 6 items (Defender Low 4, policy state NonCompliant 2). The JSON output has every item; in the portal, filter Defender for Cloud recommendations and Policy compliance to this resource.
  Confirmed means the record or the setting is as stated and its severity is High or Critical. It does not mean an attack is possible.
  Checked, none found
  - Check V1 "Management ports should be closed on your virtual machines" found nothing to flag in the setting read this time (network interfaces in the machine's list (count) = 1; network interfaces that came back whole (count) = 1; IP configurations with a public IP attached directly (count) = 1; IP configuration and port entries (count) = 2; IP configuration and port entries where NSG settings show no allow (count) = 2; network interface "nic-1", IP configuration "ipconfig1" (IPv4), TCP 22 = NSG settings show no allow for any Internet source (subnet NSG: rule "deny-everything" denies it); network interface "nic-1", IP configuration "ipconfig1" (IPv4), TCP 3389 = NSG settings show no allow for any Internet source (subnet NSG: rule "deny-everything" denies it)). That is not Defender's verdict.
  - Check V2 "All network ports should be restricted on network security groups associated to your virtual machine" found nothing to flag in the setting read this time (network interfaces in the machine's list (count) = 1; network interfaces that came back whole (count) = 1; IP configurations with a public IP attached directly (count) = 1; IP configuration and port entries (count) = 1; IP configuration and port entries where NSG settings show no allow (count) = 1; network interface "nic-1", IP configuration "ipconfig1" (IPv4), every TCP port = NSG settings show no allow for any Internet source (subnet NSG: rule "deny-everything" denies it)). That is not Defender's verdict.
  - Check V4 "IP forwarding on your virtual machine should be disabled" found nothing to flag in the setting read this time (network interfaces in the machine's list (count) = 1; network interfaces that came back whole (count) = 1; network interfaces with enableIPForwarding = true (count) = 0; network interfaces with enableIPForwarding = false (count) = 1). That is not Defender's verdict.
  Not checked
  - Other ways in and other filters: Virtual Network Manager security admin rules, load balancer and application gateway front ends, Azure Firewall DNAT rules, routes, UDP, and scale sets. The NSG lines say what the NSG settings allow, never whether a connection can be made: NotRead. azops does not read this.
  - Group members, eligible (PIM) assignments and deny assignments: NotRead. azops does not read this.
  - A Defender plan set on the resource itself: NotRead. azops does not read this.
  Role assignments at or above this scope
  - 12 role assignments: root 0, management group 5, subscription 4, resource group 2, resource 1. Principal types: User 4, Group 3, ServicePrincipal 5, other 0, not recognized 0. Built-in privileged roles: Owner 3, Contributor 2, User Access Administrator 1, Role Based Access Control Administrator 0; role not identified 0 (the row has no role definition ID that azops can read, so it is in none of the four numbers). Rows of the reply that are in none of these numbers: 0 with a scope that is not this resource or above it, 0 with a scope azops can't recognize. This is not a list of who has access: group members, eligible (PIM) assignments, deny assignments, classic administrators and data-plane permissions were not read. azops does not judge these numbers.

Next steps (the lines azops adds)
  - Security: review the items under Security in Microsoft Defender for Cloud (Recommendations) and in Azure Policy (Compliance), filtered to this resource.
```

How the numbers add up:

- 9 unhealthy = 2 High + 3 Medium + 4 Low. The 2 High items are the confirmed risk.
- 9 items need confirmation = 7 Defender (3 Medium + 4 Low) + 2 policy states.
- At most 5 items are listed: 2 High + 3 Medium. Not listed: 6 = 4 Low + 2 policy states. 11 items = 5 listed + 6 not listed.
- 12 role assignments = 5 + 4 + 2 + 1 by scope = 4 + 3 + 5 by principal type.
- 9 sources = the 5 general ones + 4 for the machine's network settings (its own row, its network interfaces, what they name, and the NSGs of the subnets). 1 returned no data (alerts).
- V1, V2, and V4 are under `Checked, none found`, each with the counts it rests on. V5 has no line: it is for a Linux machine, and this one runs Windows.

The 資安檢查 part of the answer:

> **資安檢查**
>
> 資安來源都讀完了這個登入身分看得到的回應（Complete），其中 1 個來源沒有回傳資料。這只說明讀取的情況，不代表查到什麼或沒查到什麼。
>
> 涵蓋範圍：Defender 評估 20 筆（不健康 9、健康 8、不適用 3）；原則狀態 15 筆（不合規 2、合規 13）；角色指派 12 筆；這台機器的設定、網路介面、網路介面指到的虛擬網路／公用 IP／NSG、子網路的 NSG 四項都讀完了（Complete）；訂用帳戶層的 Defender 方案設定 3 筆，這類資源（VirtualMachines）的方案是 Standard。Defender 與 Policy 的資料不是即時的，每筆附有狀態上次改變的時間；這次是 2026-01-15 10:00:00 讀取。
>
> Defender 告警：沒有回傳以 Azure 資源 ID 比對得到此資源的告警紀錄（期間 7 天）。這不代表沒有與此資源有關的告警。
>
> 確認的風險（2 項，全部列出）
> 1. 「Example high severity recommendation A」［High］ Defender 的判定：不健康，狀態上次改變於 2026-01-10 08:00:00。
> 2. 「Example high severity recommendation B」［High］ Defender 的判定：不健康，狀態上次改變於 2026-01-03 08:00:00。
>
> 需要確認（9 項，列出 3 項）
> 3. 「Example medium severity recommendation A」［Medium］ Defender 的判定：不健康，狀態上次改變於 2026-01-12 08:00:00。
> 4. 「Example medium severity recommendation B」［Medium］ Defender 的判定：不健康，狀態上次改變於 2026-01-08 08:00:00。
> 5. 「Example medium severity recommendation C」［Medium］ Defender 的判定：不健康，狀態上次改變於 2026-01-05 08:00:00。
>
> 沒列出的 6 項：Defender 判定不健康 4 筆（Low），原則狀態不合規 2 筆。完整清單：在 Azure 入口網站的 Defender for Cloud「建議」與 Policy 的合規性頁面以此資源篩選。
>
> 「確認」是指紀錄如上所述，而且嚴重度是 High 或 Critical；不代表可以被攻擊。
>
> 已檢查未發現（這些是 azops 這次讀到的設定，不是 Defender 的判定）
> - V1「Management ports should be closed on your virtual machines」：清單上的網路介面 1 張，完整讀到 1 張；直接掛公用 IP 的 IP 設定 1 個。網路介面「nic-1」的 IP 設定「ipconfig1」（IPv4）：TCP 22 與 TCP 3389 在 NSG 設定上未見允許任何網際網路來源（子網路 NSG 的規則「deny-everything」拒絕）。
> - V2「All network ports should be restricted on network security groups associated to your virtual machine」：同一個 IP 設定的所有 TCP 連接埠，NSG 設定上未見允許任何網際網路來源（子網路 NSG 的規則「deny-everything」拒絕）。
> - V4「IP forwarding on your virtual machine should be disabled」：enableIPForwarding 為 true 的網路介面 0 張（清單 1 張，完整讀到 1 張）。
>
> 這幾行只說 NSG 設定允許什麼，不代表連得到或連不到。
>
> 未檢查
> - 其他進入路徑與其他過濾：Virtual Network Manager 的安全性管理規則、負載平衡器與應用程式閘道的前端、Azure Firewall 的 DNAT 規則、路由、UDP、擴展集，azops 都不讀（NotRead）。
> - 群組成員、PIM 的合格指派、deny assignment：azops 不讀（NotRead）。
> - 資源本身的 Defender 方案設定：azops 不讀（NotRead）。
>
> 在此範圍以上的角色指派：12 筆（根 0、管理群組 5、訂用帳戶 4、資源群組 2、資源 1）；主體型別為使用者 4、群組 3、服務主體 5。內建高權限角色：Owner 3、Contributor 2、User Access Administrator 1、Role Based Access Control Administrator 0；角色未識別 0。這不是「誰能存取」的完整清單，azops 不評斷這些數字。

## Example 2: a sign-in that can read almost nothing (synthetic data)

Synthetic data: a storage account. The four general Resource Graph queries (plan settings, assessments, alerts, policy states) return no rows, and the read of role assignments is denied. The fifth query returns the account's own row: `allowSharedKeyAccess` is `true`, and the fields of S1 to S4 hold known values that meet no rule. The exit code is 0 and the first line of the report is `Complete`, because the health reads finished; the security part has its own first line.

```text
Conclusion (the line azops adds, the second of the conclusion)
  Security, a separate part: confirmed risk items 0; items that need confirmation 1; setting checks not checked 0; entries under Not checked 6. See Security. The other lines of this conclusion cover availability and operations only.

Security
  Security: Partial (1 source denied; 4 sources returned no data)
  Complete and Partial describe the reads only: what this sign-in could see was read to the end, or not. Neither says what was found.
  Coverage
  - Defender plan settings: ZeroRows, 0 rows in 1 page. No data was returned; the cause can be a missing permission, data that does not exist yet or data that was removed, and azops can't tell which.
  - Defender assessments: ZeroRows, 0 rows in 1 page. No data was returned; the cause can be a missing permission, data that does not exist yet or data that was removed, and azops can't tell which.
  - Defender alerts: ZeroRows, 0 rows in 1 page. No data was returned; the cause can be a missing permission, data that does not exist yet or data that was removed, and azops can't tell which.
  - Policy states: ZeroRows, 0 rows in 1 page. No data was returned; the cause can be a missing permission, data that does not exist yet or data that was removed, and azops can't tell which.
  - Role assignments at or above this scope: Denied (HTTP 403, AuthorizationFailed), 0 rows in 0 pages. The service refused the read.
  - Settings of the resource (Resource Graph): Complete, 1 row in 1 page.
  - Defender and Policy data is not real time. Each item gives the time its status last changed; everything here was read at 2026-01-15 10:00:00.
  Defender alerts
  - No alert record was returned that matches this resource by Azure resource ID (period 7d). That does not mean there is no alert related to this resource.
  Confirmed risk: no item to list. That is not a finding of no risk; see Coverage and Not checked.
  Needs confirmation (1 item, all listed)
  1. Setting check S5 "Storage accounts should prevent shared key access" [Medium]
     Setting read this time (2026-01-15 10:00:00): allowSharedKeyAccess = true. It meets the condition of the rule.
  Checked, none found
  - Check S1 "Secure transfer to storage accounts should be enabled" found nothing to flag in the setting read this time (supportsHttpsTrafficOnly = true). That is not Defender's verdict.
  - Check S2 "Storage account public access should be disallowed" found nothing to flag in the setting read this time (allowBlobPublicAccess = false). That is not Defender's verdict.
  - Check S3 "Storage accounts should restrict network access using virtual network rules" found nothing to flag in the setting read this time (publicNetworkAccess = Enabled; networkAcls.defaultAction = Deny; networkAcls.ipRules (count) = 2; networkAcls.virtualNetworkRules (count) = 1; networkAcls.bypass = AzureServices). That is not Defender's verdict.
  - Check S4 "Storage accounts should have the specified minimum TLS version" found nothing to flag in the setting read this time (minimumTlsVersion = TLS1_2). That is not Defender's verdict.
  Not checked
  - Defender plan settings: ZeroRows. No data was returned; the cause can be a missing permission, data that does not exist yet or data that was removed, and azops can't tell which.
  - Defender assessments: ZeroRows. No data was returned; the cause can be a missing permission, data that does not exist yet or data that was removed, and azops can't tell which.
  - Policy states: ZeroRows. No data was returned; the cause can be a missing permission, data that does not exist yet or data that was removed, and azops can't tell which.
  - Role assignments at or above this scope: Denied (HTTP 403, AuthorizationFailed). The service refused the read.
  - Group members, eligible (PIM) assignments and deny assignments: NotRead. azops does not read this.
  - A Defender plan set on the resource itself: NotRead. azops does not read this.
  Role assignments at or above this scope
  - Not read; see Not checked. No number is given, because none is known.

Next steps (the lines azops adds)
  - Security: review the items under Security in Microsoft Defender for Cloud (Recommendations) and in Azure Policy (Compliance), filtered to this resource.
  - Security: some sources were denied or returned no data. A subscription administrator can say whether this sign-in has Reader or Security Reader on the subscription; then run the check again.
```

How the numbers add up: 6 sources = 1 denied + 4 with no data + 1 complete (the account's own row). 6 entries under `Not checked` = 3 sources with no data + 1 denied + 2 that `azops` never reads. Alerts with no rows get their own sentence and aren't an entry there. 5 setting checks = 1 hit (S5, Medium, so it needs confirmation) + 4 under `Checked, none found`. A storage account has setting checks, so there is no entry that says the type has none.

The 資安檢查 part of the answer:

> **資安檢查**
>
> 資安檢查不完整（Partial）：1 個來源被拒絕，4 個來源沒有回傳資料。
>
> 涵蓋範圍：Defender 方案設定、Defender 評估、Defender 告警、原則狀態都沒有回傳資料（ZeroRows）；可能是沒有權限、資料尚未產生或已被移除，azops 無法區分。角色指派被拒絕（HTTP 403，AuthorizationFailed）。資源本身的設定讀到了（Resource Graph，1 列）。
>
> Defender 告警：沒有回傳以 Azure 資源 ID 比對得到此資源的告警紀錄（期間 7 天）。這不代表沒有與此資源有關的告警。
>
> 確認的風險：沒有可列的項目。多數來源沒有讀到，這不代表沒有風險。
>
> 需要確認（1 項，全部列出）
> 1. 設定檢查 S5「Storage accounts should prevent shared key access」［Medium］ 這次讀到的設定：`allowSharedKeyAccess` 是 `true`，符合規則的條件。
>
> 已檢查、沒有命中：這次讀到的設定不符合 S1（`supportsHttpsTrafficOnly` 是 `true`）、S2（`allowBlobPublicAccess` 是 `false`）、S3（`publicNetworkAccess` 是 `Enabled`、`networkAcls.defaultAction` 是 `Deny`；IP 規則 2 筆、虛擬網路規則 1 筆、bypass 是 `AzureServices`）、S4（`minimumTlsVersion` 是 `TLS1_2`）的條件。這是 azops 讀設定的結果，不是 Defender 的判定。
>
> 未檢查
> - Defender 方案設定、Defender 評估、原則狀態：沒有回傳資料（ZeroRows）。
> - 在此範圍以上的角色指派：被拒絕（HTTP 403，AuthorizationFailed）；沒有筆數可以報告。
> - 群組成員、PIM 的合格指派、deny assignment，以及資源本身的 Defender 方案設定：azops 不讀（NotRead）。

Under 下一步, after the health steps: 請訂用帳戶管理員確認這個登入身分在訂用帳戶層是否有 Reader 或 Security Reader，再執行一次 `/az-check`。

## Example 3: a key vault where the plan is Free (synthetic data)

Synthetic data: the subscription's plan setting for key vaults is Free. Defender returned 6 assessments (1 unhealthy, Medium; 4 healthy; 1 not applicable). 8 policy states: 7 compliant and 1 not compliant, for the same policy definition as the unhealthy assessment. No alert matched the resource. 7 role assignments. The unhealthy assessment has the assessment key of rule K1 and is the only row with it. The vault's own row came back without `enablePurgeProtection`; the fields of K2, K3, and K4 hold known values that meet no rule, and the list of diagnostic settings was read to the end and has an enabled `AuditEvent` log.

```text
Conclusion (the line azops adds, the second of the conclusion)
  Security, a separate part: confirmed risk items 0; items that need confirmation 2; setting checks not checked 0; entries under Not checked 2. See Security. The other lines of this conclusion cover availability and operations only.

Security
  Security: Complete (reads finished; 1 source returned no data)
  Complete and Partial describe the reads only: what this sign-in could see was read to the end, or not. Neither says what was found.
  Coverage
  - Defender plan settings: Complete, 2 rows in 1 page.
  - Defender assessments: Complete, 6 rows in 1 page.
  - Defender alerts: ZeroRows, 0 rows in 1 page. No data was returned; the cause can be a missing permission, data that does not exist yet or data that was removed, and azops can't tell which.
  - Policy states: Complete, 8 rows in 1 page.
  - Role assignments at or above this scope: Complete, 7 rows in 1 page.
  - Settings of the resource (Resource Graph): Complete, 1 row in 1 page.
  - Diagnostic settings of the key vault: Complete, 1 row in 1 page.
  - Assessment rows by status: Unhealthy 1, Healthy 4, NotApplicable 1, Unrecognized 0.
  - Policy state rows by value: NonCompliant 1, Compliant 7, Conflict 0, Exempt 0, Unknown 0, Error 0, Protected 0, Unrecognized 0. Only Compliant counts as compliant.
  - Subscription-level Defender plan settings that were read: 1 Standard, 1 Free, 0 not recognized. The plan for this resource type (KeyVaults) is Free. A plan setting is not evidence that assessments or alerts exist or can be read, and a setting on the resource itself can differ.
  - Defender and Policy data is not real time. Each item gives the time its status last changed; everything here was read at 2026-01-15 10:00:00.
  Defender alerts
  - No alert record was returned that matches this resource by Azure resource ID (period 7d). That does not mean there is no alert related to this resource.
  Confirmed risk: no item to list. That is not a finding of no risk; see Coverage and Not checked.
  Needs confirmation (2 items, all listed)
  1. Setting check K1 "Key vaults should have deletion protection enabled" [Medium]
     Setting read this time (2026-01-15 10:00:00): enablePurgeProtection = NotReturned; enableSoftDelete = true. azops read no value for purge protection, so this is not a confirmed setting. The field can't be set to false and purge protection is off by default (Key Vault documentation); a vault with it off came back without the field when azops was tested. So it is probably off. To confirm: in the portal, open the key vault > Properties > Purge protection, or run: az keyvault show --name <vault-name> --query properties.enablePurgeProtection
     Defender verdict for "Key vaults should have deletion protection enabled": Unhealthy; status last changed 2026-01-02 08:00:00; read 2026-01-15 10:00:00.
  2. Policy state NonCompliant, definition "Key vaults should have deletion protection enabled" [no severity]
     Policy state: NonCompliant; assignment "example-assignment"; evaluated 2026-01-14 08:00:00; read 2026-01-15 10:00:00.
     A Defender assessment and a policy state name the same policy definition. They are listed as two items.
  Checked, none found
  - Check K2 "Key vaults should have soft delete enabled" found nothing to flag in the setting read this time (enableSoftDelete = true). That is not Defender's verdict.
  - Check K3 "Firewall should be enabled on Key Vault" found nothing to flag in the setting read this time (publicNetworkAccess = Enabled; networkAcls.defaultAction = Deny; networkAcls.ipRules (count) = 1; networkAcls.virtualNetworkRules (count) = 0). That is not Defender's verdict.
  - Check K4 "Role-Based Access Control should be used on Azure Keyvault Services (AKV)" found nothing to flag in the setting read this time (enableRbacAuthorization = true; accessPolicies (count) = 0). That is not Defender's verdict.
  - Check K5 "Diagnostic logs in Key Vault should be enabled" found nothing to flag in the setting read this time (enabled audit log = found). That is not Defender's verdict.
  Not checked
  - Group members, eligible (PIM) assignments and deny assignments: NotRead. azops does not read this.
  - A Defender plan set on the resource itself: NotRead. azops does not read this.
  Role assignments at or above this scope
  - 7 role assignments: root 0, management group 3, subscription 3, resource group 1, resource 0. Principal types: User 2, Group 2, ServicePrincipal 3, other 0, not recognized 0. Built-in privileged roles: Owner 2, Contributor 1, User Access Administrator 0, Role Based Access Control Administrator 0; role not identified 0 (the row has no role definition ID that azops can read, so it is in none of the four numbers). Rows of the reply that are in none of these numbers: 0 with a scope that is not this resource or above it, 0 with a scope azops can't recognize. This is not a list of who has access: group members, eligible (PIM) assignments, deny assignments, classic administrators and data-plane permissions were not read. azops does not judge these numbers.

Next steps (the lines azops adds)
  - Security: review the items under Security in Microsoft Defender for Cloud (Recommendations) and in Azure Policy (Compliance), filtered to this resource.
```

How the numbers add up:

- 6 assessments = 1 unhealthy + 4 healthy + 1 not applicable. One is unhealthy, so there is no sentence that says none is.
- 8 policy states = 7 compliant + 1 not compliant.
- 2 items need confirmation = 1 setting check merged with Defender's assessment + 1 policy state. The two name the same policy definition and stay two items.
- K1: the vault's row was read and holds `enableSoftDelete`, but no `enablePurgeProtection`. `azops` read no value, so it doesn't call the setting a hit. It says the field is probably off and how to confirm. The unhealthy assessment has K1's key and is the only row with it, so the two are one item, with Defender's verdict as the second line. Without that assessment, K1 would still be one item under `Needs confirmation`; with a healthy one, the item would show Defender's status as a note.
- 5 setting checks = K1 (needs confirmation) + 4 under `Checked, none found` (K2, K3, K4, K5).
- 7 sources = 6 complete + 1 with no data (alerts).
- The policy definition is built in, so its own name is a GUID and is masked. Item 2 shows the display name `azops` read for it. Had that read failed, the item would read `Policy state NonCompliant; the name of the definition is masked or can't be shown, and its display name was not read. It is item 2 of this report.`
- 7 role assignments = 3 + 3 + 1 + 0 by scope = 2 + 2 + 3 by principal type.

The 資安檢查 part of the answer:

> **資安檢查**
>
> 資安來源都讀完了這個登入身分看得到的回應（Complete），其中 1 個來源沒有回傳資料。
>
> 涵蓋範圍：Defender 評估 6 筆（不健康 1、健康 4、不適用 1）；原則狀態 8 筆（不合規 1、合規 7）；角色指派 7 筆。讀到的訂用帳戶層方案設定中，這類資源（KeyVaults）的方案是 Free；方案設定不能證明評估或告警有沒有產生。
>
> Defender 告警：沒有回傳以 Azure 資源 ID 比對得到此資源的告警紀錄（期間 7 天）。這不代表沒有與此資源有關的告警。
>
> 確認的風險：沒有可列的項目。這不代表沒有風險。
>
> 需要確認（2 項，全部列出）
> 1. 設定檢查 K1「Key vaults should have deletion protection enabled」［Medium］ 這次讀設定時 `enablePurgeProtection` 沒有回傳（`enableSoftDelete` 是 `true`），azops 沒有讀到值，所以不是確認的設定。這個欄位不能設成 false，清除保護預設關閉，所以很可能沒開。確認方式：入口網站的金鑰保存庫 > Properties > Purge protection，或執行 `az keyvault show --name <vault-name> --query properties.enablePurgeProtection`。Defender 的判定：不健康，狀態上次改變於 2026-01-02 08:00:00。
> 2. 原則狀態不合規：定義「Key vaults should have deletion protection enabled」，指派「example-assignment」，2026-01-14 08:00:00 評估。與第 1 項是同一個原則定義，兩者各自列出。
>
> 已檢查、沒有命中：這次讀到的設定不符合 K2（`enableSoftDelete` 是 `true`）、K3（`publicNetworkAccess` 是 `Enabled`、`networkAcls.defaultAction` 是 `Deny`；IP 規則 1 筆、虛擬網路規則 0 筆）、K4（`enableRbacAuthorization` 是 `true`；存取原則 0 筆）、K5（有啟用的稽核記錄）的條件。這是 azops 讀設定的結果，不是 Defender 的判定。
>
> 未檢查
> - 群組成員、PIM 的合格指派、deny assignment，以及資源本身的 Defender 方案設定：azops 不讀（NotRead）。
>
> 在此範圍以上的角色指派：7 筆（根 0、管理群組 3、訂用帳戶 3、資源群組 1、資源 0）；主體型別為使用者 2、群組 2、服務主體 3。內建高權限角色：Owner 2、Contributor 1；角色未識別 0。這不是「誰能存取」的完整清單。

The answer doesn't suggest turning on a paid plan, and it doesn't conclude from Free that alerts were or weren't produced.

**The first line when a setting check was not made (synthetic data).** For a SQL server whose reads all finished, the first line under `Security` can be `Security: Complete (reads finished; 1 source returned no data; 1 setting check not checked)`. The reads are complete and one check, SQL auditing, was still not made, because azops never reads it. The answer starts with both facts:

> 資安檢查：讀取完成（Complete），1 個來源沒有回傳資料；另有 1 項設定檢查沒有執行（SQL 稽核 Q5，azops 不讀取這項設定）。確認方式：入口網站的 SQL 伺服器 > Security > Auditing。讀取完成不代表每一項都檢查過。
