---
name: azure-resource-investigate
description: Investigate the state, changes, and failures of one Azure resource with read-only queries. Start with changes to find which operation failed and why; for who changed a resource, start with az-check. Use for partial resource names, provisioningState Failed, FirewallPolicyUpdateFailed or faulted, VM startup, extension or Run Command failures, and 403 or 5xx responses from Key Vault, Storage, or App Service. Correlate az graph query, Resource Health, resourcechanges, AzureActivity, and diagnostic logs. For a quick state check of one resource (exists, health, recent changes, alerts), use az-check first.
---

# Investigate an Azure resource

Identify the resource by its full ARM resource ID. Check its current state and management operations. Confirm the impact with service logs or client observations.

Run read-only queries against existing settings and runtime state. Don't run guest commands, retry deployments, enable diagnostics, or change Azure, VM, firewall, or proxy settings. Pass `--subscription` with each Azure CLI command. Don't use `az account set`. Once you have the resource ID, you can run independent queries in parallel.

Keep environment values in your own profile. See [Configure your environment](../../README.md#configure-your-environment). Confirm the target tenant, subscription, and diagnostics workspace. Record any missing values.

Use `Reader` on the target resource and its dependencies for ARM, Resource Graph, and resource settings. For a subscription-wide Activity Log query, use `Monitoring Reader` on that subscription. To query an entire workspace, use `Log Analytics Reader` on the workspace. If workspace settings allow it, restrict access by resource or table. See [Azure Monitor roles](https://learn.microsoft.com/azure/azure-monitor/fundamentals/roles-permissions-security).

## 1. Find the resource

If you've configured [azops](../azops/SKILL.md), run `azops changes '<resource-id>' --subscription '<subscription-id>' --days 7 --json` to find which operation failed and why. For who changed a resource, start with `/az-check`; see section 3. Adjust the number of days to cover the event. Confirm that the resource exists before you read an empty result as "no change". For child resources, such as VM extensions, run `azops check '<resource-id>' --children`, which covers one day; a longer window over a whole resource group can time out. If azops isn't available, start with the Resource Graph query below and the queries in section 3.

Read `operations` and `summary` in `result` to verify callers, failed operations, and errors. To investigate property changes or correlate operations, use `issues` and `evidence` to guide the queries in section 3.

Use the full ID if you know it. If you have part of a name or need to distinguish resources with the same name, use one Resource Graph query across the subscriptions you can read in the same tenant. This Bash example requires an Azure CLI sign-in and the `resource-graph` extension. Set the subscription IDs, partial name, and full resource type. If you don't know the type, remove the type filter. Escape quotes and other special characters in query values according to `Kusto` string syntax.

```bash
SUBS=('<first-subscription-id>' '<second-subscription-id>')
NAME_PART='example-vm'
TYPE='microsoft.compute/virtualmachines'

az graph query --subscription "${SUBS[0]}" --subscriptions "${SUBS[@]}" --first 100 -o json -q "
resources
| where type =~ '$TYPE' and name contains '$NAME_PART'
| project id, name, type, subscriptionId, resourceGroup, location,
          provisioningState=tostring(properties.provisioningState)
| order by name asc, id asc"
```

Use `--subscription` to select the CLI subscription context and `--subscriptions` to scope the Resource Graph query. If the response includes `skip_token`, use `--skip-token` to get the next page. Use the type, resource group, and subscription to distinguish resources with the same name. Set `RID`, `SUB`, `RG`, and `NAME` to the full ID, subscription, resource group, and name. If you suspect someone deleted the resource, use its original ID in section 3.

## 2. Compare ARM state and Resource Health

```bash
az graph query --subscription "$SUB" --subscriptions "$SUB" -o json -q "
resources
| where id =~ '$RID'
| project id, type, location, provisioningState=tostring(properties.provisioningState)"

az graph query --subscription "$SUB" --subscriptions "$SUB" -o json -q "
healthresources
| where type =~ 'microsoft.resourcehealth/availabilitystatuses'
| where tostring(properties.targetResourceId) =~ '$RID'
| project id, state=tostring(properties.availabilityState),
          previousState=tostring(properties.previousAvailabilityState),
          occurredUtc=todatetime(properties.occurredTime)
| order by occurredUtc desc, id asc"
```

Use `provisioningState` to check deployment status and [Resource Health](https://learn.microsoft.com/azure/service-health/resource-health-overview) to check availability as Azure sees it. Resource Graph's `availabilitystatuses` primarily covers VMs. If you find no record, check `ResourceHealth` events in Activity Log or check Resource Health in the Azure portal or through [REST GET](https://learn.microsoft.com/rest/api/resourcehealth/availability-statuses/get-by-resource?view=rest-resourcehealth-2024-02-01). If REST returns `UnsupportedResourceType`, record that limitation. You can check the health of dependencies separately. Identify which resource each result refers to. Check actual responses to verify service availability.

```bash
az rest --subscription "$SUB" --method get \
  --url "https://management.azure.com${RID}/providers/Microsoft.ResourceHealth/availabilityStatuses/current?api-version=2024-02-01" \
  -o json --query '{state:properties.availabilityState,occurredUtc:properties.occuredTime,reportedUtc:properties.reportedTime}'
```

REST reports the occurrence time in `occuredTime`. Resource Graph uses `occurredTime`.

## 3. Find who changed what in the last seven days

For "who changed it", run `/az-check` first and report its two sentences in its own words: the latest change record (最新的變更紀錄) and the latest write with an Activity Log record (最近一次有操作紀錄的寫入). The queries below are for digging further, and their results follow the same wording:

- The account on a change record is where the record is filed: say 「紀錄掛在某某名下」. Without an Activity Log operation at about the same time, say that the record doesn't show that this account made the change itself. A change that the platform or an agent on the machine reports is also filed under an account.
- List a write whose status is `Accepted` or another unfinished status, with that status. Don't skip it.
- An application appears under its object ID in the Activity Log and under its application ID in a change record. Call two IDs the same application only when a directory lookup shows it.

Check property changes in Resource Graph and management operations in Activity Log. Adjust the seven-day window below to match the incident. The Resource Graph query includes child resources. Compare the resource ID for each record. For events on a specific parent, child, or dependency, pass its full ID and subscription.

```bash
az graph query --subscription "$SUB" --subscriptions "$SUB" --first 100 -o json -q "
resourcechanges
| extend changedUtc=todatetime(properties.changeAttributes.timestamp),
         target=tostring(properties.targetResourceId)
| where changedUtc >= ago(7d)
| where target =~ '$RID' or target startswith '$RID/'
| project id, target, changedUtc, changeType=tostring(properties.changeType),
          changedBy=tostring(properties.changeAttributes.changedBy),
          changedByType=tostring(properties.changeAttributes.changedByType),
          operation=tostring(properties.changeAttributes.operation),
          correlationId=tostring(properties.changeAttributes.correlationId),
          changedKeys=bag_keys(properties.changes)
| order by changedUtc desc, id asc"

az monitor activity-log list --subscription "$SUB" --resource-id "$RID" \
  --offset 7d --max-events 1000 -o json \
  --query '[].{time:eventTimestamp,id:resourceId,category:category.value,caller:caller,operation:operationName.value,status:status.value,subStatus:subStatus.value,correlationId:correlationId}'
```

[Change Analysis](https://learn.microsoft.com/azure/governance/resource-graph/changes/resource-graph-changes) covers supported ARM changes from the last 14 days. `operation` is the RBAC authorization action. `changeType` records a detected create, update, or delete. Check `changedKeys` first. If you need previous and current values, read `properties.changes` for the specific record and redact sensitive values. Check [Activity Log](https://learn.microsoft.com/azure/azure-monitor/essentials/activity-log) even when `resourcechanges` returns zero records. Activity Log retains management operations for 90 days and usually excludes data-plane requests. If a query hits `--max-events`, retry with smaller windows. To align the queries, use fixed UTC boundaries in Resource Graph and `--start-time` and `--end-time` in Activity Log.

Use `correlationId` to find related operations in the relevant subscriptions. Omit `--resource-id`. Compare `Started`, `Succeeded`, `Failed`, and the affected resource IDs. For failures, check `properties.statusMessage` and report only the error code and a redacted message. A shared correlation ID connects related events. If timing alone suggests a cause, label it `Inferred`. Record the original value when `changedBy` is `System` or `Unspecified`, or when `caller` is an application ID or blank.

```bash
az monitor activity-log list --subscription "$SUB" --correlation-id "$CORRELATION_ID" \
  --offset 7d --max-events 1000 -o json \
  --query '[].{time:eventTimestamp,id:resourceId,caller:caller,operation:operationName.value,status:status.value,correlationId:correlationId}'
```

## 4. Find the log source and workspace

Read [diagnostic settings](https://learn.microsoft.com/azure/azure-monitor/essentials/diagnostic-settings) on the ARM resource or child resource that generates the logs. Set `LOG_SOURCE_ID` and `LOG_SOURCE_SUB`, then check the categories or category groups in `logs`, their enabled state, the destination `workspaceId`, and `logAnalyticsDestinationType`. For firewall traffic, check the firewall resource. For blob transactions, check the storage account's `blobServices/default`. To find where `AzureActivity` is exported, check `value[]` in the subscription diagnostic settings response.

```bash
az monitor diagnostic-settings list --subscription "$LOG_SOURCE_SUB" --resource "$LOG_SOURCE_ID" -o json
az monitor diagnostic-settings subscription list --subscription "$SUB" -o json
```

If you can't read the diagnostic settings, use your profile or existing evidence to identify the expected log destination. Mark the settings as unverified. Report query failures, missing tables, missing collection, and zero matches separately. Verify the workspace, subscription, table, collection method, latency, and retention.

Run this KQL in the workspace that receives Activity Log exports. Enter the full resource ID for the first query. Enter the `correlationId` you found for the second query to trace related operations across resources. Set the time condition in KQL.

```kusto
let rid = '/subscriptions/<sub>/resourceGroups/<rg>/providers/<namespace>/<type>/<name>';
let corr = '';
AzureActivity
| where TimeGenerated >= ago(7d)
| where (isempty(corr) and (ResourceId =~ rid or ResourceId startswith strcat(rid, '/')))
     or (isnotempty(corr) and CorrelationId =~ corr)
| order by TimeGenerated desc
| project TimeTaipei=format_datetime(datetime_utc_to_local(TimeGenerated, 'Asia/Taipei'), 'yyyy-MM-dd HH:mm:ss'),
          ResourceId, Caller, OperationNameValue, ActivityStatusValue, ActivitySubstatusValue,
          CategoryValue, CorrelationId
```

For data-plane queries, find the table in the [Azure Monitor table reference](https://learn.microsoft.com/azure/azure-monitor/reference/tables-index) and enter the source ID recorded in that table. The following query uses the firewall resource itself. If you use `AzureDiagnostics`, add a `Category` filter.

```kusto
let sourceId = '/subscriptions/<sub>/resourceGroups/<rg>/providers/Microsoft.Network/azureFirewalls/<name>';
AZFWApplicationRule
| where TimeGenerated >= ago(7d) and _ResourceId =~ sourceId
| summarize Hits=count(), LatestUtc=max(TimeGenerated) by Policy, RuleCollectionGroup, Rule, Action
| order by Hits desc
| extend LatestTaipei=format_datetime(datetime_utc_to_local(LatestUtc, 'Asia/Taipei'), 'yyyy-MM-dd HH:mm:ss')
| project-away LatestUtc
```

## 5. Check evidence for the resource type

| Resource | Evidence to compare |
| --- | --- |
| VM | Use the instance view below to check power, `vmAgent`, extensions, and boot diagnostics. Read existing serial console logs or screenshots only if boot diagnostics is already enabled. `az vm boot-diagnostics get-boot-log --subscription "$SUB" --resource-group "$RG" --name "$NAME"` might require `Microsoft.Compute/virtualMachines/retrieveBootDiagnosticsData/action` on the target VM. If the VM has a monitoring agent, check `Heartbeat`, then check `Event` or `Syslog` according to the data collection rule (DCR). |
| Firewall or policy | Use `az network firewall policy show --subscription "$SUB" --resource-group "$RG" --name "$NAME"` to read `provisioningState`, `basePolicy.id`, `firewalls[].id`, and `ruleCollectionGroups[].id`. Compare the state and timeline of the firewall, parent and child policies, and rule collection groups. Use the firewall's ID as `_ResourceId` when you compare the source IP, destination, action, and rule in `AZFWApplicationRule`, `AZFWNetworkRule`, `AZFWIdpsSignature`, or `AzureDiagnostics`. For `FirewallPolicyUpdateFailed` or `faulted referenced firewalls`, check for overlapping parent and child policy updates and earlier firewall failures. If timing is your only evidence, label concurrent updates as an `Inferred` cause. |
| Key Vault | For `403`, identify whether the network, RBAC, or an access policy denied the request. Check `publicNetworkAccess`, `networkAcls`, private endpoint approval, and `enableRbacAuthorization`. Find the operation, identity, and denial reason in `AuditEvent` in `AzureDiagnostics` or in `AZKVAuditLogs`, depending on what the workspace collects. Don't read secret values. |
| Storage | Identify whether the failed request targets Blob, File, Queue, or Table. Query the corresponding service subresource's logs: `StorageBlobLogs`, `StorageFileLogs`, `StorageQueueLogs`, or `StorageTableLogs`. Use the HTTP status, error code, and request ID to distinguish firewall or private endpoint issues, RBAC or SAS issues, and service errors. Don't retrieve access keys or SAS tokens. |
| App Service | Confirm the site and deployment slot. Compare deployment or slot swap times with `HTTP 5xx` responses, container startup, and platform events. Query existing `AppServiceHTTPLogs`, `AppServicePlatformLogs`, and `AppServiceConsoleLogs`. Check inbound access restrictions and private endpoints separately from outbound virtual network integration and DNS. Keep settings values and connection strings out of reports. |

Observed in Azure CLI 2.93.0: `vm get-instance-view` and `network firewall policy show` warn that they ignore `--subscription` when you also pass `--ids`. Query with the subscription, resource group, and name you verified in section 1.

For Managed Run Command, query only existing `runCommands` child resources. Use `show --instance-view` to check `executionState`, `exitCode`, and start and end times. With older CLI versions, check `--help` or use [REST GET with `$expand=instanceView`](https://learn.microsoft.com/rest/api/compute/virtual-machine-run-commands/get-by-virtual-machine). For Action Run Command, correlate `runCommand/action` in Activity Log with existing execution evidence. Get the script exit code from that evidence. Don't rerun the command.

```bash
az vm get-instance-view --subscription "$SUB" --resource-group "$RG" --name "$NAME" -o json \
  --query '{bootEnabled:diagnosticsProfile.bootDiagnostics.enabled,bootStatus:instanceView.bootDiagnostics.status.code,vm:instanceView.statuses[].code,agent:instanceView.vmAgent.statuses[].code,extensions:instanceView.extensions[].{name:name,statuses:statuses[].code}}'

az vm run-command show --subscription "$SUB" --resource-group "$RG" \
  --vm-name "$NAME" --name "$RUN_COMMAND" --instance-view -o json \
  --query '{state:instanceView.executionState,exitCode:instanceView.exitCode,start:instanceView.startTime,end:instanceView.endTime}'
```

## 6. Trace impact across dependencies

- For a VM, find each NIC in `properties.networkProfile.networkInterfaces[].id`. Read `properties.ipConfigurations[].properties.subnet.id` and `properties.networkSecurityGroup.id`. Check the NIC and subnet NSGs separately. Check the subnet route table as well.
- For a private endpoint (PE), verify the service ID, `groupIds`, `Approved` connection state, private IP of the PE NIC, DNS zone group, A record, and link to the client's virtual network. Service subresources can have different private endpoints. Verify name resolution and connectivity with observations from the client.
- Across subscriptions, put the dependency IDs in one query. For example, use `resources | where id in~ ('<NIC ID>', '<NSG ID>', '<PE ID>', '<DNS zone ID>') | project id, type, resourceGroup, subscriptionId, state=tostring(properties.provisioningState)` with `--subscriptions` from section 1. For child resources that Resource Graph doesn't list, run `az rest --method get --url 'https://management.azure.com<resource-id>?api-version=<api-version>'` with the API version for that resource type. `az resource show` without `--api-version` can pick a version the type doesn't support.

## Report findings

Start with a one-sentence conclusion. Label each finding `Observed`, `Documented`, or `Inferred`. Include the target, time window, operation or state, caller, `correlationId`, and query source. Use UTC for queries and Taiwan time (UTC+8) for reports. List missing evidence and its cause separately, such as denied access, gaps in history, or missing data-plane logs. Keep enough fields to find the event again. Omit tokens, keys, SAS tokens, and property changes that contain them.

For unfamiliar errors, search Microsoft Learn for the service type and error code. Verify the API fields or table schema. If Learn MCP isn't available, use `mslearn` or `npx @microsoft/learn-cli <command>`.

| Learn MCP | CLI |
| --- | --- |
| `microsoft_docs_search` | `mslearn search "<service, error code, or table name>"` |
| `microsoft_docs_fetch` | `mslearn fetch "<Learn URL>"` |
| `microsoft_code_sample_search` | `mslearn code-search "<query purpose>" --language azurecli` |
