---
name: azure-daily-ops
description: "Run read-only daily Azure health checks or answer specific questions: Is the VM running? Did Heartbeat stop? Is there an Azure incident? Who receives this alert? Why did costs spike? When does the certificate or secret expire? Why did the backup fail? Are we close to quota? Is the firewall or proxy healthy? Which resources are noncompliant or idle? Keywords: PowerState, Heartbeat, Resource Health, Service Health, Action Group, Budget, Key Vault, Backup Failed, Quota, FirewallHealth, proxy, NonCompliant, Unattached, public IP, az graph query."
---

# Run daily Azure health checks

Run read-only queries. Report issues that need action first, followed by follow-up items and missing evidence. Don't start, stop, or restart VMs, change alerts or settings, rotate secrets, rerun backups, delete resources, or send email. Refer remediation to the resource owner for separate approval.

For a single question, run the relevant section and any cross-checks you need. For a full health check, use the workflow at the end.

## Confirm the query scope

- Confirm the tenants, subscriptions, regions, workspaces, VMs expected to be online, resources that need backups, and maintenance windows. Keep environment values in your own profile. See [Configure your environment](../../README.md#configure-your-environment). Leave missing values unverified.
- Pass `--subscription` with each Azure CLI query. Query tenants separately. Within one tenant, use one Resource Graph query for all target subscriptions. Run independent scope-specific queries in parallel, such as Log Analytics, Key Vault data plane, billing, and regional quotas. Back off if the service throttles you.
- Classify each result as `Healthy`, `Needs follow-up`, `Needs priority attention`, `Unverified`, or `Not applicable`. Label each finding `Observed` (scope, query, time, and result), `Documented` (link and conditions), or `Inferred` (basis and checks still needed). Use `Unverified` if the query failed, permissions were insufficient, data was stale, or scope was incomplete. A successful query with zero matches applies only to that scope, data source, and time window. Report in Taiwan time (UTC+8). Use UTC in query parameters when the API requires it.

In Bash, set `SUB` and `SUBS` to the confirmed scope. Use one subscription from `SUBS` as the CLI identity context in `SUB`. `SUBS` defines the query scope. Set the workspace, resource ID, region, and other variables for each section.

```bash
SUB='<subscription-id>'
SUBS=("$SUB")  # For cross-subscription queries, add other IDs from the same tenant.
AZ_CMD=az

arg() {
  "$AZ_CMD" graph query --subscription "$SUB" --subscriptions "${SUBS[@]}" \
    --first 1000 -q "$1" "${@:2}" -o json
}
```

[Resource Graph queries](https://learn.microsoft.com/cli/azure/graph#az-graph-query) require the `resource-graph` CLI extension. Keep `count`, `total_records`, and `skip_token`. If the response includes `skip_token`, repeat the same query with `--skip-token "$TOKEN"` until you have all pages. If the service truncates results without a token, narrow the scope or summarize by subscription and resource type.

Report the query identity's actual roles and scopes. For inventory, use `Reader` on the target subscription or resource group. For logs, use `Log Analytics Reader` on the workspace. If the workspace supports resource-context access, limit access to the resources you need. For Key Vault metadata, use [`Key Vault Reader`](https://learn.microsoft.com/azure/key-vault/general/rbac-guide) on the vault. For legacy access policies, grant only `List` for secrets or certificates. For billing, use `Cost Management Reader` at the relevant scope or the read-only billing role your agreement requires. For backup details, use `Backup Reader` on the vault. If Private Link restricts Log Analytics access, query from an existing authorized private network. If you can't retrieve data, verify read permissions at the relevant scope.

Set thresholds according to your environment's SLO, RPO, and maintenance policies. The starting values in each section are operational recommendations. Consult the Azure SLA separately.

## 1. Check VM power state and Heartbeat

Match ARM power state and Heartbeat by resource ID, ignoring case. Check whether running VMs report data.

```bash
arg 'Resources
| where type =~ "microsoft.compute/virtualmachines"
| project id, subscriptionId, resourceGroup, name, power=tostring(properties.extended.instanceView.powerState.code)
| order by id asc'

"$AZ_CMD" monitor log-analytics query --subscription "$WS_SUB" --workspace "$WS_ID" \
  --timespan P1D --analytics-query '
Heartbeat
| where TimeGenerated > ago(1d)
| summarize lastSeen=max(TimeGenerated), lastIngested=max(ingestion_time()), samples=count()
    by resourceId=tolower(_ResourceId), Computer
| extend gapMinutes=round((now()-lastSeen)/1m, 1)
| order by gapMinutes desc' -o json
```

`monitor log-analytics query` requires the `log-analytics` CLI extension. Set `WS_ID` to the workspace `customerId`. To retrieve it, use `"$AZ_CMD" monitor log-analytics workspace show --subscription "$WS_SUB" --ids "$WS_ARM_ID" --query customerId -o tsv`. If Resource Graph shows a blank power state or one that doesn't match observations, verify it with `"$AZ_CMD" vm get-instance-view --subscription "$VM_SUB" --ids "$VM_ID" --query "instanceView.statuses[?starts_with(code, 'PowerState/')].code" -o tsv`. To identify who started or stopped the VM, use `"$AZ_CMD" monitor activity-log list --subscription "$VM_SUB" --resource-id "$VM_ID" --offset 1d -o json`. Look for `start/action`, `powerOff/action`, and `deallocate/action`. Check the success status, time, and `correlationId`.

If a VM expected to be online is `stopped` or `deallocated`, check maintenance windows and Activity Log. Escalate unexpected downtime to the VM owner. Exclude scheduled shutdowns from connectivity incidents. If a running VM should report Heartbeat, investigate gaps over five minutes. Escalate gaps over 15 minutes after allowing for startup and ingestion. List VMs that haven't reported in 24 hours separately. Check the workspace, `Azure Monitor Agent` (AMA), data collection rule (DCR), and ingestion. Verify application availability separately.

## 2. Check Resource Health and Service Health

Run both queries in parallel. Resource Health covers individual resources. Service Health reports Azure incidents and other events affecting subscriptions.

```bash
arg 'HealthResources
| where type =~ "microsoft.resourcehealth/availabilitystatuses"
| project id, subscriptionId, resourceId=tostring(properties.targetResourceId),
    availability=tostring(properties.availabilityState), occurred=todatetime(properties.occurredTime)
| order by id asc'

arg 'ServiceHealthResources
| where type =~ "microsoft.resourcehealth/events"
| where tostring(properties.Status) =~ "Active"
| project id, subscriptionId, trackingId=tostring(properties.TrackingId),
    eventType=tostring(properties.EventType), title=tostring(properties.Title),
    impactStart=properties.ImpactStartTime
| order by id asc'
```

To find VM events from the past 24 hours, query the available health annotations:

```bash
arg 'HealthResources
| where type =~ "microsoft.resourcehealth/resourceannotations"
| extend occurred=todatetime(properties.occurredTime)
| where occurred >= ago(1d)
| project id, subscriptionId, occurred, resourceId=tostring(properties.targetResourceId),
    annotation=tostring(properties.annotationName), context=tostring(properties.context)
| order by id asc'
```

If a resource expected to be online is `Unavailable` or `Degraded`, check health annotations, Activity Log, and application impact. Escalate confirmed, unscheduled impact to the on-call operator. Mark `Unknown`, blank results, and missing expected resources as unverified.

For an `Active` `ServiceIssue`, verify the subscription, service, and region. Report the issue and its `trackingId` if you confirm impact. For maintenance and advisories, check the window and any required actions. New incidents or guest OS issues can occur before either source shows a record.

See [Resource Health queries](https://learn.microsoft.com/azure/service-health/resource-graph-health-samples), [VM health annotations](https://learn.microsoft.com/azure/virtual-machines/resource-graph-availability), and [Service Health queries and coverage](https://learn.microsoft.com/azure/service-health/resource-graph-samples).

## 3. Check alerts and recipients

Query alerts that are still firing and alerts created in the last 24 hours. To identify recipients, also check rules that aren't firing and their action groups.

```bash
arg 'AlertsManagementResources
| extend condition=tostring(properties.essentials.monitorCondition),
    started=todatetime(properties.essentials.startDateTime)
| where condition =~ "Fired" or started >= ago(1d)
| project id, subscriptionId, name, condition, started, severity=tostring(properties.essentials.severity),
    state=tostring(properties.essentials.alertState), rule=tostring(properties.essentials.alertRule),
    target=tostring(properties.essentials.targetResource)
| order by id asc'

arg 'Resources
| where type in~ ("microsoft.insights/metricalerts","microsoft.insights/scheduledqueryrules",
    "microsoft.insights/activitylogalerts","microsoft.alertsmanagement/actionrules",
    "microsoft.alertsmanagement/smartdetectoralertrules","microsoft.alertsmanagement/prometheusrulegroups")
| project id, subscriptionId, name, type, enabled=properties.enabled, scopes=properties.scopes,
    actions=properties.actions
| order by id asc'

"$AZ_CMD" monitor action-group show --subscription "$AG_SUB" --ids "$AG_ID" \
  --query '{enabled:enabled,email:emailReceivers[].emailAddress,role:armRoleReceivers[].roleId,webhooks:webhookReceivers[].name,logicApps:logicAppReceivers[].name,functions:azureFunctionReceivers[].name,runbooks:automationRunbookReceivers[].name}' -o json
```

Prioritize impact and ownership for `Sev0` and `Sev1` alerts still marked `Fired`. `Acknowledged` and `Closed` describe how someone handled the alert. To verify resolution, check whether `monitorCondition` is `Resolved`. If an expected alert is missing, check whether the rule is enabled, its scope and evaluation criteria, and whether alert processing rules suppress or add action groups. The `actions` schema depends on the rule type. If fields are missing, use `"$AZ_CMD" resource show --subscription "$RULE_SUB" --ids "$RULE_ID"` for details.

Find all effective action groups from alert rules or budget notifications. Check direct recipients, role recipients, and forwarding groups or integrations against the approved list. Flag recipients you can't verify for follow-up. Refer mismatches to the owner. Don't send test email or change action groups or budget notifications.

See [Azure Monitor alert queries](https://learn.microsoft.com/azure/azure-monitor/resource-graph-samples) and [alert processing rules](https://learn.microsoft.com/azure/azure-monitor/alerts/alerts-processing-rules).

## 4. Check budgets and cost anomalies

Query budgets and daily actual costs for each approved billing scope. This example uses a subscription. For resource group budgets, add `--resource-group`. Set `COST_FROM` and `COST_TO` to UTC ISO 8601 timestamps covering the last 14 billing days.

```bash
"$AZ_CMD" consumption budget list --subscription "$COST_SUB" -o json

"$AZ_CMD" rest --subscription "$COST_SUB" --method post \
  --uri "https://management.azure.com/subscriptions/$COST_SUB/providers/Microsoft.CostManagement/query?api-version=2025-03-01" \
  --headers Content-Type=application/json --body "$(cat <<EOF
{
  "type": "ActualCost",
  "timeframe": "Custom",
  "timePeriod": {"from": "$COST_FROM", "to": "$COST_TO"},
  "dataset": {
    "granularity": "Daily",
    "aggregation": {"cost": {"name": "PreTaxCost", "function": "Sum"}}
  }
}
EOF
)" -o json
```

The [`Cost Management Query` API](https://learn.microsoft.com/rest/api/cost-management/query/usage) uses `POST` to send read-only query criteria. Follow `nextLink` when present. Use the returned column names to read dates, costs, and currencies. Compare results separately by currency, budget period, and cost type (`ActualCost` or `AmortizedCost`).

Flag actual spending at 80% of the current budget for follow-up. Prioritize actual spending or an available end-of-period forecast at 100%. If the last complete billing day is at least 30% above the median of the previous seven complete days and exceeds your minimum currency difference, investigate by service, resource group, or resource ID. If the baseline is zero, use only the currency difference. Rule out billing delays, unposted charges for the current day, one-time purchases, and known changes. If budget or cost data is missing, record the gap and ask the owner to verify costs or notification settings.

## 5. Check certificate and Key Vault secret expiration

Inventory the vaults, then query expiration metadata for each vault in parallel. Include App Service managed certificates if your environment uses them.

```bash
arg 'Resources
| where type in~ ("microsoft.keyvault/vaults","microsoft.web/certificates")
| project id, subscriptionId, type, name, expires=properties.expirationDate
| order by id asc'

"$AZ_CMD" keyvault secret list --subscription "$KV_SUB" --vault-name "$VAULT" \
  --query '[].{id:id,enabled:attributes.enabled,expires:attributes.expires}' -o json
"$AZ_CMD" keyvault certificate list --subscription "$KV_SUB" --vault-name "$VAULT" \
  --query '[].{id:id,enabled:attributes.enabled,expires:attributes.expires}' -o json
```

Ask the owner to prioritize renewal for items in use that have expired or expire within seven days. Flag items that expire in 8 to 30 days for follow-up. List items without an expiration date separately. `list` retrieves metadata only. If an app uses a fixed version, run `keyvault secret list-versions` or `keyvault certificate list-versions` with `--subscription` to check that version's `enabled` setting and expiration date. After renewal, verify that the service uses the new version.

Check data-plane access separately from management-plane access to the vault. For `403 ForbiddenByRbac`, check data-plane roles. For TLS or private endpoint connection errors, check the network path before drawing an RBAC conclusion. Mark expiration dates `Unverified` in either case. Don't read secret values, download certificates, or change permissions or networking.

## 6. Check backup failures

```bash
arg 'RecoveryServicesResources
| where type in~ ("microsoft.recoveryservices/vaults/backupjobs","microsoft.dataprotection/backupvaults/backupjobs")
| extend started=todatetime(properties.startTime),
    operation=coalesce(tostring(properties.operationCategory), tostring(properties.operation))
| where started >= ago(1d) and operation in~ ("Backup","ScheduledBackup","AdhocBackup")
| project id, subscriptionId, operation, started, status=tostring(properties.status),
    source=coalesce(tostring(properties.dataSourceId), tostring(properties.entityFriendlyName), tostring(properties.dataSourceName))
| order by id asc'
```

For `Failed` or canceled jobs, check job errors and the latest available recovery point. Flag `CompletedWithWarnings` and jobs taking longer than expected for follow-up. Escalate to the backup owner if the RPO has passed, an expected job is missing, or no recovery point is available. Use the schedule to find the last successful job and recovery point even if no failures occurred in the past 24 hours. Use a wider query window for jobs that don't run daily.

[Resource Graph backup queries](https://learn.microsoft.com/azure/backup/query-backups-using-azure-resource-graph) cover jobs from the past 14 days. For older data, check existing Azure Monitor Logs.

## 7. Check regional quotas

```bash
"$AZ_CMD" vm list-usage --subscription "$QUOTA_SUB" --location "$REGION" -o table
"$AZ_CMD" network list-usages --subscription "$QUOTA_SUB" --location "$REGION" -o table
```

Check the limits you use, such as total regional vCPUs, vCPUs for the target VM family, and public IP addresses. Flag usage at 80% for follow-up. At 90%, or if quota can't support scheduled scaling, ask the usage owner to prioritize checking the SKU, regional capacity, and quota. If `limit=0` or the query doesn't return an item, verify support, availability, and query scope. Skip the utilization calculation for those cases. Don't submit quota requests during this check.

## 8. Check the firewall and proxy

Confirm the workspace and firewall from your profile. See [Configure your environment](../../README.md#configure-your-environment). If `azops` is available, run `azops fw-deny --subscription "$FW_SUB" --since 24h --json`. Review the destinations, sources, and rules with the most denials in `result`. Check `issues` for data gaps. If azops isn't available, use the [Azure CLI steps](../azops/SKILL.md#use-azure-cli-without-azops).

```bash
"$AZ_CMD" monitor metrics list --subscription "$FW_SUB" --resource "$FW_ID" \
  --metrics FirewallHealth --aggregation Average --interval 1m --offset 1h \
  --filter "Status eq '*' and Reason eq '*'" -o json
"$AZ_CMD" monitor metrics list --subscription "$FW_SUB" --resource "$FW_ID" \
  --metrics SNATPortUtilization --aggregation Maximum --interval 1m --offset 1h -o json
```

To verify expected traffic over a known path in the last hour, compare the proxy VM's `PowerState` and Heartbeat. Then use the Log Analytics command from section 1 with the firewall diagnostics workspace and the following KQL.

```kusto
AZFWApplicationRule
| where TimeGenerated > ago(1h) and _ResourceId =~ "<firewall-resource-id>"
| where SourceIp == "<expected-egress-ip>" and Fqdn =~ "<expected-fqdn>"
| summarize hits=count(), lastSeen=max(TimeGenerated) by Action, Rule
```

Check `Reason`, Service Health, and diagnostic logs if the firewall reports `Degraded` or `Unhealthy` for five consecutive minutes, SNAT stays at or above 80%, or a working path starts to see denials. Interpret blank values, `0`, expected denials, and no traffic separately. The [Azure Firewall metrics reference](https://learn.microsoft.com/azure/firewall/monitor-firewall-reference) treats SNAT utilization above 95% as exhaustion.

Verify proxy service health independently of firewall `Allow` events and proxy VM uptime. Use existing monitoring and logs to check status and traffic. Compare current rules with the approved baseline. Refer proxy issues or unexpected rule differences to the network owner. If there's no proxy, mark the check `Not applicable`. If evidence is missing, mark it `Unverified`. Don't generate test traffic, start a capture, change rules, or restart services during this check.

## 9. Check policy noncompliance

```bash
arg 'PolicyResources
| where type =~ "microsoft.policyinsights/policystates"
| where tostring(properties.complianceState) =~ "NonCompliant"
| project id, subscriptionId, resourceId=tostring(properties.resourceId),
    assignmentId=tostring(properties.policyAssignmentId),
    definitionRef=tostring(properties.policyDefinitionReferenceId),
    state=tostring(properties.complianceState), evaluated=todatetime(properties.timestamp)
| order by id asc'
```

For new noncompliance, check the assignment scope, reason, and applicable exceptions. Prioritize issues that affect security or required protections. Mark the result as pending an update if data is older than your evaluation interval or a new deployment hasn't been evaluated. You can use 24 hours as an initial reminder. Remove the `NonCompliant` filter to distinguish `Exempt`, unevaluated, and compliant resources for the assignment. Refer remediation or formal exemptions to the owner. Don't trigger scans or remediation during this check.

## 10. Find unattached disks and unassociated public IP addresses

```bash
arg 'Resources
| where (type =~ "microsoft.compute/disks"
    and tostring(properties.diskState) =~ "Unattached" and isempty(tostring(managedBy)))
  or (type =~ "microsoft.network/publicipaddresses"
    and isempty(tostring(properties.ipConfiguration.id))
    and isempty(tostring(properties.natGateway.id))
    and isempty(tostring(properties.linkedPublicIPAddress.id))
    and isempty(tostring(properties.servicePublicIPAddress.id)))
| project id, subscriptionId, resourceGroup, location, type, name
| order by id asc'
```

Resource Graph lists candidates. Check `managedByExtended` in ARM because `Resources` doesn't expose it as a top-level filter. Run `"$AZ_CMD" disk show --subscription "$DISK_SUB" --ids "$DISK_ID"` to check `diskState`, `managedBy`, `managedByExtended`, and `lastOwnershipUpdateTime`. Run `"$AZ_CMD" network public-ip show --subscription "$PIP_SUB" --ids "$PIP_ID"` to check the latest public IP association. Compare existing inventory records to determine how long the resource has been idle.

If a resource has been unattached or unassociated for seven consecutive days with no approved reason to retain it, ask the owner to estimate the cost and check whether it's needed for standby or a planned deployment. Don't delete resources during this check. See [how to interpret disk ownership timestamps](https://learn.microsoft.com/azure/virtual-machines/linux/find-unattached-disks).

## Run the full daily health check

1. Confirm the time in Taiwan time, the query scope, which VMs should be online, and which resources need protection. Review maintenance and exception records. Verify expectations before flagging resources outside those lists.
2. Check VM power, Heartbeat, Resource Health, Service Health, alerts, the firewall checks in section 8, and existing proxy data in parallel. Identify active service impact first. Separate missing evidence from scheduled maintenance.
3. Check backups, expiration dates, budgets and actual costs, quotas, policy, and idle resources in parallel. Run a cross-subscription Resource Graph inventory first. Follow up on specific vaults, regions, or resources as needed.
4. Group evidence by resource and time window. Report `Needs priority attention`, `Needs follow-up`, `Unverified`, `Healthy`, and `Not applicable` in that order. For each item, record the time, scope, observation and threshold, evidence label and query, recommendation, and owner. Use the same scope, time window, and thresholds when tracking across days.

### Hand off findings

If all checks are healthy, keep the daily summary. Send new or recurring issues, RPO, cost, or expiration risks, evidence gaps that affect findings, and approved long-term exceptions to the appropriate owners. Keep the query, minimum necessary results, time window, evidence label, and evidence location. Omit secret values, tokens, certificate contents, full recipient lists, and raw traffic. Use `Inferred` or `Unverified` for findings you haven't confirmed.

### Look up details in Microsoft Learn

Use Microsoft Learn to look up tables, API versions, and error codes. If you have `mslearn` installed, use the CLI examples. Keep identifiers, secret values, and raw environment output out of searches.

| Learn MCP | CLI |
| --- | --- |
| `microsoft_docs_search` | `mslearn search "Azure Resource Graph HealthResources"` |
| `microsoft_code_sample_search` | `mslearn code-search "Azure CLI graph query" --language azurecli` |
| `microsoft_docs_fetch` | `mslearn fetch "https://learn.microsoft.com/azure/service-health/resource-graph-health-samples"` |
