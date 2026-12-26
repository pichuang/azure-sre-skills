---
name: azops
description: Run read-only queries for Azure sign-in identity, Resource Graph resources, Log Analytics, VM status, firewall denials (fw-deny), and resource changes (changes). Use to verify subscriptions, run KQL, investigate Firewall Deny or Activity Log events, or run ad hoc inventory queries. For whether one source and destination pair was blocked, use az-conn. For the state of one resource, use az-check. Use Azure CLI when azops isn't available.
---

# Query Azure resources and VMs with azops

Confirm the tenant, subscription, resource, and event time. Keep environment values in your own profile. See [Configure your environment](../../README.md#configure-your-environment). If values or permissions are missing, report the affected query scope. Keep the shared Azure CLI default subscription unchanged.

## Use azops

By default, `azops` uses your Azure CLI sign-in. Use `--subscription` to select the sign-in context and `--sub` or `--subs` to select the query scope. `arg` without `--subs` queries only the sign-in subscription; pass `--subs all` to query every subscription you can read. `fw-deny` requires an [azops JSON profile](../../profiles/azops.example.json). `changes` runs without one.

| Query | Command |
| --- | --- |
| Sign-in identity | `azops whoami --subscription '<subscription-id>' --json` |
| Resource inventory | `azops arg 'Resources' --subscription '<subscription-id>' --subs '<subscription-id>' --json` |
| Log Analytics | `azops kql @query.kql --subscription '<subscription-id>' --workspace '<workspace-customer-id>' --since 2h --json` |
| VM status | `azops vm-status '<vm-name>' --rg '<resource-group>' --sub '<subscription-id>' --json` |
| Firewall denials | `azops fw-deny --subscription '<subscription-id>' --since 2h --top 5 --json` |
| Resource changes | `azops changes '<resource-id>' --subscription '<subscription-id>' --days 7 --json` |

Review `result` first, then check `issues` and `evidence`. Report zero records, insufficient permissions, and query failures separately. For `arg`, report the `scope` it queried. For `changes`, report `result.status`: `NotFound`, `PermissionDenied`, and `Unknown` don't mean that nothing changed. For `fw-deny`, narrow with `--fqdn <name>`, or `--dst <ip>` and `--port <n>`. When no record matches, report the rules that were read and `notChecked`, and don't say the traffic was allowed. For network issues, use [azure-net-debug](../azure-net-debug/SKILL.md) to check existing settings and logs. Don't run anything on a VM as part of this skill.

Pass `--subscription` with every azops command. `azops arg` without `--subs` queries only the subscription in `--subscription`, so an empty result can mean the resource is in another subscription. Pass `--subs all` to query every subscription you can read.

## Use Azure CLI without azops

Run only the steps that address the issue. The examples use Bash. Set the variables to confirmed values before you run the commands. The examples assume the resource and workspace share a subscription. If they differ, pass the subscription ID for each command.

1. Confirm the Azure CLI identity and subscription:

   ```bash
   SUB='<subscription-id>'
   az account show --subscription "$SUB" \
     --query '{subscription:id,tenant:tenantId,identityType:user.type}' -o json
   ```

2. Find resources with Resource Graph. This step requires the `resource-graph` extension. If the response includes `skip_token`, use `--skip-token` to get the next page.

   ```bash
   az graph query --subscription "$SUB" --subscriptions "$SUB" --first 100 -o json \
     -q 'Resources | project id, name, type, resourceGroup | order by id asc'
   ```

3. Get the workspace `customerId`, then query Log Analytics. The Azure Firewall denial example uses resource-specific tables. For IP rules or IDPS, query the corresponding table using the [Firewall KQL templates](../azure-net-debug/references/kql.md#firewall).

   ```bash
   WORKSPACE=$(az monitor log-analytics workspace show --subscription "$SUB" \
     --resource-group '<workspace-resource-group>' --workspace-name '<workspace-name>' \
     --query customerId -o tsv)
   az monitor log-analytics query --subscription "$SUB" --workspace "$WORKSPACE" \
     --timespan PT2H --analytics-query 'Heartbeat | summarize lastSeen=max(TimeGenerated) by Computer'
   az monitor log-analytics query --subscription "$SUB" --workspace "$WORKSPACE" \
     --timespan PT2H --analytics-query '
   AZFWApplicationRule
   | where _ResourceId =~ "<firewall-resource-id>" and Action =~ "Deny"
   | summarize hits=count() by Fqdn, SourceIp, Rule
   | top 5 by hits desc'
   ```

4. Use Activity Log to identify who performed the operation. Then use Resource Graph to find property changes:

   ```bash
   RID='<resource-id>'
   az monitor activity-log list --subscription "$SUB" --resource-id "$RID" --offset 7d -o json
   az graph query --subscription "$SUB" --subscriptions "$SUB" -o json -q "
   resourcechanges
   | where tostring(properties.targetResourceId) =~ '$RID'
   | where todatetime(properties.changeAttributes.timestamp) > ago(7d)
   | project changedAt=todatetime(properties.changeAttributes.timestamp), properties
   | order by changedAt desc"
   ```

5. Check VM power, NICs, effective routes, and effective NSGs. Replace `<nic-resource-id>` with the affected NIC ID. If you can't retrieve effective settings, record the VM state and any missing permissions.

   ```bash
   VM='<vm-resource-id>'
   NIC='<nic-resource-id>'
   az vm get-instance-view --subscription "$SUB" --ids "$VM" \
     --query "instanceView.statuses[?starts_with(code, 'PowerState/')].displayStatus" -o tsv
   az vm show --subscription "$SUB" --ids "$VM" --query 'networkProfile.networkInterfaces[].id' -o tsv
   az network nic show-effective-route-table --subscription "$SUB" --ids "$NIC" -o json
   az network nic list-effective-nsg --subscription "$SUB" --ids "$NIC" -o json
   ```

   Control-plane queries can't verify the guest's DNS, proxy, or TLS. If you need more evidence, follow [azure-net-debug](../azure-net-debug/SKILL.md) in an existing approved session. Keep remote execution resources unchanged.
