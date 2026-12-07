# KQL templates for Azure network troubleshooting

Run each query separately. Set the UTC time window to a few minutes around the failure. Replace the example IP addresses, hosts, and ports with values for the network segment you're checking. If you query multiple firewalls or flow logs, filter by `_ResourceId` or `TargetResourceId`. Compare source ports in the raw output. Report times in Taiwan time (UTC+8) and omit URLs containing credentials or tokens.

```bash
"$AZ" monitor log-analytics query --subscription "$LOG_SUB" \
  --workspace "$WORKSPACE_CUSTOMER_ID" --analytics-query "$(cat "$KQL_FILE")" -o json
```

Set `WORKSPACE_CUSTOMER_ID` to the workspace GUID. Firewall logs and Traffic Analytics might use separate workspaces. Check your profile for the workspace that matches the query. For `NspValidationFailedError`, check private network connectivity and workspace access settings. For `InvalidAuthenticationTokenTenant`, verify the query identity and workspace tenant. Report missing tables, denied access, and successful queries with zero results separately.

## Firewall

### Application rule: Source, FQDN, and matched rule

```kusto
let started = datetime(2026-01-01T02:00:00Z);
let ended = datetime(2026-01-01T02:10:00Z);
let src = '<source-ip>';
let fqdn = 'example.com';
AZFWApplicationRule
| where TimeGenerated between (started .. ended)
| where SourceIp == src and Fqdn =~ fqdn and DestinationPort == 443
| project TimeGenerated, _ResourceId, SourceIp, SourcePort, Fqdn, DestinationPort,
    Protocol, Action, ActionReason, Policy, RuleCollectionGroup, RuleCollection, Rule,
    IsTlsInspected
| order by TimeGenerated asc
```

For HTTPS URL paths, check `IsTlsInspected` before adding `TargetUrl`. Redact query strings and other sensitive data from the results. If you don't know the format of `Fqdn`, keep the time, source, and port filters. Review a small sample before matching the FQDN exactly. See the [table reference](https://learn.microsoft.com/azure/azure-monitor/reference/tables/azfwapplicationrule).

### Network rule: Source, destination IP, and port

```kusto
let started = datetime(2026-01-01T02:00:00Z);
let ended = datetime(2026-01-01T02:10:00Z);
let src = '<source-ip>';
let dst = '<destination-ip>';
AZFWNetworkRule
| where TimeGenerated between (started .. ended)
| where SourceIp == src and DestinationIp == dst and DestinationPort == 443
| project TimeGenerated, _ResourceId, SourceIp, SourcePort, DestinationIp, DestinationPort,
    Protocol, Action, ActionReason, Policy, RuleCollectionGroup, RuleCollection, Rule
| order by TimeGenerated asc
```

### IDPS: Signature and action

```kusto
let started = datetime(2026-01-01T02:00:00Z);
let ended = datetime(2026-01-01T02:10:00Z);
let src = '<source-ip>';
let dst = '<destination-ip>';
AZFWIdpsSignature
| where TimeGenerated between (started .. ended)
| where SourceIp == src and DestinationIp == dst and DestinationPort == 443
| project TimeGenerated, _ResourceId, SourceIp, SourcePort, DestinationIp, DestinationPort,
    Protocol, Action, SignatureId, Severity, Description
| order by TimeGenerated asc
```

Report `Drop` and `Alert` separately. Correlate network or application `Allow` events by firewall, time, and five-tuple. If the source port is missing or NAT changes the tuple, treat time alone as insufficient evidence that the records describe the same connection. See the [Azure Firewall monitoring reference](https://learn.microsoft.com/azure/firewall/monitor-firewall-reference) and [IDPS rule processing](https://learn.microsoft.com/azure/firewall/rule-processing#idps).

## VNet flow logs

Use this query for VNet flow logs with Traffic Analytics enabled. Match records by the flow interval. `TimeGenerated` records ingestion time.

```kusto
let started = datetime(2026-01-01T02:00:00Z);
let ended = datetime(2026-01-01T02:10:00Z);
let src = '<source-ip>';
let dst = '<destination-ip>';
NTANetAnalytics
| where SubType == 'Flowlog'
| where FlowIntervalStartTime <= ended and FlowIntervalEndTime >= started
| where SrcIp == src and DestIp == dst and DestPort == 443 and L4Protocol == 'T'
| project FlowStartTime, FlowEndTime, FlowIntervalStartTime, FlowIntervalEndTime, TargetResourceId,
    SrcIp, DestIp, DestPort, L4Protocol, FlowDirection, FlowStatus, AclGroup, AclRule,
    AllowedInFlows, AllowedOutFlows, DeniedInFlows, DeniedOutFlows
| order by FlowIntervalStartTime asc
```

Public traffic can record IP addresses in `SrcPublicIps` or `DestPublicIps`. This template matches addresses in `SrcIp` and `DestIp`. For legacy NSG flow logs, query the existing storage blob or adapt the query to the legacy `AzureNetworkAnalytics_CL` schema. See the [Traffic Analytics schema and aggregation](https://learn.microsoft.com/azure/network-watcher/traffic-analytics-schema).
