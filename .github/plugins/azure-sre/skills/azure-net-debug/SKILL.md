---
name: azure-net-debug
description: Troubleshoot Azure connectivity with read-only checks of source identity, DNS, effective routes, NSGs, Azure Firewall, proxies, and the destination. Use for unreachable IPs, TLS handshake failures, ERR_CONNECTION_RESET, private endpoints resolving to public IPs, WinHTTP/PAC proxy failures, HTTP 470, AZFWApplicationRule, IDPS, unexpected NSG or UDR behavior, and VPN or vWAN hub connectivity issues. For a quick answer on whether one source and destination IP pair was blocked, use az-conn first.
---

# Troubleshoot Azure network connectivity

Start with one failed connection. Confirm the source and destination, then follow the evidence through DNS, routes, NSGs, Azure Firewall, the proxy, or the destination. If the connection uses a proxy, check the source IP, next hop, and port for each leg: client to proxy and proxy to destination.

Read existing settings and logs. Use authorized read-only probes when needed. Don't run VM Run Command or `az account set`. Don't add diagnostic settings, flow logs, VM extensions, or scheduled tasks. Leave DNS, NSGs, UDRs, firewalls, proxies, and VPNs unchanged. Mark the layer as unverified if you lack permissions, logs, or probe prerequisites.

## Before you begin

- Pass `--subscription` with each Azure CLI command. Run `AZ=az` and set the variables each command uses. Set `SUB` to the source VM's subscription. Set `HUB_SUB`, `DNS_SUB`, and similar variables to the subscriptions of the corresponding resources.
- Keep environment values in your own profile. See [Configure your environment](../../README.md#configure-your-environment).
- Check Resource Health for supported source and destination resources when you need platform health information. You can check DNS, NIC settings, and existing logs in parallel. After you identify the actual peer IP address, correlate the routes with the logs for that connection.

If you don't know a resource's subscription, use one Resource Graph query to inventory the resources you can access. Then retrieve the effective settings for the resources you find. Set `GRAPH_SUB` to the subscription for the query identity. Set `SUB_A` and `SUB_B` to the subscriptions you want to search.

```bash
"$AZ" graph query --subscription "$GRAPH_SUB" --subscriptions "$SUB_A" "$SUB_B" \
  -q "Resources | where type in~ ('microsoft.compute/virtualmachines', 'microsoft.network/virtualhubs', 'microsoft.network/azurefirewalls') | project id, name, type, subscriptionId, resourceGroup, location | order by id asc" \
  --first 1000 -o json
```

If the response includes `skip_token`, run the same query with `--skip-token` to get the next page. The results cover only subscriptions the query identity can read.

## 1. Identify the connection path

If the question is whether one source and destination IP pair was blocked, start with [az-conn](../az-conn/SKILL.md). It reads firewall logs, Traffic Analytics, effective NSG rules, and effective routes in one command. Use the following checks for the layers it doesn't cover.

Record Taiwan time (UTC+8), device, app or service, execution identity, source NIC and IP address, destination FQDN or IP address, destination port, protocol, and exact error. Identify whether the app uses WinHTTP, a user PAC or system proxy, an app-specific proxy, or a direct connection. Record any VPN or security agent in the path.

```powershell
whoami
Get-NetIPConfiguration
netsh winhttp show proxy
Get-ItemProperty 'HKCU:\Software\Microsoft\Windows\CurrentVersion\Internet Settings' |
  Select-Object ProxyEnable, ProxyServer, AutoConfigURL, ProxyOverride
```

Run the commands in an existing approved session. If you can view only an administrator's settings, mark the affected account's or SYSTEM's proxy settings as unverified.

```bash
"$AZ" vm show --subscription "$SUB" --ids "$VM_ID" \
  --query 'networkProfile.networkInterfaces[].id' -o tsv
"$AZ" vm get-instance-view --subscription "$SUB" --ids "$VM_ID" \
  --query "instanceView.statuses[?starts_with(code, 'PowerState/')].displayStatus" -o tsv
"$AZ" rest --subscription "$HEALTH_SUB" --method get \
  --url "$HEALTH_RESOURCE_ID/providers/Microsoft.ResourceHealth/availabilityStatuses/current?api-version=2025-05-01" \
  --query 'properties.availabilityState' -o tsv
```

Set `HEALTH_SUB` and `HEALTH_RESOURCE_ID` to the subscription and ID of the resource whose health you're checking. Mark health as unverified if the query returns `Unknown` or you can't retrieve a result. Report the VM's `PowerState` separately.

`netsh winhttp show proxy` shows static WinHTTP settings. To check advanced settings, also run `netsh winhttp show advproxy` if your Windows version supports it. HKCU shows settings for the account that runs the command. A PAC file can return different proxies or `DIRECT` depending on the URL. Verify the path from the affected app's connection or logs. Omit proxy certificates, credentials, and URLs that contain tokens.


## 2. Check the DNS resolver in use

Run the query from the affected source with its default resolver. Use `-Server` only to compare results. If the proxy resolves the destination domain, check the resolver the proxy uses.

```powershell
Get-DnsClientServerAddress
Resolve-DnsName -Name '<FQDN>' -Type A -DnsOnly
Resolve-DnsName -Name '<FQDN>' -Type AAAA -DnsOnly
Resolve-DnsName -Name '<FQDN>' -Type A -Server '<comparison-dns-ip>' -DnsOnly
```

If a private endpoint resolves to a public IP address, compare its NIC IP address, target subresource, CNAME chain, private DNS zone A record, and virtual network link. Set `PE_SUB` to the endpoint subscription and `DNS_SUB` to the zone subscription.

```bash
"$AZ" network private-endpoint show --subscription "$PE_SUB" --ids "$PE_ID" -o json
"$AZ" network nic show --subscription "$PE_SUB" --ids "$PE_NIC_ID" \
  --query 'ipConfigurations[].privateIPAddress' -o tsv
"$AZ" network private-endpoint dns-zone-group list --subscription "$PE_SUB" \
  -g "$PE_RG" --endpoint-name "$PE_NAME" -o json
"$AZ" network private-dns record-set a show --subscription "$DNS_SUB" \
  -g "$DNS_RG" -z "$ZONE" -n "$RECORD" -o json
"$AZ" network private-dns link vnet list --subscription "$DNS_SUB" \
  -g "$DNS_RG" -z "$ZONE" -o json
```

Follow the `privatelink` CNAME to the final A or AAAA record. Check whether it contains a private IP address. If it contains a public IP address, check the actual resolver's conditional forwarding and the zone link. For `NXDOMAIN`, check for a missing zone record. For a timeout, check whether the source can reach the resolver. Browser DNS over HTTPS (DoH), caching, or proxy-side resolution can produce different results from `Resolve-DnsName`. See [Private endpoint DNS integration](https://learn.microsoft.com/azure/private-link/private-endpoint-dns-integration).

## 3. Check effective routes, the vWAN hub, or the VPN

Check routes using the actual peer IP of the failed connection. Set `SRC_IP`, `NIC_ID`, `VM_ID`, `DEST_IP`, and `PORT` for that leg. Check the return path if you have access to the destination. Use IPv4 with `show-next-hop` and `test-ip-flow`. For IPv6, check the effective prefix for the address and the guest routes.

```bash
"$AZ" network nic show-effective-route-table --subscription "$SUB" --ids "$NIC_ID" -o json
"$AZ" network watcher show-next-hop --subscription "$SUB" --vm "$VM_ID" \
  --nic "$NIC_ID" --source-ip "$SRC_IP" --dest-ip "$DEST_IP" -o json
```

If the path crosses a vWAN hub, set `HUB_ROUTE_ID` to the associated route table and `HUB_VNET_CONN_ID` to the spoke connection. To compare a different source, set `--resource-type` to `HubVirtualNetworkConnection`, `VpnConnection`, or `P2SConnection` and pass its resource ID with `--resource-id`. These commands require the `virtual-wan` CLI extension to be available locally.

```bash
"$AZ" network vhub get-effective-routes --subscription "$HUB_SUB" --ids "$HUB_ID" \
  --resource-type RouteTable --resource-id "$HUB_ROUTE_ID" -o json
"$AZ" network vhub connection show --subscription "$HUB_SUB" --ids "$HUB_VNET_CONN_ID" \
  --query '{routing:routingConfiguration,defaultRoute:enableInternetSecurity}' -o json
"$AZ" network vhub routing-intent list --subscription "$HUB_SUB" \
  -g "$HUB_RG" --vhub "$HUB_NAME" -o json
"$AZ" network vpn-gateway connection show --subscription "$HUB_SUB" \
  --ids "$VPN_CONN_ID" -o json
```

For a traditional VNet site-to-site VPN, use `"$AZ" network vpn-connection show --subscription "$VPN_SUB" --ids "$VPN_CONN_ID" -o json`. If the VPN uses BGP, also run `"$AZ" network vnet-gateway list-learned-routes --subscription "$VPN_SUB" --ids "$GATEWAY_ID" -o json`. For point-to-site or on-premises sources, check which route the client uses. Run `Find-NetRoute -RemoteIPAddress '<destination-ip>'` on Windows or `route -n get '<destination-ip>'` on macOS.

Check the NIC's `Active` routes. Azure usually selects the longest prefix match. For identical prefixes, it prioritizes UDR, BGP, then system routes. For exceptions such as private endpoints, verify the path with effective routes and `show-next-hop`. The NIC's `VirtualNetworkGateway` might only identify the hub. In vWAN, check the route table associated with the inbound connection, propagation of the peer prefix, routing intent, next hop, and return prefix. For example, verify that the spoke receives the hub's default route. When the VPN reports `Connected`, still check BGP or static prefixes in both directions, overlapping networks, and the return route. See [virtual network routing](https://learn.microsoft.com/azure/virtual-network/virtual-networks-udr-overview) and [virtual hub effective routes](https://learn.microsoft.com/azure/virtual-wan/effective-routes-virtual-hub).

## 4. Check effective NSGs and existing flow logs

```bash
"$AZ" network nic list-effective-nsg --subscription "$SUB" --ids "$NIC_ID" -o json
"$AZ" network watcher test-ip-flow --subscription "$SUB" --vm "$VM_ID" \
  --nic "$NIC_ID" --direction Outbound --protocol TCP \
  --local "$SRC_IP:*" --remote "$DEST_IP:$PORT" -o json
"$AZ" network watcher flow-log list --subscription "$SUB" --location "$REGION" \
  --query '[].{target:targetResourceId,enabled:enabled,analytics:flowAnalyticsConfiguration}' -o json
```

Check outbound and inbound traffic separately. Both the NIC and subnet NSGs must allow the flow. Within each NSG, Azure evaluates lower priority numbers first. Use the flow's protocol, TCP or UDP, with `test-ip-flow`. To verify inbound access, use the destination VM and NIC with `Inbound`. Pass the destination VM IP and service port in `--local` and the source IP and port in `--remote`. Use `*` if you don't know the source port. `access` and `ruleName` simulate the current rules. Check connection or packet records to verify the handshake.

Query existing flow logs for the direction, time, IP address, and port. See the [KQL template](references/kql.md#vnet-flow-logs). Traffic Analytics aggregates records and can lag. Use raw flow logs for individual tuples. Read only existing VNet or legacy NSG flow logs. If logging is off, the workspace doesn't receive the data, or ingestion is pending, report the evidence as unavailable. Leave logging settings unchanged.

## 5. Identify the Azure Firewall rule

If you've configured [azops](../azops/SKILL.md), run `azops fw-deny --subscription "$FW_SUB" --since 2h --json` to check denials. Verify the workspace and firewall in your profile, then review the destinations, sources, and matched rules in `result`. If azops isn't available, use the KQL templates.

To check individual records, use the [Firewall KQL templates](references/kql.md#firewall) with the source IP as seen by the firewall, the destination FQDN or IP address, the destination port, and the same UTC window. In `AZFWApplicationRule`, check the FQDN and `Policy`, `RuleCollectionGroup`, `RuleCollection`, `Rule`, and `ActionReason`. Check IP addresses and ports in `AZFWNetworkRule`. In `AZFWIdpsSignature`, match the tuple, `SignatureId`, and `Action`. To verify the rule definition, read the rule collection group named in the logs:

```bash
"$AZ" network firewall policy rule-collection-group show --subscription "$FW_SUB" \
  --ids "$RCG_ID" -o json
```

A `Deny` with a rule name identifies a matched rule. A blank `Rule` with `ActionReason` set to `Default Action` identifies a default deny. Firewall Policy evaluates DNAT, then network rules, then application rules. Within each type, it evaluates the parent policy first and then uses collection priority. For an application or network `Allow`, check the IDPS action on the same connection. `Drop` means IDPS blocked the traffic. For HTTPS with `IsTlsInspected=False`, the firewall can't see the URL path. A blank `TargetUrl` gives no evidence about a specific path. See [rule processing order](https://learn.microsoft.com/azure/firewall/rule-processing) and the [`AZFWApplicationRule` fields](https://learn.microsoft.com/azure/azure-monitor/reference/tables/azfwapplicationrule).

For outbound traffic through a separate proxy, use the proxy's egress IP address after any NAT. To match a record to a probe, check the time and the proxy connection's source port. Hits near that time with the same source IP and FQDN can provide supporting evidence. If you find zero records, verify the firewall resource, workspace, diagnostic categories, time window, ingestion delay, and source IP. Then check whether the traffic reached that firewall.

## 6. Check the TLS-inspecting proxy

Check the proxy listener from the client. Compare the app error with the proxy session. The example sends a HEAD request through the specified proxy without credentials. Verify the app's PAC path separately. Confirm that the destination allows the probe. Skip this probe if `NO_PROXY` would send the request directly.

```powershell
$proxyHost = '<proxy-hostname>'
$proxyPort = 8080
Test-NetConnection -ComputerName $proxyHost -Port $proxyPort
curl.exe -q --proxy "http://${proxyHost}:$proxyPort" --head --verbose --max-time 15 'https://<FQDN>/'
```

Confirm from the output that the client connected to the proxy. In the existing session, check the time, `CONNECT` target, status code, upstream error, matched rule, and TLS issuer. Leave capture, shared filters, and sessions unchanged. Include the time, client IP, FQDN, port, and error in the handoff.

`407` indicates proxy authentication. `CONNECT 200` means the proxy accepted the tunnel request. If TLS resets afterward, check upstream firewall, proxy, and destination logs. For `403`, correlate the session with upstream logs to identify whether a proxy rule or the destination returned it. For `HTTP 470`, use firewall logs from the same time window to verify the source.

## 7. Check the destination

Network Watcher `test-connectivity` in TCP mode probes a direct connection. The probe doesn't reproduce the app's PAC, proxy, TLS, or sign-in identity. Use an existing Network Watcher only after you verify that the test won't install or update VM extensions. Otherwise, use `Test-NetConnection` if it's already available on the source VM. If the path uses a proxy, test from the endpoint of the relevant leg and keep proxy settings unchanged. See [Connection troubleshoot prerequisites](https://learn.microsoft.com/azure/network-watcher/connection-troubleshoot-manage#prerequisites).

```bash
"$AZ" network watcher test-connectivity --subscription "$SUB" \
  --source-resource "$VM_ID" --dest-address "$DEST_IP" --dest-port "$PORT" \
  --protocol Tcp -o json
```

```powershell
Test-NetConnection -ComputerName '<actual-peer-ip>' -Port 443 -InformationLevel Detailed
Get-NetTCPConnection -State Listen -LocalPort 443
```

Replace `443` with the actual port. Run the second command on the destination VM if you have access. For a managed service, review the existing listener, backend health, app logs, private endpoint approval, and public access settings.

After TCP connects, use the original FQDN to preserve Host and SNI. Check the TLS certificate chain, expiration date, name, trust store, and HTTP status. Keep certificate validation enabled.

If TCP connects and the app still fails, use TLS or app evidence to distinguish mTLS, certificate pinning, authentication, WAF, and service errors. Use `curl.exe -q --head --verbose --max-time 15 'https://<FQDN>/'` for comparison only after you confirm it will use the approved direct path. For a proxied path, use the proxy probe in the previous section.

## Report and hand off findings

Label each finding `Observed`, `Documented`, or `Inferred`. For observations, include the time, source or identity, command, result, and evidence location. For documented behavior, cite the source and note that you haven't verified it for this flow. For inferences, state the basis and what evidence is missing. Report in Taiwan time (UTC+8) and keep KQL in UTC. Identify the first layer where the evidence shows a failure. If you have records for only one layer, mark the other layers as unverified.

Scope `Reader` to the target resource or resource group. If you need extra diagnostic permissions, add only the required actions to a custom role:

| Resource | Additional permissions and scope |
| --- | --- |
| NIC or hub | Grant `Microsoft.Network/networkInterfaces/effectiveRouteTable/action`, `Microsoft.Network/networkInterfaces/effectiveNetworkSecurityGroups/action`, or `Microsoft.Network/virtualHubs/effectiveRoutes/action` on the relevant resource. |
| Network Watcher | Grant the actions you need on the existing watcher, such as `Microsoft.Network/networkWatchers/nextHop/action` and `Microsoft.Network/networkWatchers/ipFlowVerify/action`. Get separate approval for `connectivityCheck/action`. Don't grant extension `write` permissions. |
| Logs or VM | Use resource-scoped or table-limited query roles. Use `Log Analytics Reader` only when you need the entire workspace. For raw flow log blobs, use `Storage Blob Data Reader` scoped to the container. For guest queries, use an existing account or endpoint limited to diagnostic commands. |

See [Network Watcher RBAC](https://learn.microsoft.com/azure/network-watcher/required-rbac-permissions) and [workspace access control](https://learn.microsoft.com/azure/azure-monitor/logs/manage-access).

## Look up other commands and fields

Use Microsoft Learn MCP or the `mslearn` CLI to check Azure CLI version differences, Network Watcher prerequisites, and log schemas.

| Learn MCP | CLI |
| --- | --- |
| `microsoft_docs_search` | `mslearn search "<topic>"` |
| `microsoft_docs_fetch` | `mslearn fetch "<documentation-url>"` |
| `microsoft_code_sample_search` | `mslearn code-search "<topic>" --language azurecli` |
