---
name: entra-signin-debug
description: Investigate Microsoft Entra ID sign-in issues with read-only queries. Use for AADSTS errors, MFA, Conditional Access, noncompliant devices or missing PRT (dsregcmd /status), suspected token exfiltration, Global Secure Access (GSA), service principal sign-in failures, failures after proxy TLS inspection, or InvalidAuthenticationTokenTenant from az. Match the correlation ID across SigninLogs, AADNonInteractiveUserSignInLogs, and AADServicePrincipalSignInLogs to distinguish identity, policy, device, and network issues.
---

# Investigate Microsoft Entra sign-in issues

Find the sign-in event by correlation ID and time. Verify whether the request reached Entra. If a request failed, identify whether Entra denied token issuance or the app rejected a request after receiving a token. Use read-only checks. Don't change policies, diagnostic settings, device registrations, proxies, or firewalls. Don't capture or replay tokens, cookies, passwords, or client secrets.

## 1. Confirm the account, tenant, and event

1. Confirm the UPN or service principal used for the sign-in, the application's `appId`, the target resource, and its tenant. For cross-tenant sign-ins, record the home tenant and resource tenant separately. The Azure subscription, Log Analytics workspace, and sign-in event can belong to different tenants. Keep environment values in your own profile. See [Configure your environment](../../README.md#configure-your-environment).
2. Get the correlation ID, request ID if available, original timestamp and time zone, and full error code from **More details** on the error screen or from redacted client logs. Record the client type, device, and network path. Query in UTC and report in Taiwan time (UTC+8). If you don't have a correlation ID, search five minutes on either side of the event using the UPN or `appId` and the target resource. If records share a correlation ID, compare the time, resource, and result for each one.

### Choose a starting point by symptom

For MFA, Conditional Access, GSA, or suspected token exfiltration, start with section 3. For a missing PRT or a noncompliant device, use section 4. For failures after TLS inspection by a proxy, use section 5. For a service principal, start with the dedicated query in section 2. If `az` returns a tenant error, start with [Troubleshoot InvalidAuthenticationTokenTenant](#troubleshoot-invalidauthenticationtokentenant).

Use the error code to choose what to check. Verify the cause in the event's **Failure reason**, **Authentication Details**, and **Conditional Access**.

| Error code | What to check first |
| --- | --- |
| [`AADSTS50020`](https://learn.microsoft.com/en-us/troubleshoot/entra/entra-id/app-integration/error-code-aadsts50020-user-account-identity-provider-does-not-exist) | Verify that the resource tenant contains the account, the user selected the intended account, and the app accepts that account type. |
| [`AADSTS50034`](https://learn.microsoft.com/en-us/entra/identity-platform/reference-error-codes#aadsts-error-codes) | Check the UPN for typos and verify that the user belongs to the tenant. |
| [`AADSTS50053`](https://learn.microsoft.com/en-us/entra/identity-platform/reference-error-codes#aadsts-error-codes) | Use **Failure reason** to distinguish an account lockout from a block on sign-ins from a malicious IP address. |
| [`AADSTS50126`](https://learn.microsoft.com/en-us/entra/identity-platform/reference-error-codes#aadsts-error-codes) | Account or password validation failed. Verify which account the client submitted. Don't ask for the password. |
| [`AADSTS50058`](https://learn.microsoft.com/en-us/entra/identity-platform/reference-error-codes#aadsts-error-codes) | SSO didn't find an active sign-in session. Check silent sign-in (`prompt=none`) and surrounding events. |
| [`AADSTS50074`](https://learn.microsoft.com/en-us/entra/identity-platform/reference-error-codes#aadsts-error-codes) | The sign-in required strong authentication. Check why the user didn't pass the MFA challenge. |
| [`AADSTS50076`](https://learn.microsoft.com/en-us/entra/identity-platform/reference-error-codes#aadsts-error-codes) | Check whether Conditional Access, per-user MFA, or another requirement triggered MFA. |
| [`AADSTS50079`](https://learn.microsoft.com/en-us/entra/identity-platform/reference-error-codes#aadsts-error-codes) | Check whether the user registered MFA security info or the federated identity provider returned an MFA claim. |
| [`AADSTS500121`](https://learn.microsoft.com/en-us/entra/identity/monitoring-health/howto-troubleshoot-sign-in-errors#troubleshoot-sign-in-errors) | Strong authentication failed. Check the MFA steps and additional details to see whether the user completed the prompt. |
| [`AADSTS50155`](https://learn.microsoft.com/en-us/entra/identity-platform/reference-error-codes#aadsts-error-codes) | Device authentication failed. Compare `DeviceDetail` with the device state. |
| [`AADSTS53000`](https://learn.microsoft.com/en-us/entra/identity/conditional-access/troubleshoot-conditional-access#common-conditional-access-error-codes) | The policy requires a compliant device. Compare the device ID on the sign-in with its Intune compliance state. |
| [`AADSTS53001`](https://learn.microsoft.com/en-us/entra/identity/conditional-access/troubleshoot-conditional-access#common-conditional-access-error-codes) | Compare the join state the policy requires with the event's `trustType`. |
| [`AADSTS53003`](https://learn.microsoft.com/en-us/entra/identity/conditional-access/troubleshoot-conditional-access#common-conditional-access-error-codes) | Conditional Access blocked token issuance. Identify the policy and control that blocked it. |
| [`AADSTS5000211`](https://learn.microsoft.com/en-us/entra/external-id/tenant-restrictions-v2#tenant-restrictions-v2-and-onedrive-preview) | Check whether tenant restrictions v2 (TRv2) blocked an external account or resource. |
| [`AADSTS530036`](https://learn.microsoft.com/en-us/entra/identity/conditional-access/concept-authentication-flows#troubleshooting-unexpected-blocks) | An authentication flows policy blocked the refresh token. Check **Original transfer method**. Look for additional evidence before concluding that a token leaked. |
| [`AADSTS700082`](https://learn.microsoft.com/en-us/entra/identity-platform/reference-error-codes#aadsts-error-codes) | The refresh token expired after inactivity. Check non-interactive events and later interactive sign-ins. |
| [`AADSTS700016`](https://learn.microsoft.com/en-us/entra/identity-platform/reference-error-codes#aadsts-error-codes) | The target directory doesn't contain the application. Verify the `appId`, authorization endpoint, and enterprise application in that tenant. |
| [`AADSTS7000215`](https://learn.microsoft.com/en-us/entra/identity-platform/reference-error-codes#aadsts-error-codes) | The client secret is invalid. Check only the application, deployment references, and credential metadata. |
| [`AADSTS7000222`](https://learn.microsoft.com/en-us/entra/identity-platform/reference-error-codes#aadsts-error-codes) | The client secret expired. Compare its validity period with the event time. |
| [`AADSTS700027`](https://learn.microsoft.com/en-us/entra/identity-platform/reference-error-codes#aadsts-error-codes) | Client assertion signature validation failed. Check the registered certificate thumbprint or key ID. Don't retrieve the private key. |

## 2. Check workspace tables and data

Use your profile to set the workspace name `WS`, resource group `RG`, and subscription `SUB`. Verify that the sign-in tenant sends diagnostics to that workspace. Pass `--subscription` each time and keep the shared CLI default subscription unchanged. For inventory across subscriptions, run one `az graph query` and list the scope with `--subscriptions`.

```bash
az monitor log-analytics workspace table list \
  --subscription "$SUB" --resource-group "$RG" --workspace-name "$WS" \
  --query '[?contains(`["SigninLogs","AADNonInteractiveUserSignInLogs","AADServicePrincipalSignInLogs"]`, name)].name' \
  --output json
```

Report missing tables, successful queries with zero matches in the time window, and failed queries separately. If data exists, verify the source tenant with `AADTenantId`. In these three tables, `TenantId` is the workspace ID.

In production, use `Reader` on the target workspace to view table metadata. For data queries, use [Log Analytics Data Reader](https://learn.microsoft.com/en-us/azure/azure-monitor/logs/manage-access#log-analytics-data-reader) where possible. Scope access to the target workspace and required tables.

### Check Entra diagnostic settings

If tables or data are missing, check which sign-in categories the target tenant enables and where it sends them. Check ingestion delay and retention. Use an identity in the target tenant to read ARM settings. Set `SUB` to a subscription in that tenant so the CLI selects the right identity. The API reads tenant-level settings.

```bash
az rest --subscription "$SUB" --method get \
  --url 'https://management.azure.com/providers/Microsoft.aadiam/diagnosticSettings?api-version=2017-04-01' \
  --query 'value[].{name:name,workspaceId:properties.workspaceId,categories:properties.logs[?enabled].category}' \
  --output json
```

In the target directory, go to **Entra ID** > **Monitoring & health** > **Diagnostic settings** to view [Entra diagnostic settings](https://learn.microsoft.com/en-us/entra/identity/monitoring-health/howto-configure-diagnostic-settings). Reading these settings requires tenant-level `Microsoft.aadiam/diagnosticSettings/read`. If ARM returns `403`, ask someone who already has tenant permissions to verify the settings. If you only need sign-in events, use Entra sign-in logs or Microsoft Graph. Check the Entra settings to verify export. The workspace's own diagnostic settings don't show whether Entra sends sign-in logs.

### Find events with KQL

[Interactive sign-ins](https://learn.microsoft.com/en-us/azure/azure-monitor/reference/tables/signinlogs) usually require users to provide an authentication factor. [Non-interactive sign-ins](https://learn.microsoft.com/en-us/azure/azure-monitor/reference/tables/aadnoninteractiveusersigninlogs) include apps that obtain or refresh tokens on a user's behalf. [Service principal sign-ins](https://learn.microsoft.com/en-us/azure/azure-monitor/reference/tables/aadserviceprincipalsigninlogs) use the app's own identity.

Use the same time window for each table and run independent queries in parallel. To get the workspace ID, run `az monitor log-analytics workspace show --subscription "$SUB" --resource-group "$RG" --workspace-name "$WS" --query customerId --output tsv`. With `az monitor log-analytics query`, pass the `customerId` in `--workspace`, the KQL in `--analytics-query`, and the subscription in `--subscription`. If all three tables exist, use the [top sign-in failure types example](examples/top-failures.kql). If a table is missing, remove its `union` branch from the example and report the data gap.

#### User sign-ins

Set the event time and at least one of correlation ID, UPN, or `appId`. Leave other filters blank to omit them. Set `result` to the table value, such as `53003`, without `AADSTS`. Query `SigninLogs` first. If the non-interactive table exists, replace the table name with `AADNonInteractiveUserSignInLogs` and use the same filters.

```kusto
let eventTime = datetime(2026-01-01T00:00:00Z);
let correlation = "";
let upn = "";
let appId = "";
let result = "";
let ca = "";
let deviceId = "";
let networkName = "";
SigninLogs
| where CreatedDateTime between ((eventTime - 5m) .. (eventTime + 5m))
| where isnotempty(correlation) or isnotempty(upn) or isnotempty(appId)
| where isempty(correlation) or CorrelationId =~ correlation
| where isempty(upn) or UserPrincipalName =~ upn
| where isempty(appId) or AppId =~ appId
| where isempty(result) or ResultType =~ result or ResultSignature =~ result
    or tostring(parse_json(tostring(Status)).errorCode) == result
| where isempty(ca) or ConditionalAccessStatus =~ ca
| extend DeviceDetail = parse_json(tostring(DeviceDetail)),
         NetworkLocationDetails = parse_json(tostring(NetworkLocationDetails))
| where isempty(deviceId) or tostring(DeviceDetail.deviceId) =~ deviceId
| where isempty(networkName) or tostring(NetworkLocationDetails) contains networkName
| project CreatedDateTime, TimeGenerated, CorrelationId, SignInId = Id, OriginalRequestId,
          UserPrincipalName, AppId, AppDisplayName, ResourceDisplayName,
          AADTenantId, HomeTenantId, ResourceTenantId, ClientAppUsed,
          ResultType, ResultSignature, ResultDescription, Status,
          ConditionalAccessStatus, ConditionalAccessPolicies, AuthenticationDetails,
          DeviceDetail, NetworkLocationDetails, IPAddress, IsThroughGlobalSecureAccess,
          GlobalSecureAccessIpAddress, IsTenantRestricted, TokenProtectionStatusDetails
| order by CreatedDateTime asc
```

#### Service principal sign-ins

Enter a correlation ID, a client `appId`, or both. Match `ServicePrincipalId` to the enterprise application's object ID in the target tenant. The app registration has a separate object ID. For managed identities, use **Managed identity sign-ins** in the portal.

```kusto
let eventTime = datetime(2026-01-01T00:00:00Z);
let correlation = "";
let appId = "";
let result = "";
let ca = "";
AADServicePrincipalSignInLogs
| where CreatedDateTime between ((eventTime - 5m) .. (eventTime + 5m))
| where isnotempty(correlation) or isnotempty(appId)
| where isempty(correlation) or CorrelationId =~ correlation
| where isempty(appId) or AppId =~ appId
| where isempty(result) or ResultType =~ result or ResultSignature =~ result
| where isempty(ca) or ConditionalAccessStatus =~ ca
| project CreatedDateTime, TimeGenerated, CorrelationId, SignInId = Id, AppId,
          ServicePrincipalId, ServicePrincipalName, AADTenantId, ResourceDisplayName,
          ResourceOwnerTenantId, ClientCredentialType, ServicePrincipalCredentialKeyId,
          FederatedCredentialId, ResultType, ResultSignature, ResultDescription,
          ConditionalAccessStatus, ConditionalAccessPolicies, IPAddress, NetworkLocationDetails
| order by CreatedDateTime asc
```

`SigninLogs.ResultType` contains the error code. `0` means success. The other two tables can report `Success` or `Failure`; check `ResultSignature` for the error code. For non-interactive user sign-ins, you can also check `Status.errorCode`. Service principals don't have user `DeviceDetail` or use MFA. If a service principal obtains a token and the API returns `401` or `403`, check the audience, target API permissions and consent, and resource RBAC. Record the API denial separately from the Entra sign-in result.

### Query the tenant when workspace tables are unavailable

| Source | Read-only access and minimum permissions |
| --- | --- |
| [Microsoft Entra admin center](https://learn.microsoft.com/en-us/entra/identity/monitoring-health/howto-access-activity-logs#view-logs-through-the-microsoft-entra-admin-center) | Switch to the target directory. Go to **Entra ID** > **Monitoring & health** > **Sign-in logs**. Select **User sign-ins (interactive)**, **User sign-ins (non-interactive)**, or **Service principal sign-ins**. Filter by time, correlation ID, or app. Use `Reports Reader` for general sign-in logs. To read Conditional Access policy details, use an identity that already has `Security Reader`. |
| [Microsoft Graph `auditLogs/signIns`](https://learn.microsoft.com/en-us/graph/api/signin-list?view=graph-rest-1.0#permissions) | Use existing authorization in the target tenant. Application or delegated access requires at least `AuditLog.Read.All`. The delegated user also needs a supported role such as `Reports Reader`. To read `appliedConditionalAccessPolicies`, use `Policy.Read.ConditionalAccess` or another policy read permission the API lists. A delegated user also needs a role that can read Conditional Access, such as `Security Reader`. If the response omits the field, verify policy read permissions. Graph reports require Entra ID P1 or P2 and follow tenant retention limits. |

For interactive sign-ins in Graph, use `GET /v1.0/auditLogs/signIns`. In `$filter`, specify the `createdDateTime` UTC boundaries and the known `correlationId` or `appId`. For non-interactive and service principal sign-ins, use `GET /beta/auditLogs/signIns` as shown in the [Microsoft Learn examples](https://learn.microsoft.com/en-us/entra/identity/monitoring-health/howto-analyze-activity-logs-with-microsoft-graph#sample-sign-in-queries). Add `and signInEventTypes/any(t: t eq 'nonInteractiveUser')` or `and signInEventTypes/any(t: t eq 'servicePrincipal')` to the same time filter. Use `beta` for diagnostics only and keep it out of production dependencies. For counts, follow `@odata.nextLink` until you have all pages. Read `status.errorCode`; `0` means success.

Azure RBAC `Owner` doesn't grant Graph permissions. Use an identity that already has Graph or portal read access. Don't grant the service principal more permissions or give admin consent.

## 3. Interpret Conditional Access, MFA, and GSA

- For [Conditional Access (CA)](https://learn.microsoft.com/en-us/entra/identity/conditional-access/troubleshoot-conditional-access#microsoft-entra-sign-in-events), start with `ConditionalAccessStatus`. Check each policy's result, matched conditions, **Grant Controls**, and **Session Controls**. For `failure`, find the control that blocked access or wasn't satisfied. `success` means a policy applied or was evaluated. Check the sign-in result separately. For `notApplied`, verify the user, resource, client, and whether the sign-in stopped before evaluation. [Report-only](https://learn.microsoft.com/en-us/entra/identity/conditional-access/concept-conditional-access-report-only#policy-evaluation-results) predicts policy results. For service principals, check location and risk conditions in [workload identity policies](https://learn.microsoft.com/en-us/entra/identity/conditional-access/workload-identity#sign-in-logs).
- For [MFA](https://learn.microsoft.com/en-us/entra/identity/monitoring-health/concept-sign-in-log-activity-details#authentication-details), open **Authentication Details** and check each step's time, method, result, and source of the requirement. Distinguish incomplete prompts, missing registration, MFA satisfied by an existing claim, and policy blocks after authentication. Include later successes from the same session in the timeline to establish its final outcome.
- [GSA compliant networks](https://learn.microsoft.com/en-us/entra/global-secure-access/how-to-compliant-network) and device compliance are separate conditions. Check `IsThroughGlobalSecureAccess`, `GlobalSecureAccessIpAddress`, `NetworkLocationDetails`, and `IsTenantRestricted`. Compare the CA and TRv2 results and existing GSA traffic logs in the same tenant. If you suspect token exfiltration, check `TokenProtectionStatusDetails` from [Token Protection](https://learn.microsoft.com/en-us/entra/identity/conditional-access/deployment-guide-token-protection-windows#capture-logs-and-analyze), Entra ID Protection, and [GSA alerts](https://learn.microsoft.com/en-us/entra/global-secure-access/how-to-security-operations#microsoft-traffic). Treat `Unbound`, a different IP, or a missing GSA signal as insufficient evidence of a leak on its own. [Non-interactive logs](https://learn.microsoft.com/en-us/entra/identity/monitoring-health/concept-noninteractive-sign-ins#special-considerations) can show the IP address from original token issuance. If several signals are abnormal, send the timestamps, event IDs, and redacted metadata to the security operations center (SOC).

## 4. Check the device

In the affected user's existing signed-in session, open a non-elevated command prompt and run [Windows `dsregcmd /status`](https://learn.microsoft.com/en-us/entra/identity/devices/troubleshoot-device-dsregcmd#sso-state). Don't create scheduled tasks or remote execution resources. `AzureAdPrt` under SYSTEM or a WinRM service account describes that account. If you can't access the correct session, record the limitation.

```powershell
whoami
dsregcmd /status
```

- Compare `AzureAdJoined`, `DomainJoined`, `WorkplaceJoined`, `DeviceId`, and `DeviceAuthStatus` with the device record in the target tenant. A successful `DeviceAuthStatus` confirms only that the device exists and is enabled.
- If `AzureAdPrt` is `NO` and `AcquirePrtDiagnostics` or `RefreshPrtDiagnostics` is available, compare `Attempt Status`, HTTP and server errors, time, and correlation ID. If it's `YES`, check `DeviceDetail.deviceId`, `isCompliant`, `isManaged`, and `trustType` in the sign-in event to see what device information the client sent. To verify Intune compliance at the event time, use [Read Only Operator](https://learn.microsoft.com/en-us/intune/fundamentals/role-based-access-control/overview#built-in-roles) scoped to the target device.

## 5. Check the network

Follow [azure-net-debug](../azure-net-debug/SKILL.md) with the same time window, actual client or proxy egress, exact FQDN, error, and correlation ID. Check DNS, CONNECT and TLS, certificate issuer, HTTP results, firewall rule hits, and `IsTlsInspected`. Verify separately whether the proxy and firewall decrypt TLS. Read existing logs and settings. Leave GSA, proxy, and decryption exceptions unchanged.

The [Windows hybrid join network requirements](https://learn.microsoft.com/en-us/entra/identity/devices/how-to-hybrid-join#network-connectivity-requirements) list `login.microsoftonline.com`, `device.login.microsoftonline.com`, `enterpriseregistration.windows.net`, and other endpoints. Microsoft advises against TLS decryption for `device.login.microsoftonline.com` and `enterpriseregistration.windows.net` because it can interfere with client certificate authentication. Identify the exact hosts from the authentication flow, cloud, and redirects before recommending any allow rule.

If TLS resets after CONNECT, the client sees a proxy-signed certificate, or the proxy logs show no records on a GSA path, check upstream firewall or GSA logs for the same time. If the Entra event is missing, verify the tenant, read permissions, and ingestion delay before drawing a conclusion.

## Troubleshoot `InvalidAuthenticationTokenTenant`

Compare the issuer in the error with the target subscription's tenant. Verify MFA or CA blocks independently of a tenant mismatch. If the command still fails with `--subscription`, retry with a read-only identity already signed in to the correct tenant. Preserve the shared CLI sign-in state.

```bash
az account show --subscription "$SUB" \
  --query '{subscription:id, tenant:tenantId, homeTenant:homeTenantId, identityType:user.type}' --output json
az account get-access-token --subscription "$SUB" --resource https://api.loganalytics.io \
  --query '{tenant:tenant, subscription:subscription}' --output json
```

Use the [CLI token options](https://learn.microsoft.com/en-us/cli/azure/account#az-account-get-access-token) to choose the audience for the target API. The example shows only Log Analytics token metadata. For ARM, use `--resource-type arm`. If you need REST, use `az rest`. Don't print tokens or enable `--debug`.

## Report findings

Lead with the layer that denied access and the evidence that identifies it. Then list the event time (UTC+8), sign-in type, result, policy in effect, device and network signals, and missing evidence. Label each finding `Observed` with the query, time, and result; `Documented` with an official source; or `Inferred` with the evidence you still need. Remove account, IP, device, and tenant identifiers from reports and examples. Omit raw authentication packets.

For other AADSTS errors, search Microsoft Learn for the full error code. Link only to pages that cover the code. If you can't find one, keep the original error and event evidence.

| Microsoft Learn tool | CLI alternative |
| --- | --- |
| `microsoft_docs_search` | `mslearn search "<AADSTS code or symptom>"` |
| `microsoft_docs_fetch` | `mslearn fetch "<official-documentation-url>"` |
| `microsoft_code_sample_search` | `mslearn code-search "<query topic>" --language kusto` |

If you haven't installed `mslearn`, use `npx @microsoft/learn-cli <command>`.
