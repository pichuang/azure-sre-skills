# azops: Azure operations CLI

`azops` uses the Azure SDK to query resources, workspace logs, and VM status. It also summarizes firewall denials, resource changes, and Windows VM network diagnostics. Installing the plugin doesn't install the executable.

## Build azops

Use the .NET 10 SDK to build from the repository root:

```bash
dotnet build .github/plugins/azure-sre/tools/azops/AzOps.csproj
dotnet run --project .github/plugins/azure-sre/tools/azops -- --help
```

On macOS or Linux, run `bash .github/plugins/azure-sre/tools/azops/build.sh` to test and publish the self-contained executable for your platform. Find the executable at `.github/plugins/azure-sre/tools/azops/out/azops`. If .NET 10 isn't on your `PATH`, set `DOTNET` to the path of the .NET 10 `dotnet` executable.

## Sign in

By default, `azops` uses your Azure CLI sign-in. Use `--subscription` to select the sign-in context. Use `--sub` or `--subs` to scope the query. You can omit `--subscription` when `--sub`, `--subs`, or the resource ID identifies a single subscription. The tool doesn't run `az account set`.

```bash
azops whoami --subscription '<subscription-id>'
azops vm-status '<vm-name>' --rg '<resource-group>' --sub '<subscription-id>'
azops kql @query.kql --subscription '<subscription-id>' --workspace '<workspace-customer-id>' --since 2h
```

Use `--auth sp` if you have a generic password item in macOS Keychain for a certificate-based service principal. Set `AZOPS_TENANT_ID` and `AZOPS_CLIENT_ID` to the tenant and application GUIDs. Set `AZOPS_KEYCHAIN_ACCOUNT` and `AZOPS_KEYCHAIN_CERT_SERVICE` to the account and service names of the Keychain item. The item stores a Base64-encoded PEM with the certificate and matching private key. The tool loads it into memory only. Keep certificates and private keys out of the repository.

## Configure scenario queries

Copy the [JSON template](../../profiles/azops.example.json) outside the repository. Map `sandbox`, `connectivity`, and `management` to the workload, network, and monitoring subscriptions. You can use the same subscription for more than one purpose. Enter the firewall, policy, and workspace ARM IDs, the workspace `customerId`, at least one `hosts` entry, and the proxy address. Use IP addresses for the `hosts` keys and `proxy.ip`. You can leave `identities` as `{}` and omit `firewallDnsProxy`. Replace the placeholders before running the tool so it can validate the profile.

`fw-deny`, `changes`, and `net-path` select your profile from `--profile`, then `AZOPS_PROFILE`, then `~/.config/azops/profile.json`. Use `fw-deny` and `changes` for read-only queries:

```bash
azops fw-deny --subscription '<subscription-id>' --since 2h --top 5 --json
azops changes '<resource-id>' --subscription '<subscription-id>' --days 7 --json
```

Review `result`, `issues`, and `evidence` in the JSON output. Report query failures, incomplete results, and zero matches separately.

## Scope of VM Run Command

`runcmd` and `net-path` run commands in the guest and require additional VM permissions. These commands are outside the plugin's read-only workflows.

If you're authorized to run these commands separately, start with `azops --help`. On Windows, `net-path` sends direct and proxied HEAD requests as SYSTEM. Get approval for both paths and report the results as SYSTEM observations. `runcmd --managed` creates and cleans up a named Run Command child resource. `--full` writes results in chunks in the guest to retrieve long output. If cancellation or cleanup fails, use the tool's report to check for remaining resources or temporary files.
