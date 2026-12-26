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
| `FAILED: not signed in` | The Azure CLI has no account. Run `az login`. | 2 |
| `FAILED: cannot use the cli credential` or `... the sp credential` | The Azure CLI is missing, the sign-in must be repeated for MFA or Conditional Access, or the cause isn't recognized. The next lines give the reason and the fix. | 2 |
| `FAILED: could not get a token` | The request timed out, the network failed, you pressed Ctrl-C, or the cause isn't recognized. Check the network and `--timeout`. | 1 |

## Scope of VM Run Command

`runcmd` and `net-path` run commands in the guest and require additional VM permissions. These commands are outside the plugin's read-only workflows.

If you're authorized to run these commands separately, start with `azops --help`. On Windows, `net-path` sends direct and proxied HEAD requests as SYSTEM. Get approval for both paths and report the results as SYSTEM observations. `runcmd --managed` creates and cleans up a named Run Command child resource. `--full` writes results in chunks in the guest to retrieve long output. If cancellation or cleanup fails, use the tool's report to check for remaining resources or temporary files.
