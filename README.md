# Azure SRE Skills

Azure SRE Skills gives Azure operators five read-only skills for routine checks and incident triage in GitHub Copilot, plus an `update-skill` skill that turns lessons from a conversation into skill edits. Use them to route questions to the right diagnostic workflow and gather evidence. In a GitHub Copilot benchmark of eight Azure operations questions, adding skills, routing, and prewritten scenario commands raised `gpt-6.2-sol` accuracy from 0.59 to 0.66 and improved correct skill selection from 3/8 to 8/8.

## Architecture

```mermaid
flowchart LR
    accTitle: Azure SRE diagnostic and feedback flows
    operator["Operator"]

    subgraph host["Agent host"]
        agent["GitHub Copilot CLI or app"]
        routing["Routing instructions<br/>.github/instructions/azure-sre.instructions.md"]
    end

    subgraph plugin["azure-sre plugin"]
        skills["azure-net-debug<br/>azure-daily-ops<br/>azure-resource-investigate<br/>entra-signin-debug<br/>azops"]
        update["update-skill"]
    end

    subgraph tools["Read-only tools"]
        queries["azops CLI and Azure CLI<br/>az graph query<br/>az monitor log-analytics query<br/>KQL"]
        identity["Read-only identity<br/>Reader, Log Analytics Reader"]
    end

    subgraph azure["Azure"]
        services["Azure Resource Manager / Resource Graph<br/>Log Analytics: Firewall, Activity Log, Entra sign-in logs<br/>Resource Health"]
    end

    operator -->|Ask a question| agent --> routing
    routing -->|Match question type| skills --> queries --> identity --> services
    services --> answer["Answer with command output"] --> operator

    operator -.-> update
    update -.-> fork["Your fork<br/>Skill or routing table<br/>tests/regressions.tsv"]
    fork -.-> refresh["copilot plugin update"]
    refresh -.-> skills
    fork -.->|Copy routing changes| routing
```

## Try the preview commands

The `az-conn`, `az-check`, `az-run`, and `az-help` skills are a trial version. They work as slash commands and as plain questions, need no profile, and only read from Azure. `/az-run` previews a script; it never runs one.

1. On macOS or Linux, sign in with `az login`, and build `azops` with the .NET 10 SDK. Windows isn't supported in this preview. The skills use the copy this builds inside the plugin folder; you don't need to add it to `PATH`.

   ```bash
   bash .github/plugins/azure-sre/tools/azops/build.sh
   ```

2. Start GitHub Copilot CLI with the plugin folder from your clone, without installing it:

   ```bash
   copilot --plugin-dir "$PWD/.github/plugins/azure-sre"
   ```

   When Copilot asks for permission to run `azops`, allow it. The skills run nothing else.

3. Type a command, or ask in your own words:

   | Command | Example |
   | --- | --- |
   | `/az-conn <src-ip> <dst-ip> [port] [time range]` | `/az-conn 10.0.1.4 10.0.2.5 443 2h` |
   | `/az-check <resource-id or name> [time range]` | `/az-check vm-app-01 7d` |
   | `/az-run <VM or scope> <script>` | `/az-run vm-app-01 systemctl status nginx` |
   | `/az-help [command]` | `/az-help` |

Each answer has five parts: conclusion, basis, what is still unknown, next steps, and elapsed time. A source that wasn't logged, wasn't evaluated, was denied, or failed is reported as such and never as "not blocked" or "healthy".

What to expect:

- Addresses, names, resource IDs, ports, and time ranges may use letters, digits, and `/ . _ - ( )` only. A value with any other character isn't run, and the skill asks for it again. Write IP addresses without leading zeros.
- The skills use `azops` only when it prints the capability ID they expect (`azops preview-capability`). The first time, and after you update the plugin, run the build in step 1; an older `azops` in the plugin folder or on `PATH` is refused. If no copy passes, the skill says so and stops. It doesn't fall back to other queries.
- If you name a protocol (TCP, UDP, or ICMP), `/az-conn` answers from records of that protocol only.
- If a source fails or the 150-second time limit passes, the answer starts by saying it isn't final. Ask again and allow up to 10 minutes, or use a shorter time range.
- `/az-run` reports the script's line count, size, SHA-256, and risk categories. It never shows the script text. It keeps the script in a private temporary folder outside the repository and removes it afterwards; if it can't, it tells you where the file is.
 See the [azops reference](.github/plugins/azure-sre/tools/azops/README.md#preview-commands-conn-check-run).

## Install the plugin

In the GitHub Copilot interactive interface, run:

```text
/plugin marketplace add pichuang/azure-sre-skills
/plugin install azure-sre@pichuang
```

From a shell, run:

```bash
copilot plugin marketplace add pichuang/azure-sre-skills
copilot plugin install azure-sre@pichuang
```

For local development, replace `<checkout-path>` with the absolute path to your checkout. Load the plugin for one session:

```bash
copilot --plugin-dir '<checkout-path>/.github/plugins/azure-sre'
```

## Install in an offline or restricted environment

### Prepare the files

On a machine with internet access, download the archive and checksum if the release has them:

```bash
gh release download --repo pichuang/azure-sre-skills \
  --pattern 'azure-sre-skills*.tar.gz' --pattern 'azure-sre-skills*.tar.gz.sha256'
```

If there's no release archive, clone the repository and archive the checked-out commit:

```bash
git clone https://github.com/pichuang/azure-sre-skills.git
cd azure-sre-skills
git archive --format=tar.gz -o azure-sre-skills.tar.gz HEAD
```

To create the archive and its `.sha256` file together, run `bash scripts/package-offline.sh` from the checkout instead. Find both files in `dist/`.

To include `azops`, build it on a machine that matches the target OS and CPU architecture. You need the .NET 10 SDK and access to NuGet. The build script picks `osx-arm64`, `osx-x64`, `linux-arm64`, or `linux-x64` based on the host.

```bash
bash .github/plugins/azure-sre/tools/azops/build.sh
bash scripts/package-offline.sh --with-azops
```

If you need the Azure CLI `resource-graph` or `log-analytics` extensions, download their `.whl` files from the [Azure CLI extension index](https://learn.microsoft.com/en-us/cli/azure/azure-cli-extensions-list).

### Verify and extract the archive

If you don't have a `.sha256` file, record the checksum in one before you transfer the archive. On macOS, run `shasum -a 256 <archive>`. On Linux, run `sha256sum <archive>`. Replace `<archive>` with the archive filename.

Copy the archive, `.sha256` file, and any wheels to the target machine. Run the checksum command for that OS and compare the hash with the `.sha256` file. If it matches, extract the archive into a new directory:

```bash
mkdir azure-sre-skills
tar -xzf '<archive>' -C azure-sre-skills
```

For each wheel, run `az extension add --source '<path-to-whl>'`. If you packaged `azops`, add `.github/plugins/azure-sre/tools/azops/out` from the extracted directory to your `PATH`.

### Choose an installation method

Replace `<extracted-path>` with the absolute path to the directory you extracted into.

Extract into a directory you'll keep, not removable media or a temporary folder. Copilot CLI loads a local marketplace in place and doesn't copy it. If you move or delete the directory, the plugin disappears from `copilot plugin list` without an error.

**GitHub Copilot CLI**

```bash
copilot plugin marketplace add '<extracted-path>'
copilot plugin install azure-sre@pichuang
```

**Without a marketplace**

Copy the directories under `.github/plugins/azure-sre/skills/` from the extracted archive to `~/.copilot/skills/` for Copilot CLI. Copy `.github/plugins/azure-sre/instructions/azure-sre.instructions.md` to `.github/instructions/` in your target repository.

To load the plugin for one Copilot CLI session, run `copilot --plugin-dir '<extracted-path>/.github/plugins/azure-sre'`.

### Verify the offline installation

In Copilot CLI, run `copilot plugin list` if you installed the plugin. Run `copilot skill list` and confirm that all six skills are available.

Offline installation covers the skill files. To use them for diagnostics, you still need access to the model endpoint and the relevant Azure management endpoints.

## Verify the installation

```bash
copilot plugin list
copilot skill list
```

Confirm that `azure-sre` is enabled in the plugin list. In the skill list, check that the six names below appear under the **Plugin** source. If you already have a personal skill with the same name, keep it and check which source Copilot displays.

## Add the routing instructions

The plugin installs the skills but not the routing table. In the benchmark, the routing table raised correct skill selection on open-ended questions from 3/8 to 8/8. Copy [`azure-sre.instructions.md`](.github/plugins/azure-sre/instructions/azure-sre.instructions.md) to `.github/instructions/` in the repository or workspace where you run Copilot:

```bash
mkdir -p .github/instructions
curl -fsSL https://raw.githubusercontent.com/pichuang/azure-sre-skills/main/.github/plugins/azure-sre/instructions/azure-sre.instructions.md -o .github/instructions/azure-sre.instructions.md
```

## Prerequisites

Sign in to the target tenant with Azure CLI. If you're already signed in, confirm the query scope. Pass `--subscription` with each query. Install the corresponding CLI extension when you need to query Resource Graph or Log Analytics.

```bash
az login --tenant '<tenant-id>'
az account show --subscription '<subscription-id>'
az extension add --name resource-graph
az extension add --name log-analytics
```

Grant the read-only roles needed for each query. Manage Azure RBAC, Entra directory roles, and Microsoft Graph permissions separately. These diagnostics don't require `Owner`.

| Skill | Recommended roles and scopes |
| --- | --- |
| `azops` | Use `Reader` on the target Azure resources. To query firewall or other logs, add `Log Analytics Reader` on the workspace. |
| `azure-daily-ops` | Use `Reader` on the target subscription or resource group and `Log Analytics Reader` for logs. For costs, backups, or Key Vault metadata, use `Cost Management Reader`, `Backup Reader`, or `Key Vault Reader` at the appropriate scope. |
| `azure-net-debug` | Use `Reader` on the target network resources and `Log Analytics Reader` on the workspace. Effective routes, effective NSGs, and Network Watcher may require additional permissions for specific diagnostic actions. |
| `azure-resource-investigate` | Use `Reader` on the target resources and their dependencies. Use `Monitoring Reader` for the subscription Activity Log or `Log Analytics Reader` for workspace logs, according to scope. |
| `entra-signin-debug` | Use `Log Analytics Reader` on the workspace for exported sign-in logs and Entra `Reports Reader` for tenant sign-in reports. For Conditional Access details, follow your organization's rules for using Entra `Security Reader` or work with someone who already has access. Microsoft Graph requires separate approved API permissions. |

### Build azops (optional)

`azops` is a .NET 10 console application included in this repository. Installing the plugin doesn't build it. With the .NET 10 SDK installed, run these commands from the repository root:

```bash
dotnet build .github/plugins/azure-sre/tools/azops/AzOps.csproj
dotnet run --project .github/plugins/azure-sre/tools/azops -- whoami --subscription '<subscription-id>'
```

To run `azops` directly on a supported macOS or Linux host, run `bash .github/plugins/azure-sre/tools/azops/build.sh` and add `.github/plugins/azure-sre/tools/azops/out` to `PATH`. See the [azops tool reference](.github/plugins/azure-sre/tools/azops/README.md). If you haven't installed the tool, use the [Azure CLI steps](.github/plugins/azure-sre/skills/azops/SKILL.md#use-azure-cli-without-azops).

## Skills

| Skill | What it does | When to use it |
| --- | --- | --- |
| [`az-conn`](.github/plugins/azure-sre/skills/az-conn/SKILL.md) | Preview. Checks whether traffic between two addresses was blocked and whether the two routes differ | `/az-conn 10.0.1.4 10.0.2.5 443 2h` |
| [`az-check`](.github/plugins/azure-sre/skills/az-check/SKILL.md) | Preview. Checks one resource: exists, health, recent changes, alerts, diagnostic settings | `/az-check vm-app-01 7d` |
| [`az-run`](.github/plugins/azure-sre/skills/az-run/SKILL.md) | Preview. Shows the targets, risks, and expected time of a script for VMs. It never runs anything | `/az-run vm-app-01 systemctl status nginx` |
| [`az-help`](.github/plugins/azure-sre/skills/az-help/SKILL.md) | Lists the slash commands with usage and examples | `/az-help` |
| [`azops`](.github/plugins/azure-sre/skills/azops/SKILL.md) | Queries identity, resources, logs, VM status, firewall denials, and resource changes | `fw-deny`, `changes`, KQL, Resource Graph |
| [`azure-daily-ops`](.github/plugins/azure-sre/skills/azure-daily-ops/SKILL.md) | Checks resource health, alerts, costs, expiration dates, and backups | Daily health checks, Heartbeat, cost spikes, failed backups |
| [`azure-net-debug`](.github/plugins/azure-sre/skills/azure-net-debug/SKILL.md) | Traces connectivity through DNS, routes, NSGs, firewalls, and proxies | DNS, TLS, `HTTP 470`, private endpoints, VPN |
| [`azure-resource-investigate`](.github/plugins/azure-sre/skills/azure-resource-investigate/SKILL.md) | Correlates resource status, change records, and service logs | Who changed a resource, deployment failures, Activity Log, `403` or `5xx` |
| [`entra-signin-debug`](.github/plugins/azure-sre/skills/entra-signin-debug/SKILL.md) | Investigates Entra sign-in issues using a correlation ID | AADSTS, MFA, Conditional Access, PRT, GSA |
| [`update-skill`](.github/plugins/azure-sre/skills/update-skill/SKILL.md) | Turns one lesson from the current conversation into a minimal edit to a skill or the routing table, plus a regression case | A skill picked the wrong workflow, ran the wrong query, or repeated the same queries |

## Configure your environment

1. Copy [`example.md`](.github/plugins/azure-sre/profiles/example.md) to a private directory outside the repository. Enter the tenant, subscription, resource group, and Log Analytics workspace you need to query.
2. When you start a diagnosis, provide only the values you need or ask the assistant to read the private profile. Keep passwords, tokens, and private keys out of the repository, profile templates, and conversations.
3. To use `azops fw-deny` or `azops changes`, copy [`azops.example.json`](.github/plugins/azure-sre/profiles/azops.example.json). Fill it in and save it at `~/.config/azops/profile.json`, or point to the private file with `AZOPS_PROFILE` or `--profile`. Use the Markdown template as a reference. `azops` reads the JSON profile.

## Keep the skills up to date

The installed plugin is overwritten when you run `copilot plugin update`, so edit a fork instead:

1. Fork this repository and clone it. Set `AZURE_SRE_SKILLS_DIR` to the clone's path.
2. When an answer goes wrong, ask Copilot to run `update-skill` in the same conversation. It summarizes the lesson, edits one file in the clone, adds a line to `tests/regressions.tsv`, and shows the diff before it commits.
3. Test the change with `copilot --plugin-dir "$AZURE_SRE_SKILLS_DIR/.github/plugins/azure-sre"`, then push to your fork. Install from the fork with `copilot plugin marketplace add <owner>/azure-sre-skills`, and pick up later changes with `copilot plugin update`.

Keep tenant, subscription, and resource values in your private profile, not in skills.

## Repository layout

```text
.
|-- .github/
|   |-- plugin/
|   |   `-- marketplace.json
|   |-- plugins/
|   |   `-- azure-sre/
|   |       |-- CHANGELOG.md
|   |       |-- LICENSE
|   |       |-- README.md
|   |       |-- instructions/
|   |       |   `-- azure-sre.instructions.md
|   |       |-- plugin.json
|   |       |-- profiles/
|   |       |   |-- azops.example.json
|   |       |   `-- example.md
|   |       |-- skills/
|   |       |   |-- az-check/
|   |       |   |   `-- SKILL.md
|   |       |   |-- az-conn/
|   |       |   |   `-- SKILL.md
|   |       |   |-- az-help/
|   |       |   |   `-- SKILL.md
|   |       |   |-- az-run/
|   |       |   |   `-- SKILL.md
|   |       |   |-- azops/
|   |       |   |   `-- SKILL.md
|   |       |   |-- azure-daily-ops/
|   |       |   |   `-- SKILL.md
|   |       |   |-- azure-net-debug/
|   |       |   |   |-- SKILL.md
|   |       |   |   `-- references/
|   |       |   |       `-- kql.md
|   |       |   |-- azure-resource-investigate/
|   |       |   |   `-- SKILL.md
|   |       |   |-- entra-signin-debug/
|   |       |   |   |-- SKILL.md
|   |       |   |   `-- examples/
|   |       |   |       `-- top-failures.kql
|   |       |   `-- update-skill/
|   |       |       `-- SKILL.md
|   |       `-- tools/
|   |           `-- azops/
|   `-- skills/
|       |-- az-check
|       |-- az-conn
|       |-- az-help
|       |-- az-run
|       |-- azops
|       |-- azure-daily-ops
|       |-- azure-net-debug
|       |-- azure-resource-investigate
|       |-- entra-signin-debug
|       `-- update-skill
|-- .gitignore
|-- Agents.md
|-- LICENSE
|-- README.md
|-- scripts/
|   `-- package-offline.sh
`-- tests/
    `-- regressions.tsv
```

## Known limitations

- The plugin's diagnostic workflows are read-only. `update-skill` edits only local files in your clone. The diagnostic workflows don't run VM Run Command. The bundled `azops` CLI also has commands that authorized operators can run separately, outside the plugin's read-only workflows.
- When you bring your own key (BYOK) through `providers.json`, Copilot CLI can send more than the 128 tools the Azure Responses API accepts. Use `COPILOT_PROVIDER_*` environment variables instead, such as `COPILOT_PROVIDER_TYPE=openai`, `COPILOT_PROVIDER_BASE_URL`, and `COPILOT_PROVIDER_WIRE_API=responses`. Check that `COPILOT_PROVIDERS_CONFIG` doesn't point to another configuration file. If you still exceed the limit, disable tools or MCP servers you don't need for the session.
- Accuracy in the benchmark was about 0.6 to 0.7. Review the evidence and verify the results before acting.
