# Azure SRE Skills

Azure SRE Skills gives Azure operators ten skills for GitHub Copilot CLI and Claude Code: four preview slash commands, five read-only diagnostic skills for routine checks and incident triage, and an `update-skill` skill that saves approved lessons locally or promotes them to a checkout. Use them to route questions to the right diagnostic workflow and gather evidence. In a GitHub Copilot benchmark of eight Azure operations questions, adding skills, routing, and prewritten scenario commands raised `gpt-6.2-sol` accuracy from 0.59 to 0.66 and improved correct skill selection from 3/8 to 8/8.

## Commands

The four preview commands are the quickest way in. `/az-conn`, `/az-check`, and `/az-run` only read from Azure, use your current `az login`, and need no profile; `/az-help` lists the commands and needs neither a sign-in nor `azops`. To set them up, see [Try the preview commands](#try-the-preview-commands).

| Command | Use it to | Example |
| --- | --- | --- |
| `/az-conn <src> <dst> [port] [time range]` | Find out whether traffic between two ends was blocked and whether the two routes differ | `/az-conn 10.0.1.4 10.0.2.5 443 2h` |
| `/az-check <resource-id or name> [time range]` | See the state of one resource: exists, health, recent changes and who changed it, alerts, diagnostic settings, and a read-only security part | `/az-check vm-app-01 7d` |
| `/az-run <VM or scope> <script>` | Preview a script for Azure VMs: targets, risk category, expected time. It never runs anything | `/az-run vm-app-01 systemctl status nginx` |
| `/az-help [command]` | List the commands with usage and examples | `/az-help` |

- For `/az-conn`, an IPv4 address is preferred for each end. A VM or NIC name or resource ID also works.
- You can ask in your own words instead. When you do, say "Azure" in the question, for example 「這台 Azure VM 現在健康嗎」 or 「誰改過 Azure 上的 vm-app-01」. Without it, an assistant that has other tools installed may look somewhere else.
- The other six skills are listed under [Skills](#skills).

## Quick start

The installer downloads `azops` from the latest published release. This version of the plugin needs `azops` 0.5.0 or later: `/az-conn`, `/az-check`, and `/az-run` first run `azops preview-capability` and use a copy only when it prints `azure-sre-preview-7`, which a 0.4.0 build doesn't. Release 0.3.0 and earlier have no `azops` binaries. If 0.5.0 isn't published yet, the installer installs 0.4.0, which the commands refuse, or stops with `the latest release has no azops-<os>-<cpu>`; in both cases, [build azops from source](#build-azops-from-source) and continue with step 2. Update the plugin and `azops` together: see [Keep the plugin and azops at the same version](#keep-the-plugin-and-azops-at-the-same-version).

The steps are the same on macOS, Linux, and Windows: install `azops`, sign in, and run a query. You don't need administrator rights, .NET, or PowerShell 7.

1. Install `azops`.

   On macOS or Linux:

   ```bash
   sh -c 'f="$(mktemp)" || exit; curl --proto "=https" --proto-redir "=https" -fsSLo "$f" https://raw.githubusercontent.com/pichuang/azure-sre-skills/main/scripts/install.sh && sh "$f" "$@"; s=$?; rm -f "$f"; exit "$s"' install.sh
   ```

   On Windows, in PowerShell:

   ```powershell
   irm https://raw.githubusercontent.com/pichuang/azure-sre-skills/main/scripts/install.ps1 | iex
   ```

   The macOS and Linux command downloads the installer to a new temporary file, runs it, and removes the file. It doesn't write to the current folder, and it stops if the download fails.

   The installer downloads the release for your OS and CPU, stops if the SHA256 checksum doesn't match, and prints `Installed azops <version>`. It doesn't change your `PATH`. If `azops` isn't on your `PATH` yet, the installer prints one line to add. Add it, then open a new terminal.

2. Sign in with [Azure CLI](https://learn.microsoft.com/cli/azure/install-azure-cli):

   ```text
   az login --tenant '<tenant-id>'
   ```

3. Run your first query. It prints the signed-in identity and the subscriptions you can read:

   ```text
   azops whoami --subscription '<subscription-id>'
   ```

4. Install the skills for GitHub Copilot CLI:

   ```text
   copilot plugin marketplace add pichuang/azure-sre-skills
   copilot plugin install azure-sre@pichuang
   ```

For installer options, upgrades, and uninstalling, see [Install azops](#install-azops).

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

## Install azops

`scripts/install.sh` (macOS, Linux) and `scripts/install.ps1` (Windows PowerShell 5.1 and PowerShell 7) take the same options, print the same messages apart from paths and option names, and use the same exit codes. Both install into your user profile.

| `install.sh` | `install.ps1` | What it does |
| --- | --- | --- |
| `--version <x.y.z>` | `-Version <x.y.z>` | Installs that release. The default is `latest`. |
| `--install-dir <dir>` | `-InstallDir <dir>` | Installs into that folder. The default is `~/.local/share/azops` or `%LOCALAPPDATA%\Programs\azops`. |
| `--with-plugin` | `-WithPlugin` | Also installs or updates the `azure-sre` plugin with GitHub Copilot CLI. |
| `--uninstall` | `-Uninstall` | Removes `azops`. |
| `--help` | `-Help` | Lists the options. |

On macOS or Linux, add the options to the end of the quick start command, after the last `install.sh`, so that it ends with `install.sh --version <x.y.z>`. On Windows, run the installer as a script block to pass options:

```powershell
& ([scriptblock]::Create((irm https://raw.githubusercontent.com/pichuang/azure-sre-skills/main/scripts/install.ps1))) -Version <x.y.z>
```

- **Upgrade:** run the installer again. It replaces the installed version and prints `Upgraded azops <old> -> <new>`. If the upgrade fails, or you stop it with Ctrl+C or `SIGTERM` before the new version is in the install folder, the previous version stays in place. Stopped after that, the new version stays, and on macOS and Linux the `azops` link points to it. This doesn't cover a process that is killed (`SIGKILL`) or a machine that loses power: run the installer again afterwards.
- **Uninstall:** run the installer with `--uninstall` or `-Uninstall`. It removes the install folder, and on macOS and Linux the `azops` link it created. If the install folder you name is itself a link or a junction, the installer stops with exit code 1 and removes nothing: name the folder it points to.
- **What the installer changes:** only the install folder and, on macOS and Linux, a link named `azops` in `~/.local/bin`. It leaves an existing file or link with that name alone. It never edits shell startup files or your `PATH`. On Windows there's no link, so the line it prints adds the install folder to your user `PATH`.
- **Checksums:** each release has `<asset>.sha256` files and a `SHA256SUMS` file. The installer compares the download with its `.sha256` file and stops on a mismatch, without changing the installed version.
- **Downloads:** the installer uses HTTPS only. On macOS and Linux it needs `curl`. It follows a redirect only to another HTTPS URL. To use a mirror, set `AZOPS_RELEASE_BASE_URL` to an `https://` URL. Each download stops after 600 seconds. On a slow connection, set `AZOPS_DOWNLOAD_TIMEOUT` to a larger number of seconds.

The installer reports failures with these exit codes: 2 for an invalid option, 3 for an unsupported OS or CPU, 4 when the release doesn't have the asset, 5 for a checksum mismatch, and 1 for other failures. The macOS and Linux command and `powershell -File install.ps1` exit with the code. Through `irm | iex` or a script block, `install.ps1` throws an error instead, so your PowerShell session stays open, and sets `$LASTEXITCODE` to the code.

Releases cover macOS, Linux (glibc), and Windows on x64 and Arm64.

## Try the preview commands

The `az-conn`, `az-check`, `az-run`, and `az-help` skills are a trial version. They work as slash commands and as plain questions. `/az-conn`, `/az-check`, and `/az-run` need no profile and only read from Azure; `/az-help` answers from its own page and runs no command. `/az-run` previews a script; it never runs one. It does write on your machine: it keeps the script in a temporary file while it runs and removes it afterwards.

1. Sign in with `az login`. If you installed `azops` 0.5.0 or later with the [quick start](#quick-start) and it's on your `PATH`, go to step 2: the skills use that copy when the plugin folder has none. Otherwise build `azops`. The build needs the .NET 10 SDK, and on macOS or Linux also PowerShell 7 (`pwsh`), because `build.sh` runs `build.ps1`; without PowerShell 7, use the two `dotnet` commands in [Build azops from source](#build-azops-from-source). The skills use the copy this builds inside the plugin folder; you don't need to add it to `PATH`. On macOS or Linux:

   ```bash
   bash .github/plugins/azure-sre/tools/azops/build.sh
   ```

   On Windows, in PowerShell:

   ```powershell
   .\.github\plugins\azure-sre\tools\azops\build.ps1
   ```

   The `az-conn`, `az-check`, and `az-run` skills have PowerShell steps for Windows, where the executable is `azops.exe`. CI runs `azops --help`, checks usage errors, and runs unit tests on Windows. The skill steps and preview commands haven't been run from Windows against Azure.

2. Start GitHub Copilot CLI with the plugin folder from your clone, without installing it. The same line works in PowerShell:

   ```bash
   copilot --plugin-dir "$PWD/.github/plugins/azure-sre"
   ```

   When Copilot asks for permission to run `azops`, allow it. `/az-conn` and `/az-check` run no other Azure queries, and `/az-help` runs no command. `/az-run` also runs `mktemp`, `chmod`, `rm`, and `rmdir`, and writes one file, to keep the script in a private temporary folder while it previews it. To use Claude Code instead, see [Use the preview commands in Claude Code](#use-the-preview-commands-in-claude-code).

   In non-interactive mode (`copilot -p`), nobody can answer a permission request, so a command that needs one is refused with `Permission denied because no interactive user response was available`. Allow `azops` and nothing else, and give the resource by name:

   ```bash
   copilot --plugin-dir "$PWD/.github/plugins/azure-sre" --allow-tool 'shell(azops:*)' -p '/az-check <resource-name>'
   ```

   Use one rule, for the copy you use: `shell(azops:*)` is for the copy on `PATH`. For the copy in the plugin folder, write `shell(<plugin folder>/tools/azops/out/azops:*)` in its place. Don't use `--allow-all` or `--allow-all-tools`: they allow every other command too.

   A full resource ID needs one more option. Copilot CLI reads an argument that starts with `/` as a file path, and a resource ID (`/subscriptions/...`) is one, so the command is refused unless you add `--allow-all-paths`:

   ```bash
   copilot --plugin-dir "$PWD/.github/plugins/azure-sre" --allow-tool 'shell(azops:*)' --allow-all-paths -p '/az-check <resource-id>'
   ```

   `--allow-all-paths` removes every path limit of the session, not only the one on this argument: whatever the session is allowed to run can then read and write files anywhere your account can, outside the working folder too. Use it only in a controlled environment, such as a CI job or a container that holds nothing else. Otherwise give a name, or use interactive mode and approve the command when Copilot asks.

   This was tested with Copilot CLI 1.0.129 on macOS, for one `azops check` command. `/az-run` runs more commands than `azops` and wasn't tested in non-interactive mode. When Copilot refuses the command for lack of this permission, the installed copy isn't the cause: installing `azops` again changes nothing.

3. Type one of the [commands](#commands), or ask in your own words.

Each answer of `/az-conn`, `/az-check`, and `/az-run` has five parts: conclusion, basis, what is still unknown, next steps, and total time. Total time is how long the `azops` command ran, not only the time Azure took; the assistant needs more time than that to answer. A source that wasn't logged, wasn't evaluated, was denied, or failed is reported as such and never as "not blocked" or "healthy".

What to expect:

- Addresses, names, resource IDs, ports, and time ranges may use letters, digits, and `/ . _ - ( )` only. A value with any other character isn't run, and the skill asks for it again. Write IP addresses without leading zeros.
- The `az-conn`, `az-check`, and `az-run` skills use a copy of `azops` only when `azops preview-capability` exits with code 0 and prints exactly `azure-sre-preview-7`. They try the plugin folder first and `PATH` second, and stop only if neither copy passes. They don't fall back to other queries. The first time, and after you update the plugin, run the build in step 1 or install the latest release with the [quick start](#quick-start).
- If you name a protocol (TCP, UDP, or ICMP), `/az-conn` answers from records of that protocol only.
- `/az-check` ends with a security part: Defender for Cloud assessments and alerts, Azure Policy states, and counts of role assignments, read after the health result is final. For a storage account, a key vault, an App Service app, and an Azure SQL server or database, it also checks the resource's own settings, such as HTTPS only, minimum TLS version, network rules, and audit logs, without reading any secret. For a virtual machine, a network interface, and a public IP address, it reads the NSGs of the subnet and the network interface and says what the NSG settings allow from the Internet; it doesn't say whether a connection can be made. It reports what was read and what wasn't; it never says a resource is secure or compliant, and it gives no score. A source that returned nothing is reported as not checked, because the cause can be a missing permission. It hasn't been tested with a sign-in that has less than Owner on the subscription; when sources return nothing, ask a subscription administrator whether the sign-in has Reader or Security Reader there.
- `/az-check` reads the resource itself. Ask for its child resources too, such as VM extensions, and the skill adds `--children`. That reads the whole resource group, so the change period then covers one day at most.
- `/az-check` reports the latest change record and the latest write in the Activity Log as two separate sentences. The account on a change record is where the record is filed; it doesn't show who made the change.
- `/az-run` only supports Azure VMs. For another kind of resource, such as an Azure Arc machine, it says what it found, and it still reports the script's risk category.
- Three sets of subscriptions aren't the same thing. The subscriptions your sign-in can read are the widest set. The subscriptions searched are the ones a name or an address was looked up in: all of the first set, or the one you named. The subscriptions an answer can name are those whose display names could be listed; when they couldn't, the answer gives the number only. The JSON output of `azops` has the subscription ID of each resource it names, not a list of every subscription searched.
- If a source fails or the 150-second time limit passes, the answer starts by saying it isn't final. Ask again and allow up to 10 minutes, or use a shorter time range.
- `/az-run` reports the script's line count, size, SHA-256, and risk categories. It never shows the script text. It keeps the script in a private temporary folder outside the repository and removes it afterwards; if it can't, it tells you where the file is.
 See the [azops reference](.github/plugins/azure-sre/tools/azops/README.md#preview-commands-conn-check-run).

### Use the preview commands in Claude Code

The plugin has no Claude Code manifest, so load its folder for one session. Build `azops` first, as in step 1 above:

```bash
claude --plugin-dir "$PWD/.github/plugins/azure-sre"
```

Claude Code lists the commands with the plugin's name in front: `/azure-sre:az-conn`, `/azure-sre:az-check`, `/azure-sre:az-run`, and `/azure-sre:az-help`.

Claude Code asks before it runs each shell command. To let `/az-conn` and `/az-check` run without a question, allow the three read-only subcommands they use, and not the whole executable. Put this in `.claude/settings.local.json` in the folder where you start Claude Code, and replace `<plugin-path>` with the absolute path of `.github/plugins/azure-sre` in your clone:

```json
{
  "permissions": {
    "allow": [
      "Bash('<plugin-path>/tools/azops/out/azops' preview-capability)",
      "Bash('<plugin-path>/tools/azops/out/azops' conn *)",
      "Bash('<plugin-path>/tools/azops/out/azops' check *)"
    ]
  }
}
```

The skills call `azops` by that full path inside single quotes, so the rules have the quotes too. Each rule covers one subcommand of that one executable. They don't cover `az`, another copy of `azops`, a command joined with `&&` or `|`, or the other subcommands: `runcmd` and `net-path` send commands to VMs, so Claude Code still asks before it runs them.

These rules were tried with Claude Code 2.1 on macOS, in `claude -p` with no other settings: `/az-check` and a plain-language `/az-conn` question ran with no command refused, and `azops runcmd --help` and `azops net-path --help` were refused. They haven't been tried on Linux or Windows, and on Windows the executable is `azops.exe`, so the rules need that name. If Claude Code still asks, approve each command as it comes; don't widen the rule to every argument.

`/az-run` needs more than those rules, because it keeps the script in a private temporary folder while it previews it:

| Step | What Claude Code asks to run |
| --- | --- |
| Make the folder | `mktemp` and `chmod`, in one command with `cd` and `pwd` |
| Write the script | A file named `script.txt` in that folder, outside your project, written with the file tool |
| Limit the file | `chmod` |
| Preview | `azops run` |
| Clean up | `rm` and `rmdir` |

None of these is in the settings above, on purpose: a rule that allows `rm` or `chmod` for every path is wider than these commands need. With `claude -p` and only the settings above, `/az-run` stopped at the first step in our test, before the preview, and said so. `/az-run` hasn't been tried in an interactive session of Claude Code: we expect it to ask for each step in the table, and the skill tells it to report where the script file is when the cleanup is refused, but neither was observed.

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

Use the offline install package to install `azops` and the `azure-sre` plugin without a network connection. Put [Azure CLI](https://learn.microsoft.com/cli/azure/install-azure-cli) (`az`) and [GitHub Copilot CLI](https://docs.github.com/en/copilot/how-tos/copilot-cli/install-copilot-cli) (`copilot`) on `PATH` beforehand. The package doesn't include or download either CLI.

### Download the archive

Download one archive for your OS and CPU from the [releases page](https://github.com/pichuang/azure-sre-skills/releases), plus its matching `<archive>.sha256` file. Each archive is approximately 45 MB. Copy both files to the target machine.

| OS | Archive |
| --- | --- |
| macOS | `azure-sre-offline-osx-arm64.tar.gz` or `azure-sre-offline-osx-x64.tar.gz` |
| Linux (glibc) | `azure-sre-offline-linux-x64.tar.gz` or `azure-sre-offline-linux-arm64.tar.gz` |
| Windows | `azure-sre-offline-win-x64.zip` or `azure-sre-offline-win-arm64.zip` |

### Verify and extract the archive

Verify the archive before you extract it. Replace `<archive>` with the downloaded filename. Compare the hash with the 64 hexadecimal characters at the start of `<archive>.sha256`; stop if they differ.

- macOS: `shasum -a 256 '<archive>'`
- Linux: `sha256sum '<archive>'`
- Windows (PowerShell): `Get-FileHash -Algorithm SHA256 -LiteralPath '<archive>'`

On macOS or Linux, extract to a new directory. If `offline-install` already exists, choose another name:

```bash
mkdir offline-install && tar -xzf '<archive>' -C offline-install
```

On Windows, use **Extract All** and select a new destination directory.

### Run the installer

Open the extracted `azure-sre-offline-<rid>` folder and run:

- macOS or Linux: `sh install.sh`
- Windows (PowerShell): `powershell -ExecutionPolicy Bypass -File .\install.ps1`

The installer in the package installs only from the `payload` folder next to it and never downloads anything. If that folder is missing or incomplete, it stops with exit code 4. The installer verifies the payload and registers the plugin from the install folder. Keep the install folder: Copilot CLI loads the plugin from that location. You can delete the extracted package after installation, or keep it to run the uninstaller. Run `copilot plugin list` to check that `azure-sre@pichuang` is enabled, and `copilot skill list` to check that the ten skills are available. The skills still need access to the model and Azure endpoints to run diagnostics.

The routing instructions are in the install folder, at `.github/plugins/azure-sre/instructions/azure-sre.instructions.md`. Copy that file to `.github/instructions/` in the repository or workspace where you run Copilot, or [configure Copilot CLI to load it from the install folder](#add-the-routing-instructions). With either method, [add the personal lessons folder separately](#add-the-routing-instructions) to load saved lessons. The default install folder is `${XDG_DATA_HOME:-$HOME/.local/share}/azops` on macOS and Linux and `%LOCALAPPDATA%\Programs\azops` on Windows.

The package doesn't include Azure CLI extensions. If you need the `resource-graph` or `log-analytics` extension, download its `.whl` file from the [Azure CLI extension index](https://learn.microsoft.com/en-us/cli/azure/azure-cli-extensions-list) on a connected machine, copy it over, and run `az extension add --source '<path-to-whl>'`.

If `copilot` is missing, the installer installs `azops` without registering the plugin. Install Copilot CLI separately, then rerun the installer or use the two commands it prints. If `az` is missing, the installer explains that `azops` and the skills need Azure CLI to sign in. A missing CLI alone doesn't cause the install to fail.

If a marketplace named `pichuang` is registered from GitHub or another folder, the installer leaves that registration alone, installs `azops`, and exits with code 1. To switch to this package's plugin, run these three commands in order:

1. `copilot plugin uninstall azure-sre@pichuang`
2. `copilot plugin marketplace remove pichuang`
3. Rerun the exact command printed by the installer: `sh '<package-dir>/install.sh' --install-dir '<install-dir>'` on macOS or Linux, or `powershell -ExecutionPolicy Bypass -File '<package-dir>\install.ps1' -InstallDir '<install-dir>'` on Windows.

To upgrade, run the installer from a newer offline package. To uninstall, run `sh install.sh --uninstall` or `powershell -ExecutionPolicy Bypass -File .\install.ps1 -Uninstall` from an extracted package. Include your install directory if you used a custom one. The installer removes the owned installation and its local marketplace registration, and leaves registrations from other locations alone.

If `copilot` is missing or fails during the uninstall, the installer still removes `azops` and prints how to remove the registration that is left. When `copilot` failed, it exits with code 1. Check where the registration comes from before you remove it:

1. Run `copilot plugin marketplace list`.
2. Only if it shows `pichuang (Local: <install folder>)`, with the folder that was just removed, run `copilot plugin marketplace remove --force pichuang`.

`--force` removes whatever marketplace is named `pichuang`, together with its plugins. If the list shows another source or no `pichuang` marketplace, or you can't check, don't use `--force`.

The quick start installer replaces an offline install, and the installer of an offline package replaces an online one. The quick start installer first removes the local marketplace registration. If it then fails or is stopped before the new version is in the install folder, the offline install stays, and the installer prints the two commands that register it again. If `copilot` is missing, the registration stays, and the installer ends with the same check and `--force` command.

The offline install was run on macOS Arm64. The release workflow's `install` job runs the Linux x64 and Windows x64 offline installs. The `osx-x64`, `linux-arm64`, and `win-arm64` packages are cross-compiled and aren't run. The separate `azure-sre-skills-<sha>.tar.gz` is a source archive and contains no executables.

## Verify the installation

```bash
copilot plugin list
copilot skill list
```

Confirm that `azure-sre` is enabled in the plugin list. In the skill list, check that the ten names under [Skills](#skills) appear under the **Plugin** source. If you already have a personal skill with the same name, keep it and check which source Copilot displays.

## Add the routing instructions

The plugin installs the skills but doesn't load the routing table. In the benchmark, the routing table raised correct skill selection on open-ended questions from 3/8 to 8/8.

To load routing for one repository or workspace, copy [`azure-sre.instructions.md`](.github/plugins/azure-sre/instructions/azure-sre.instructions.md) to its `.github/instructions/` folder. This loads routing, not personal lessons. For an offline install, use the installed copy instead of downloading it:

```bash
mkdir -p .github/instructions
sh -c 'set -C; if [ -e "$2" ] || [ -L "$2" ]; then echo "$2 already exists; not replaced" >&2; exit 1; fi; f="$(mktemp "$2.XXXXXX")" || exit; curl --proto "=https" --proto-redir "=https" -fsSLo "$f" "$1" && chmod 644 "$f" && ln "$f" "$2"; s=$?; rm -f "$f"; exit "$s"' sh https://raw.githubusercontent.com/pichuang/azure-sre-skills/main/.github/plugins/azure-sre/instructions/azure-sre.instructions.md .github/instructions/azure-sre.instructions.md
```

The command downloads to a new temporary file in the same folder, then gives it the final name only if nothing has that name. It stops without writing if `azure-sre.instructions.md` already exists as a file, a folder, a link, or anything else. If it reports that the file exists, compare your copy with the [published file](.github/plugins/azure-sre/instructions/azure-sre.instructions.md) and merge the changes yourself. To replace your copy instead, delete it, then run the command again.

For Copilot CLI, add the personal lessons folder to `COPILOT_CUSTOM_INSTRUCTIONS_DIRS`, even if you've already copied the routing file. If you haven't copied the routing file, you can add its folder to the same variable. Use absolute directory paths separated by commas, not colons:

| What to load | Directory |
| --- | --- |
| Personal lessons | `<copilot-home>/azure-sre/learned` |
| Routing from the GitHub marketplace install | `<copilot-home>/installed-plugins/pichuang/azure-sre/instructions` |
| Routing from an offline install | `<install-dir>/.github/plugins/azure-sre/instructions` |

`<copilot-home>` is `COPILOT_HOME` when set and nonempty, otherwise the `.copilot` folder in your home directory (for example, `%USERPROFILE%\.copilot` on Windows). Run the line for your shell to add the personal lessons folder while keeping any existing entries:

Bash or Zsh:

```bash
export COPILOT_CUSTOM_INSTRUCTIONS_DIRS="${COPILOT_CUSTOM_INSTRUCTIONS_DIRS:+$COPILOT_CUSTOM_INSTRUCTIONS_DIRS,}${COPILOT_HOME:-$HOME/.copilot}/azure-sre/learned"
```

PowerShell:

```powershell
$env:COPILOT_CUSTOM_INSTRUCTIONS_DIRS = (@($env:COPILOT_CUSTOM_INSTRUCTIONS_DIRS, (Join-Path $(if ($env:COPILOT_HOME) { $env:COPILOT_HOME } else { Join-Path $HOME '.copilot' }) 'azure-sre/learned')) | Where-Object { $_ }) -join ','
```

Set the variable before starting Copilot CLI. If you want it set in future terminals, add the line to your shell profile yourself. Run `copilot instruction list` to check for `azure-sre.instructions.md` and, after saving a lesson, `azure-sre-learned.instructions.md`.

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
| `az-conn`, `az-check`, `az-run` | Use `Reader` on the subscriptions that hold the resources; it covers Resource Graph, Resource Health, the Activity Log, alerts, and diagnostic settings. For `/az-conn`, add `Log Analytics Reader` on the workspaces that hold the firewall and Traffic Analytics logs. Effective routes and effective NSG rules need the `effectiveRouteTable/action` and `effectiveNetworkSecurityGroups/action` permissions on the NIC, which `Reader` doesn't include; without them `/az-conn` reports those two sources as denied and still answers from the logs. Names for the callers in `/az-check` come from Microsoft Graph, which needs a Microsoft Graph permission to read directory objects; that is granted apart from Azure roles, and `Reader` doesn't include it. Without it, IDs are shown and nothing else in the answer changes. |
| `azops` | Use `Reader` on the target Azure resources. To query firewall or other logs, add `Log Analytics Reader` on the workspace. |
| `azure-daily-ops` | Use `Reader` on the target subscription or resource group and `Log Analytics Reader` for logs. For costs, backups, or Key Vault metadata, use `Cost Management Reader`, `Backup Reader`, or `Key Vault Reader` at the appropriate scope. |
| `azure-net-debug` | Use `Reader` on the target network resources and `Log Analytics Reader` on the workspace. Effective routes, effective NSGs, and Network Watcher may require additional permissions for specific diagnostic actions. |
| `azure-resource-investigate` | Use `Reader` on the target resources and their dependencies. Use `Monitoring Reader` for the subscription Activity Log or `Log Analytics Reader` for workspace logs, according to scope. |
| `entra-signin-debug` | Use `Log Analytics Reader` on the workspace for exported sign-in logs and Entra `Reports Reader` for tenant sign-in reports. For Conditional Access details, follow your organization's rules for using Entra `Security Reader` or work with someone who already has access. Microsoft Graph requires separate approved API permissions. |

### Build azops from source

`azops` is a .NET 10 console application included in this repository. Installing the plugin doesn't install it. Use the [quick start](#quick-start) to install a release, or build it with the .NET 10 SDK. These commands are the same on macOS, Linux, and Windows. Run them from the repository root:

```text
dotnet test .github/plugins/azure-sre/tools/azops/tests/AzOps.Tests.csproj -c Release
dotnet publish .github/plugins/azure-sre/tools/azops/AzOps.csproj -c Release -o .github/plugins/azure-sre/tools/azops/out
```

`dotnet publish` writes a self-contained `azops` (`azops.exe` on Windows) for your OS and CPU. Add `.github/plugins/azure-sre/tools/azops/out` to `PATH`. With PowerShell 7, `pwsh .github/plugins/azure-sre/tools/azops/build.ps1` runs both steps. See the [azops tool reference](.github/plugins/azure-sre/tools/azops/README.md). If you haven't installed the tool, use the [Azure CLI steps](.github/plugins/azure-sre/skills/azops/SKILL.md#use-azure-cli-without-azops).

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
| [`update-skill`](.github/plugins/azure-sre/skills/update-skill/SKILL.md) | Saves one approved lesson without a checkout, or promotes it to a skill or routing edit with a regression case on request | A skill picked the wrong workflow, ran the wrong query, or repeated the same queries |

## Configure your environment

1. Copy [`example.md`](.github/plugins/azure-sre/profiles/example.md) to a private directory outside the repository. Enter the tenant, subscription, resource group, and Log Analytics workspace you need to query.
2. When you start a diagnosis, provide only the values you need or ask the assistant to read the private profile. Keep passwords, tokens, and private keys out of the repository, profile templates, and conversations.
3. To use `azops fw-deny` or `azops changes`, copy [`azops.example.json`](.github/plugins/azure-sre/profiles/azops.example.json). Fill it in and save it at `~/.config/azops/profile.json`, or point to the private file with `AZOPS_PROFILE` or `--profile`. Use the Markdown template as a reference. `azops` reads the JSON profile.

## Keep the plugin and azops at the same version

The plugin (the skills) and `azops` are updated separately, and `/az-conn`, `/az-check`, and `/az-run` need the two to match. Each of them runs `azops preview-capability` before anything else and uses a copy only when it prints the ID the skill expects (`azure-sre-preview-7` for 0.5.0).

| What you updated | What you see | What to do |
| --- | --- | --- |
| The plugin only; `azops` is still 0.4.0 | The command stops before it runs a query. It names the copies it tried and what each printed (an older capability ID), and gives the install commands. | Install `azops` again with the [quick start](#quick-start), or build it from source. |
| `azops` only; the plugin is still 0.4.0 | The same stop, the other way round: the older skill expects the older capability ID and the new `azops` prints `azure-sre-preview-7`. | Update the plugin: `copilot plugin update azure-sre@pichuang`, or pull your clone. |

If the command still stops after you installed `azops`, don't install it again. Compare what `azops preview-capability` prints with the ID the command says it expects. When they differ, the other side is the one to update, or the release with the matching `azops` isn't published yet, and then you build from source. When they are the same, another copy is found first: the copy in the plugin folder is tried before the one on `PATH`, and the command names each copy it tried.

## Keep the skills up to date

After you correct an Azure answer, run `update-skill` in the same conversation. Copilot shows you the proposed lesson and saves it locally only after you approve. You don't need a checkout. New sessions load saved lessons only if you [configure the personal lessons folder](#add-the-routing-instructions); copying the routing file doesn't configure it. If the folder isn't configured, `update-skill` shows you how to add it without editing your shell settings.

To review or change lessons, open `<copilot-home>/azure-sre/learned/azure-sre-learned.instructions.md` in an editor. Edit or delete an entry, or delete the file to remove all lessons. Keep the lessons folder outside the plugin and `azops` install folders, including when you choose a custom install folder. Upgrades and uninstalls leave it alone. Even after uninstalling the plugin, Copilot CLI still loads the file if the folder remains in `COPILOT_CUSTOM_INSTRUCTIONS_DIRS`. Remove that entry to stop loading lessons without deleting them.

To promote a lesson upstream, use a checkout you own, such as a fork:

1. Fork this repository and clone it, or use an existing checkout. Set `AZURE_SRE_SKILLS_DIR` to the checkout path.
2. Ask Copilot to "promote this lesson." It edits one skill or the routing table, adds a line to `tests/regressions.tsv`, and shows you the diff. Approve the changes before Copilot commits.
3. [Test the checkout's skills and routing](.github/plugins/azure-sre/skills/update-skill/SKILL.md#promote-a-lesson-upstream-1) in a separate terminal, without loading your local lessons or a workspace routing copy.
4. To use the change from your fork, push it and add the fork with `copilot plugin marketplace add <owner>/azure-sre-skills`. Pick up later changes with `copilot plugin update`; if you copied the routing file, update that copy separately. Keep the local lesson until you've confirmed that your normal Copilot session loads the promoted change, then review and approve its removal separately.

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
|   |-- skills/
|   |   |-- az-check
|   |   |-- az-conn
|   |   |-- az-help
|   |   |-- az-run
|   |   |-- azops
|   |   |-- azure-daily-ops
|   |   |-- azure-net-debug
|   |   |-- azure-resource-investigate
|   |   |-- entra-signin-debug
|   |   `-- update-skill
|   `-- workflows/
|       |-- ci.yml
|       `-- release.yml
|-- .gitignore
|-- Agents.md
|-- global.json
|-- LICENSE
|-- README.md
|-- scripts/
|   |-- install.ps1
|   |-- install.sh
|   |-- package-azops.cs
|   `-- package-offline.sh
`-- tests/
    |-- Release.Tests/
    `-- regressions.tsv
```

## Known limitations

- The plugin's diagnostic workflows are read-only. `update-skill` saves approved lessons locally and edits a checkout only when you ask to promote a lesson. The diagnostic workflows don't run VM Run Command. The bundled `azops` CLI also has commands that authorized operators can run separately, outside the plugin's read-only workflows.
- When you bring your own key (BYOK) through `providers.json`, Copilot CLI can send more than the 128 tools the Azure Responses API accepts. Use `COPILOT_PROVIDER_*` environment variables instead, such as `COPILOT_PROVIDER_TYPE=openai`, `COPILOT_PROVIDER_BASE_URL`, and `COPILOT_PROVIDER_WIRE_API=responses`. Check that `COPILOT_PROVIDERS_CONFIG` doesn't point to another configuration file. If you still exceed the limit, disable tools or MCP servers you don't need for the session.
- Accuracy in the benchmark was about 0.6 to 0.7. Review the evidence and verify the results before acting.
- `azops` releases cover macOS, Linux, and Windows on x64 and Arm64. Linux builds need glibc, so musl-based distributions such as Alpine aren't supported. They also need the libraries that every self-contained .NET app needs, such as ICU, OpenSSL, `libgcc`, and `libstdc++`. See the [.NET dependencies on Linux](https://learn.microsoft.com/dotnet/core/install/linux-scripted-manual#dependencies). Release 0.3.0 and earlier have no `azops` binaries.
- The `azops` installers don't change your `PATH` or shell startup files. They print the line to add.
- `azops --auth sp` reads the certificate from macOS Keychain and works only on macOS. On Linux and Windows, it stops with a message that says to use `--auth cli` after `az login`.
- The entries under `.github/skills/` are symbolic links. A Windows checkout can turn them into text files, depending on your Git for Windows symlink settings. Installing the plugin doesn't use these links. To copy skills by hand, copy from `.github/plugins/azure-sre/skills/`.
- CI builds, tests, and installs `azops` on GitHub-hosted Linux, macOS, and Windows runners, one CPU architecture each. The release build for the other architecture of each OS is cross-compiled and isn't run before it's published.
