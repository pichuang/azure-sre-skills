# Contribute to Azure SRE Skills

## Repository layout

```text
.
|-- .github/
|   |-- plugin/marketplace.json
|   |-- plugins/azure-sre/
|   |   |-- plugin.json
|   |   |-- README.md
|   |   |-- CHANGELOG.md
|   |   |-- LICENSE
|   |   |-- instructions/
|   |   |-- profiles/
|   |   |-- skills/
|   |   `-- tools/azops/
|   |-- skills/                 (relative symlink index)
|   `-- workflows/              (ci.yml, release.yml)
|-- Agents.md
|-- global.json                 (selects the .NET 10 SDK)
|-- LICENSE
|-- README.md
|-- scripts/
|   |-- install.sh              (azops installer for macOS and Linux)
|   |-- install.ps1             (azops installer for Windows)
|   |-- package-azops.cs        (builds the azops and offline install archives)
|   `-- package-offline.sh      (builds the source archive)
`-- tests/
    |-- Release.Tests/          (installer, packager, and build script tests)
    `-- regressions.tsv
```

## Add a skill

1. Create `.github/plugins/azure-sre/skills/<name>/SKILL.md`. Keep references and examples in the same skill directory.
2. Add `.github/skills/<name>` as a relative symlink to `../plugins/azure-sre/skills/<name>`. Check that Git records mode `120000`.
3. List the skill in `README.md` and update the routing instructions if a new question type needs a route.

Keep skill workflows read-only against Azure. `update-skill` saves user-approved lessons in the user's local lessons file and can edit a checkout only when asked to promote a lesson. Never save or promote a lesson that relaxes read-only, scope, or approval rules. Use placeholders such as `<tenant-id>` and `<subscription-id>` in docs and examples. Keep real IDs, IP addresses, and internal names out of the repository.

Write commit messages in English.

## Change azops, the installers, or the build

Write tools and tests in .NET 10. Use PowerShell, written to run in PowerShell 7, only where .NET doesn't fit. `scripts/install.sh` is the one POSIX `sh` script, because a new macOS or Linux machine has neither. Don't add Bash scripts.

- Keep `scripts/install.sh` and `scripts/install.ps1` in step: the same options, defaults, messages, and exit codes. `tests/Release.Tests` compares them.
- Each installer has one mode line, `mode=online` in `install.sh` and `$script:AzOpsInstallMode = 'online'` in `install.ps1`. Keep it exactly once. `scripts/package-azops.cs` changes it to offline in the copies that go into an offline archive, and `--check` compares those copies with the scripts in the checkout. The online installers never look for a package next to them, and the offline copies never download.
- The installers write only to the install folder and the `azops` link in `~/.local/bin`. Don't make them edit shell startup files, `PATH`, or anything else the user owns. Print the line for the user to add instead.
- Keep build settings in `AzOps.csproj` and `build.ps1`. `build.sh` only forwards to `build.ps1`.
- When you change the supported runtime identifiers, update `AzOps.csproj`, `build.ps1`, `scripts/package-azops.cs`, and `.github/workflows/release.yml` together.

Run both test projects before you open a pull request:

```text
dotnet test .github/plugins/azure-sre/tools/azops/tests/AzOps.Tests.csproj -c Release
dotnet test tests/Release.Tests -c Release
```

`tests/Release.Tests` runs the installers against a fake release served from `127.0.0.1`. It skips the tests for a shell that isn't on your machine. CI runs them on Linux, macOS, and Windows.

## Release a version

Version numbers follow [Semantic Versioning 2.0.0](https://semver.org/spec/v2.0.0.html). While the version is `0.y.z`, bump MINOR for new skills or changes that break how people install or call the plugin, and PATCH for fixes and documentation.

The release workflow (`.github/workflows/release.yml`) builds `azops` for every supported runtime identifier and checks the archives. On macOS, Linux, and Windows, it tests the online installer against a local server and the offline package with outbound access blocked. A pushed `v*` tag also attaches the assets to a draft release. Every other run is a rehearsal: it does the same work and keeps the assets as the workflow artifact `release-assets`, and it can't write to a tag or a release.

### Prepare

1. Set the same version in `.github/plugins/azure-sre/plugin.json` and in the `azure-sre` entry of `.github/plugin/marketplace.json`.
2. Rename the `Unreleased` heading in `.github/plugins/azure-sre/CHANGELOG.md` to the version.
3. Open a pull request with these changes. Changing `plugin.json` starts a rehearsal on the pull request.

### Rehearse

A rehearsal runs for a pull request that changes the release workflow, `scripts/`, `global.json`, the two version files, `AzOps.csproj`, `build.ps1`, or `build.sh`. To rehearse a commit that is already on `main`, start the workflow by hand:

```text
gh workflow run release.yml --ref main
```

A rehearsal passes when every job except `publish` is green; `publish` is skipped. To install the rehearsed assets on your own machine, download them and run the install test against them. The test serves the files from `127.0.0.1`, runs the installer for your OS, and starts the installed `azops`:

```bash
gh run download <run-id> -n release-assets -D dist
AZOPS_TEST_RELEASE_DIR="$PWD/dist" AZOPS_TEST_RELEASE_VERSION=v<version> dotnet test tests/Release.Tests -c Release --filter FullyQualifiedName~InstallsAndRunsARealBuild
```

```powershell
gh run download <run-id> -n release-assets -D dist
$env:AZOPS_TEST_RELEASE_DIR = (Resolve-Path ./dist).Path
$env:AZOPS_TEST_RELEASE_VERSION = 'v<version>'
dotnet test tests/Release.Tests -c Release --filter FullyQualifiedName~InstallsAndRunsARealBuild
```

`AZOPS_TEST_RELEASE_DIR` must be a full path: the tests run from their build folder, so they stop when the path is relative. One test passes for each installer your OS has; the others are reported as skipped.

To rehearse the offline install, use the same downloaded `dist` folder. Put GitHub Copilot CLI 1.0.129 on `PATH` without signing in, then build `tests/Release.Tests` before blocking outbound access. Set `AZOPS_TEST_OFFLINE_DIR` to the absolute `dist` path and `AZOPS_TEST_RELEASE_VERSION` to `v<version>`. Run:

```text
dotnet test tests/Release.Tests -c Release --no-build --filter FullyQualifiedName~OfflinePackageInstallsWithTheNetworkBlocked
```

On macOS, the test applies `sandbox-exec` to the install scenario. On Linux, run the command in a network namespace that has only loopback. On Windows, use the release workflow's outbound firewall rules and cleanup step. The test stops if the test process or installer shell can reach GitHub. Expect one install on macOS or Linux and two on Windows (PowerShell 7 and Windows PowerShell 5.1).

### Release

1. Merge the pull request. Check that the rehearsal for the merged commit passed, or start one by hand and wait for it.
2. Tag that commit on `main` as `v<version>` and push the tag. The workflow checks that the tag matches both version fields, runs the same jobs as the rehearsal, and attaches the assets to a draft release.
3. Check that the workflow is green and the draft has 27 files: six `azops-<rid>` archives and their `.sha256` files, six `azure-sre-offline-<rid>` install archives and their `.sha256` files, `SHA256SUMS` for those 12 archives, and `azure-sre-skills-<sha>.tar.gz` with its own `.sha256`.
4. Wait until every job of the workflow run has finished, and of any second run for the tag: a run replaces the draft's assets one at a time. Then replace the draft's notes with the changelog entry and publish the release by hand. `scripts/install.sh` and `scripts/install.ps1` install the latest published release.
5. Install from the published release on one machine with the command in `README.md`, and run `azops --help`.

### When a release fails

- **A job fails before `publish`.** Nothing was written. If the cause is the runner or the network, run the failed jobs again. If the cause is in the repository, fix it on `main` and release the next PATCH version. Don't move the tag to another commit.
- **The draft is wrong.** Delete the draft, fix the cause on `main`, and release the next PATCH version. A second run for the same tag replaces the assets of a draft, so running the workflow again is enough when only an upload failed.
- **A published release is wrong.** Publish a new version. The workflow never changes a published release: it stops when the tag's release is already published.
- **`package-azops.cs --check` reports a problem.** It names the asset and what is wrong with it, such as an entry whose checksum doesn't match, a missing `VERSION`, or an executable built for another platform. Fix the build or the packager; don't edit an archive or its `.sha256` file by hand.
- **Packaging stops because a file names a folder of the build machine.** A Release build maps the project folder away with `PathMap` in `AzOps.csproj`. Find what recorded the path and map it there.
