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
|   |-- package-azops.cs        (builds the release archives)
|   `-- package-offline.sh
`-- tests/
    |-- Release.Tests/          (installer, packager, and build script tests)
    `-- regressions.tsv
```

## Add a skill

1. Create `.github/plugins/azure-sre/skills/<name>/SKILL.md`. Keep references and examples in the same skill directory.
2. Add `.github/skills/<name>` as a relative symlink to `../plugins/azure-sre/skills/<name>`. Check that Git records mode `120000`.
3. List the skill in `README.md` and update the routing instructions if a new question type needs a route.

Keep skill workflows read-only against Azure. `update-skill` can edit a local checkout. Use placeholders such as `<tenant-id>` and `<subscription-id>` in docs and examples. Keep real IDs, IP addresses, and internal names out of the repository.

Write commit messages in English.

## Change azops, the installers, or the build

Write tools and tests in .NET 10. Use PowerShell, written to run in PowerShell 7, only where .NET doesn't fit. `scripts/install.sh` is the one POSIX `sh` script, because a new macOS or Linux machine has neither. Don't add Bash scripts.

- Keep `scripts/install.sh` and `scripts/install.ps1` in step: the same options, defaults, messages, and exit codes. `tests/Release.Tests` compares them.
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

1. Set the same version in `.github/plugins/azure-sre/plugin.json` and in the `azure-sre` entry of `.github/plugin/marketplace.json`.
2. Rename the `Unreleased` heading in `.github/plugins/azure-sre/CHANGELOG.md` to the version.
3. After the change is on `main`, tag it `v<version>` and push the tag. The release workflow checks that the tag matches both version fields, builds `azops` for every supported runtime identifier, and attaches the archives, their `.sha256` files, `SHA256SUMS`, and the offline package to a draft release.
4. Replace the draft's notes with the changelog entry and publish the release. `scripts/install.sh` and `scripts/install.ps1` install the latest published release. The workflow stops if the tag's release is already published, so to replace assets, publish a new version.
