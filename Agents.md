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
|   `-- skills/                 (relative symlink index)
|-- Agents.md
|-- LICENSE
|-- README.md
|-- scripts/package-offline.sh
`-- tests/regressions.tsv
```

## Add a skill

1. Create `.github/plugins/azure-sre/skills/<name>/SKILL.md`. Keep references and examples in the same skill directory.
2. Add `.github/skills/<name>` as a relative symlink to `../plugins/azure-sre/skills/<name>`. Check that Git records mode `120000`.
3. List the skill in `README.md` and update the routing instructions if a new question type needs a route.

Keep skill workflows read-only against Azure. `update-skill` can edit a local checkout. Use placeholders such as `<tenant-id>` and `<subscription-id>` in docs and examples. Keep real IDs, IP addresses, and internal names out of the repository.

Write commit messages in English.

## Release a version

Version numbers follow [Semantic Versioning 2.0.0](https://semver.org/spec/v2.0.0.html). While the version is `0.y.z`, bump MINOR for new skills or changes that break how people install or call the plugin, and PATCH for fixes and documentation.

1. Set the same version in `.github/plugins/azure-sre/plugin.json` and in the `azure-sre` entry of `.github/plugin/marketplace.json`.
2. Rename the `Unreleased` heading in `.github/plugins/azure-sre/CHANGELOG.md` to the version.
3. After the change is on `main`, tag it `v<version>`, run `bash scripts/package-offline.sh`, and attach both files in `dist/` to a GitHub release. Use the changelog entry as the release notes.
