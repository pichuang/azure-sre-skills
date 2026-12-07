# Contribute to Azure SRE Skills

## Repository layout

```text
.
|-- .claude-plugin/marketplace.json
|-- .github/
|   |-- plugin/marketplace.json
|   |-- plugins/azure-sre/
|   |   |-- .claude-plugin/plugin.json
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
