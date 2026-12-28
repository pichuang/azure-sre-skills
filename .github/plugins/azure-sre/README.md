# Azure SRE plugin

Use `azure-sre` for read-only Azure health checks and incident triage. The plugin includes five diagnostic skills, four preview skills that also work as slash commands (`/az-conn`, `/az-check`, `/az-run`, `/az-help`), the `update-skill` workflow for saving local lessons or promoting them to a checkout, and routing instructions and profile templates. The `azops` CLI is separate: install a release or build it from source.

For installation and setup, see the [repository README](../../../README.md).

To load saved lessons in new Copilot CLI sessions, [add the personal lessons folder to `COPILOT_CUSTOM_INSTRUCTIONS_DIRS`](../../../README.md#add-the-routing-instructions). Copying the routing file into `.github/instructions/` doesn't load lessons.
