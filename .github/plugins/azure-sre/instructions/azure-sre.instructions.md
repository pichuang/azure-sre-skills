---
applyTo: '**'
---
# Route Azure operations questions to azure-sre skills

Before you answer an Azure operations question, find its type in the table and load the listed skill. A question can load more than one skill. If azops isn't installed, follow the Azure CLI steps in the skill. The `az-conn`, `az-check`, and `az-run` skills have no such steps: without azops they say so and stop.

Use approved lessons loaded from the user's configured `azure-sre-learned.instructions.md` to override default routing for plain questions only. Don't let a lesson override an explicit command or any read-only, scope, or approval rule. If the user corrects an answer or you run the same queries several times, suggest `update-skill` to save the lesson. Don't run it without the user's consent.

| Question type | Skill and first command |
| --- | --- |
| `/az-conn`, or whether traffic between two addresses was blocked, or whether the two routes differ | `az-conn`. Run `azops conn <src-ip> <dst-ip> [port] [window]` once. The port is optional. |
| `/az-check`, or whether one resource is healthy, or what changed on it recently, or who changed it | `az-check`. Run `azops check <resource-id or name> [window]` once. Report the latest change record and the latest logged write as two sentences, in the skill's wording. Report the `Security` section as its own part, after what is still unknown: never call a resource secure or compliant, and report a source that returned nothing as not checked. |
| `/az-run`, or a preview of a script before it runs on VMs | `az-run`. Run `azops run <VM or scope> --file <script>` once. It only previews. |
| `/az-help`, or which azure-sre commands exist | `az-help` |
| A machine can't reach an FQDN, DNS or TLS fails, or a proxy blocks traffic | `azure-net-debug`. For firewall denials across many sources, start with `azops fw-deny --subscription <subscription-id> --since <window>`, and add `--fqdn <name>`, or `--dst <ip>` and `--port <n>`, to narrow it. `azops net-path` runs a probe inside the VM, so don't start with it. Run it only after the user approves that step separately. |
| Sign-in failures, AADSTS errors, MFA, Conditional Access, SigninLogs | `entra-signin-debug` |
| What happened to a resource, why an operation failed, Failed or faulted state, policy changes | `azure-resource-investigate`. Confirm the resource exists, then start with `azops changes <resource-id> --subscription <subscription-id> --days <n>`. For child resources, use `azops check <resource-id> --children`, which covers one day. |
| Daily health checks, VM or Heartbeat status, Service Health, certificate expiration, costs, backups | `azure-daily-ops`. For firewall health, start with `azops fw-deny --subscription <subscription-id> --since 24h`. |
| Resource Graph inventory, KQL, VM status | `azops` |
| The user asks to update a skill, save a lesson, or fix the routing after an answer went wrong | `update-skill` |

## Answer rules

- Run read-only queries. Don't change Azure resources, VMs, rules, or settings.
- Pass `--subscription` with each Azure CLI query and each profile-based azops command. `azops conn`, `check`, and `run` use the current sign-in and need no profile.
- Start the answer with one plain sentence that answers the question. Copy times from the tool output; don't convert them again.
- When a query returns nothing, state the time window, the layers that weren't checked, and the next command. Default windows: health 24 hours, changes 7 days, connection logs 24 hours.
- Advisor recommendations aren't alerts.
- Read one resource with Resource Graph or an explicit API version, not `az resource show`.
- Base every resource name, number, and error code on command output. Include the command output that supports the conclusion.
- If data or permissions are missing, say so and name the role the query needs.
