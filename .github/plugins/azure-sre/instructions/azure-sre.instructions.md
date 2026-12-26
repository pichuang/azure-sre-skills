---
applyTo: '**'
---
# Route Azure operations questions to azure-sre skills

Before you answer an Azure operations question, find its type in the table and load the listed skill. A question can load more than one skill. If azops isn't installed, follow the Azure CLI steps in the skill.

| Question type | Skill and first command |
| --- | --- |
| A machine can't reach an FQDN or IP, TLS fails, or a firewall or proxy blocks traffic | `azure-net-debug`. Start with `azops fw-deny --subscription <subscription-id> --since <window>`, and add `--fqdn <name>`, or `--dst <ip>` and `--port <n>`, to narrow it. `azops net-path` runs a probe inside the VM, so don't start with it. Run it only after the user approves that step separately. |
| Sign-in failures, AADSTS errors, MFA, Conditional Access, SigninLogs | `entra-signin-debug` |
| What happened to a resource, who changed it, Failed or faulted state, policy changes | `azure-resource-investigate`. Start with `azops changes <resource-id> --days <n>`. Add `--include-children` to include child resources. |
| Daily health checks, VM or Heartbeat status, Service Health, certificate expiration, costs, backups | `azure-daily-ops`. For firewall health, start with `azops fw-deny --subscription <subscription-id> --since 24h`. |
| Resource Graph inventory, KQL, VM status | `azops` |
| The user asks to update a skill, save a lesson, or fix the routing after an answer went wrong | `update-skill` |

## Answer rules

- Run read-only queries. Don't change Azure resources, VMs, rules, or settings.
- Pass `--subscription` with each Azure CLI query.
- Base every resource name, number, and error code on command output. Include the command output that supports the conclusion.
- If data or permissions are missing, say so and name the role the query needs.
