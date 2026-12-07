---
applyTo: '**'
---
# Route Azure operations questions to azure-sre skills

Before you answer an Azure operations question, find its type in the table and load the listed skill. A question can load more than one skill. If azops isn't installed, follow the Azure CLI steps in the skill.

If you've loaded `azure-sre-learned.instructions.md`, follow its entries when they conflict with this table. If the user corrects an answer or you run the same queries several times, suggest `update-skill` to save the lesson. Don't run it without the user's consent.

| Question type | Skill and first command |
| --- | --- |
| A machine can't reach an FQDN or IP, TLS fails, or a firewall or proxy blocks traffic | `azure-net-debug`. For a Windows VM to an FQDN, start with `azops net-path <vm> <fqdn>`. For firewall denials, start with `azops fw-deny --since <window>`. |
| Sign-in failures, AADSTS errors, MFA, Conditional Access, SigninLogs | `entra-signin-debug` |
| What happened to a resource, who changed it, Failed or faulted state, policy changes | `azure-resource-investigate`. Start with `azops changes <resource-id> --days <n>`. Add `--include-children` to include child resources. |
| Daily health checks, VM or Heartbeat status, Service Health, certificate expiration, costs, backups | `azure-daily-ops`. For firewall health, start with `azops fw-deny --since 24h`. |
| Resource Graph inventory, KQL, VM status | `azops` |
| The user asks to update a skill, save a lesson, or fix the routing after an answer went wrong | `update-skill` |

## Answer rules

- Run read-only queries. Don't change Azure resources, VMs, rules, or settings.
- Pass `--subscription` with each Azure CLI query.
- Base every resource name, number, and error code on command output. Include the command output that supports the conclusion.
- If data or permissions are missing, say so and name the role the query needs.
