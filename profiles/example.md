# Environment profile template

Copy this file to a private directory outside the repository. Fill in the fields you need for your diagnosis. Leave fields that don't apply blank. Keep passwords, tokens, and private keys out of this file.

| Field | Value |
| --- | --- |
| Microsoft Entra tenant | `<tenant-id>` |
| Entra tenant that contains the sign-in events | `<signin-tenant-id>` |
| Azure subscription | `<subscription-id>` |
| Resource group | `<resource-group>` |
| Azure region | `<region>` |
| Log Analytics workspace name | `<workspace-name>` |
| Workspace subscription and resource group | `<workspace-subscription-id>`, `<workspace-resource-group>` |
| Log Analytics customer ID | `<workspace-customer-id>` |
| Azure Firewall and policy resource IDs | `<firewall-resource-id>`, `<firewall-policy-resource-id>` |
| Diagnostic source and destination | `<vm-name>`, `<source-ip>`, `<destination-fqdn>`, `<destination-port>` |
| Proxy, virtual network, and VPN | `<proxy-host>`, `<proxy-port>`, `<vnet-name>`, `<vpn-name>` |
| VMs expected to be online, backup items, and maintenance window | `<expected-vms>`, `<backup-items>`, `<maintenance-window>` |
