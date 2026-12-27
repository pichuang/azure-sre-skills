---
name: az-help
description: "List the azure-sre slash commands, how to call each one, and one example each. Arguments: [command]. Use for /az-help and for questions such as 'azure-sre 可以做什麼', '有哪些 /az 指令', 'how do I use /az-conn', or when the user typed an /az command without its arguments."
argument-hint: "[command]"
---

# azure-sre commands

Arguments from the slash command: `$ARGUMENTS`

Answer from this page, in the user's language. Don't run any command. If the user named one command, show only that row and its notes. If the user typed a command without its required arguments, show its usage and example and ask for the first missing argument only.

| Command | Use it to | Usage | Example |
| --- | --- | --- | --- |
| `/az-conn` | Find out whether traffic between two addresses was blocked and whether the two routes differ. An address is preferred; a VM or NIC name or resource ID also works | `/az-conn <src> <dst> [port] [time range]` | `/az-conn 10.0.1.4 10.0.2.5 443 2h` |
| `/az-check` | See the state of one resource: exists, provisioning state, Resource Health, changes and who changed it, alerts, diagnostic settings | `/az-check <resource-id or name> [time range]` | `/az-check vm-app-01 7d` |
| `/az-run` | Preview a script for VMs: targets, script size and hash, risk category, expected time. It never runs anything and never shows the script text | `/az-run <VM or scope> <script>` | `/az-run vm-app-01 systemctl status nginx` |
| `/az-help` | Show this list | `/az-help [command]` | `/az-help az-conn` |

`/az-user` (sign-in and identity questions) is planned and isn't available yet. Until then, ask the question in plain words and the `entra-signin-debug` skill handles it.

## Notes for every command

- You can also ask in plain words, for example "10.0.1.4 連不到 10.0.2.5 的 443，過去兩小時有被擋嗎". The same skill answers.
- If a tool lists the commands with a prefix, type `/azure-sre:az-conn` instead of `/az-conn`. Both forms reach the same skill.
- Time range: a number with `m`, `h`, or `d`, such as `30m`, `2h`, `24h`, or `7d`.
- Resource: input that starts with `/subscriptions/` is a resource ID. Anything else is a name. If several resources have the name, or the search couldn't cover every subscription, the command lists up to 10 and asks you to choose. It never guesses, and it never uses a partial match.
- Addresses, names, IDs, ports, and time ranges may use letters, digits, and `/ . _ - ( )` only. A value with any other character isn't run; the command asks for it again. The script for `/az-run` is the exception: it can hold any text.
- IP addresses are plain decimal with no leading zero: `10.0.1.4`, not `010.0.1.4`.
- Every command is read-only and uses the current Azure CLI sign-in (`az login`). No profile is needed.
- Every answer has the same five parts: 結論、依據、還不知道的事、下一步、總耗時. When azops confirmed the resource, 結論 opens with the answer and names the resource and its type, and the next line gives its full resource ID, resource group, and subscription. Between two addresses, 結論 names the source and the destination. A name that matches more than one resource gets a list to choose from and no answer yet. When azops couldn't get its first token and printed no report, the answer keeps the five parts and says that nothing was checked, with the cause azops names: 未登入 only when the Azure CLI has no account or the sign-in expired, and 讀不到登入狀態 when azops couldn't read the sign-in state. The last one is how long the azops command ran, not the time you waited. Times are Taiwan time (UTC+8).
- In a plain question, say "Azure", for example "這台 Azure VM 現在健康嗎". Without it, an assistant with other tools installed may look somewhere else.
- `/az-check` with `--children` added to the question ("含子資源") also reads child resources such as VM extensions; changes then cover one day at most.
- `/az-run` only supports Azure VMs. For another kind of resource, such as an Azure Arc machine, it says what it found and still reports the script's risk category.
- The commands need `azops` from this plugin. If it isn't built, or it is an older build, run `bash tools/azops/build.sh` in the plugin folder (it needs the .NET 10 SDK). On Windows, run `.\tools\azops\build.ps1` from PowerShell in the plugin folder. The commands use a copy only when `azops preview-capability` prints `azure-sre-preview-6`. Otherwise they stop and say so; they don't fall back to other queries. On Windows the commands use PowerShell steps that haven't been run on a Windows machine yet.
- `/az-conn` searches every protocol unless you name one (TCP, UDP, or ICMP); then it answers from that protocol's records only.
- A resource ID and a subscription given together must agree, or nothing is read.
- When a source fails or the time limit passes, the answer says first that it isn't final. Ask again and allow up to 10 minutes, or use a shorter time range.

For other Azure questions, the other azure-sre skills still apply: `azure-net-debug`, `azure-resource-investigate`, `azure-daily-ops`, `entra-signin-debug`, `azops`, and `update-skill`.
