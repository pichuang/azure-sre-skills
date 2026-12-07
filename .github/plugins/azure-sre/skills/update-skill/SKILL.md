---
name: update-skill
description: "Update an azure-sre skill or the routing instructions from what the current conversation showed. Use when the user says update skill, update the skill, /update-skill, save this lesson to the skill, fix the routing, the skill picked the wrong workflow, or the skill ran the wrong query. Edits only local files in a git checkout of the skills repository, never Azure resources or the installed plugin cache."
---

# Update a skill from the current conversation

Turn one lesson from this conversation into the smallest possible edit to a skill or the routing table. Show the diff and get the user's approval before you commit. Don't push or open a pull request unless the user asks.

This skill edits local text files only. Don't run commands that change Azure resources, and don't rerun the diagnosis that produced the lesson.

## 1. State the lesson

Write a short summary from the conversation and show it to the user:

- **Question:** what the user asked, in one line.
- **What happened:** which skill loaded (or none), the commands that ran, and where the answer went wrong or took too long.
- **What's right:** the correct finding, cause, or command. Use only what the user confirmed or what command output in this conversation shows.

If the conversation doesn't show what's right, ask the user. Don't guess a fix.

## 2. Decide where the change goes

| What went wrong | Where to change it |
| --- | --- |
| No skill loaded, or the wrong skill loaded | The routing table: `.github/plugins/azure-sre/instructions/azure-sre.instructions.md` in the skills repository, and the copy in the user's `.github/instructions/` |
| The right skill loaded, but a step was missing, out of order, or wrong | That skill's `SKILL.md` |
| The model repeated the same queries to answer a common question | The skill's `SKILL.md`: add one prewritten command or query for that question |
| The answer stated something that command output didn't support | The skill's answer rules |
| A tenant, subscription, resource name, or IP was missing or wrong | The user's private profile, not a skill. Tell the user and stop. |

If a lesson fits more than one row, pick the first row that applies and handle the rest as separate updates.

## 3. Find the source checkout

Edit a git checkout that the user owns, such as a fork. Don't edit the installed plugin: `copilot plugin update` overwrites it.

1. Use the path the user gives, or the `AZURE_SRE_SKILLS_DIR` environment variable.
2. Otherwise, ask for the path.
3. Confirm the path is a git checkout and contains `.github/plugins/azure-sre/skills/` and `.github/plugins/azure-sre/instructions/`. If it's inside a plugin cache or install directory, stop and ask for the checkout path.
4. If the checkout is on the default branch, create a branch named `skill-update/<yyyymmdd>-<short-topic>`.

## 4. Make the smallest edit

- Change one skill file or the routing table per update, plus the regression file in step 5. Edit only the lines the lesson needs. Keep the file's existing structure, tone, and heading style.
- Write the rule in general terms. Replace tenant IDs, subscription IDs, IP addresses, account names, and internal resource names with placeholders such as `<subscription-id>` or `<vm-name>`.
- Keep every read-only rule. Don't add steps that change Azure resources, VMs, rules, or settings.
- For a routing change, add or edit one row. Keep the question type specific enough that it doesn't capture questions other skills handle.
- For a prewritten command, include the command, the flags it needs, and what output to check. Use only commands that ran successfully in this conversation or that the user supplied.

## 5. Add a regression case

Append one line to `tests/regressions.tsv` in the checkout. Create the file with this header if it doesn't exist:

```text
# date	skill	question	expected behavior
```

Write the question in general terms, without environment values. Describe the expected behavior as something a reviewer can check, such as "loads azure-net-debug and runs net-path first".

## 6. Review and commit

1. Show `git diff` and the lesson summary to the user.
2. Commit only after the user approves. Use a message that says which skill changed and why.
3. Tell the user how to test the change before they rely on it:

   ```bash
   copilot --plugin-dir '<checkout-path>/.github/plugins/azure-sre'
   ```

   Ask the same question again and compare the result with the regression case. If the change helps, push it and run `copilot plugin update` where the plugin is installed from that repository.

Don't push, open a pull request, or update installed plugins unless the user asks.
