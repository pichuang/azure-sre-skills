---
name: update-skill
description: "Save a lesson from the current conversation locally without a checkout, or promote it to an azure-sre skill or the routing instructions on request. Use when the user says update skill, update the skill, /update-skill, remember this, save this lesson, fix the routing, the skill picked the wrong workflow, the skill ran the wrong query, or promote this lesson."
---

# Update a skill from the current conversation

Save one lesson from this conversation in the local lessons file by default. You don't need a git checkout. Use a checkout only when the user asks to promote the lesson upstream, for example, "promote this lesson" or "send it upstream."

Don't change Azure resources or rerun the diagnosis that produced the lesson.

## 1. State the lesson

If the user asks to promote a saved lesson, use the entry they identify in the local file. Ask which entry to use if it isn't clear.

Show the user a short summary of the lesson:

- **Question:** what the user asked, in one line.
- **What happened:** which skill loaded (or none), the commands that ran, and where the answer went wrong or took too long.
- **What's right:** the correct finding, cause, or command.

For a new lesson, use only what the user confirmed or what command output in this conversation shows. If the conversation doesn't show what's right, ask the user. Don't guess a fix.

## 2. Decide where the change goes

Save the lesson in the local lessons file unless the user asks to promote it. Use the table to identify the affected workflow and, for promotion, where to edit it.

| What went wrong | Where to promote it |
| --- | --- |
| No skill loaded, or the wrong skill loaded | The routing table: `.github/plugins/azure-sre/instructions/azure-sre.instructions.md` in the skills repository |
| The right skill loaded, but a step was missing, out of order, or wrong | That skill's `SKILL.md` |
| The model repeated the same queries to answer a common question | The skill's `SKILL.md`: add one prewritten command or query for that question |
| The answer stated something that command output didn't support | The skill's answer rules |
| A tenant, subscription, resource name, or IP was missing or wrong | Use the user's private profile. Tell the user and stop. Don't save these values in a lesson or skill. |

If a lesson fits more than one row, pick the first row that applies and handle the rest as separate updates.

## 3. Find the source checkout (promotion only)

Skip this step when you save a local lesson. For promotion, edit a git checkout that the user owns, such as a fork. Don't edit the installed plugin: `copilot plugin update` overwrites it.

1. Use the path the user gives, or the `AZURE_SRE_SKILLS_DIR` environment variable.
2. Otherwise, ask for the path.
3. Confirm the path is a git checkout and contains `.github/plugins/azure-sre/skills/` and `.github/plugins/azure-sre/instructions/`. If it's inside a plugin cache or install directory, stop and ask for the checkout path.
4. Use a branch named `skill-update/<yyyymmdd>-<short-topic>`. Create it if it doesn't exist.

## 4. Make the smallest edit

- Write the rule in general terms. Replace tenant IDs, subscription IDs, IP addresses, account names, and internal resource names with placeholders such as `<subscription-id>` or `<vm-name>`.
- Keep every read-only rule. Don't add steps that change Azure resources, VMs, rules, or settings.
- For a command or query, include any required flags and what to check in the output. Use only commands and queries that ran successfully in this conversation or that the user supplied.

### Save a local lesson (default)

Use `${COPILOT_HOME:-$HOME/.copilot}/azure-sre/learned/azure-sre-learned.instructions.md`. Use `COPILOT_HOME` if set and nonempty; otherwise use `$HOME/.copilot`. This file sits outside the plugin installation folder, so `copilot plugin update` won't overwrite it.

Read the file if it exists. Draft the change without writing it. When the user approves in step 6, create the folder and file if needed. Start a new file with this header:

```markdown
---
applyTo: "**"
---
# Azure SRE lessons
```

Start each entry with `## YYYY-MM-DD: <question type>`. Use a general question type. Name the skill to use, give the command or query to run, and list what to check in its output. Add an optional `Don't:` line for a step to avoid.

If the lesson duplicates or conflicts with an existing entry, edit that entry. Otherwise, append it. Keep no more than 50 entries. If there are already 50 or more and you need to add one, tell the user and propose merging or removing older entries, or promoting a lesson first. Wait until there's room before you add an entry.

### Promote a lesson upstream

- Change one `SKILL.md` or the routing table, plus the regression file in step 5. Edit only the lines the lesson needs. Keep the file's existing structure, tone, and heading style.
- For a routing change, add or edit one row. Keep the question type specific enough that it doesn't capture questions other skills handle.

## 5. Add a regression case (promotion only)

Skip this step when you save a local lesson. For promotion, append one line to `tests/regressions.tsv` in the checkout. Create the file with this header if it doesn't exist:

```text
# date	skill	question	expected behavior
```

Write the question in general terms, without environment values. Describe the expected behavior as something a reviewer can check, such as "loads azure-net-debug and runs net-path first".

## 6. Review and commit

### Save a local lesson

Show the lesson summary and the proposed diff. Write the change only after the user approves. Don't commit the local lessons file.

### Promote a lesson upstream

1. Show `git diff` and the lesson summary to the user. If the lesson is in the local file, show the proposed removal too.
2. Commit only after the user approves. Use a message that says which skill or routing rule changed and why. After the commit succeeds, remove the promoted entry from the local file if it exists.
3. Tell the user how to test the change before they rely on it:

   ```bash
   copilot --plugin-dir '<checkout-path>/.github/plugins/azure-sre'
   ```

   Ask the same question again and compare the result with the regression case.

Don't push, open a pull request, or update installed plugins unless the user asks.
