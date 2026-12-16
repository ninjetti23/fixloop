---
name: handoff
description: Start a fixloop handoff round. Removes duplicate findings, writes one developer form per finding that is ready, and summarizes the round. Use when the user asks to hand findings off to developers or to start the next round.
---

# Handoff

The CLI keeps the ledger correct. This skill runs it in the right order and explains the result. Never edit `ledger.json` or the generated forms by hand.

## Steps

1. **Remove duplicates.** Run `npx fixloop dedupe` and note how many duplicates it found.
2. **Check for untriaged findings.** Run `npx fixloop list --status new`. Handoff skips findings in `new`. If there are any, tell the user and ask whether to triage them first (`npx fixloop triage <id> --status open|false_positive --reason "…"`) or to go ahead without them. Do not triage them yourself unless the user asks.
3. **Hand off.** Run `npx fixloop handoff`. It picks the next round number, writes `rounds/round-NN/` and marks the findings `handed_off`. Pass `--round N` only if the user names a round.
4. **Read** `rounds/round-NN/INDEX.md`.
5. **Summarize the round** for the user in a few lines:
   - the round number, the folder, and how many forms were written;
   - the count by severity, and the three most severe findings by id and title;
   - which findings were carried over from earlier rounds and which were reopened after a deferral;
   - any warning the CLI printed.
   - End with what the developers do next: fill in `decision` (plus `fix_ref` or `defer_until` where needed) and the Developer notes section of each form, then return the folder for `/handback`.

If `handoff` prints "Nothing to hand off.", say so and show `npx fixloop list` so the user can see where every finding stands.

## If a command fails

Show the user the error exactly as printed. The common cases:
- **"round N is already used":** a round number was passed by hand. Run again without `--round`.
- **"… already exists":** the round folder is already on disk but the ledger doesn't know about it. This usually means an earlier handoff was interrupted. Ask the user before deleting anything.
- **"no ledger":** run `npx fixloop init` first.
