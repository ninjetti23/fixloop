---
name: handback
description: Apply a folder of developer-filled fixloop forms to the ledger, then review any disputes for weak rationales. Use when the user returns a round folder, says developers have filled in their forms, or asks to process a handback.
---

# Handback

The CLI checks the forms and updates the ledger. This skill runs it safely and then gives a second opinion on disputes. Never edit `ledger.json` yourself, and never edit a developer's form to make it pass: the developer fixes their own form.

## Steps

1. **Find the folder.** It is usually the newest `rounds/round-NN/`. If the user hasn't said which one, check `ls rounds/` and confirm the folder with them.
2. **Dry run.** Run `npx fixloop handback <dir> --dry-run`.
   - If it fails, it lists every problem as `file: field: message` and changes nothing. Show the list to the user, grouped by file, in plain words (for example: "F-0007 says `fixed` but has no commit SHA in `fix_ref`."). Stop there. The developers correct the forms, and then the user runs this skill again.
   - If some forms are still blank on purpose (part of the round is still being worked on), ask the user whether to apply the finished ones with `--allow-blank`. The blank ones stay `handed_off` for later.
3. **Apply.** When the dry run is clean, run the same command without `--dry-run` (with `--allow-blank` if the user chose that).
4. **Review disputes.** For each finding that is now `disputed`, run `npx fixloop show <id>` and read the rationale against the code at the finding's location. Flag a rationale as **weak** if it:
   - says "not exploitable", "false positive" or "by design" without saying why;
   - claims the input is safe without naming where it comes from or what cleans it;
   - relies on a control elsewhere (a WAF, auth, "internal only") without pointing to it;
   - doesn't touch on the evidence in the finding at all.

   For each dispute, give: the id, **strong** or **weak**, one or two sentences on why, and what would settle it (a code reference, a test, a config line). This is advice only. Accepting or rejecting a dispute is a human decision, made in reverify (Stage 3); do not change any statuses here.
5. **Summarize** in a few lines: how many forms were applied and how many of each decision; the fix references claimed (these go to reverify next); deferrals with their revisit dates; and the dispute review.

## If a command fails

- **"no forms (F-*.md)":** the folder is wrong or empty.
- **"… is fix_claimed, not handed_off; was this form already handed back?":** this round was already applied. Check with `npx fixloop list --status handed_off` before doing anything else.
- **"this form is from round N, but … is in round M":** a developer filled in an old form. They need the one in the newer round folder.
