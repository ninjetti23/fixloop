# fixloop: build plan

An agent-driven vulnerability remediation loop: scan, triage, hand off to developers, take their responses back, and verify fixes in Docker. It keeps a ledger of every finding from discovery to verified fix, and it is demonstrated on OWASP Juice Shop.

## Ground rules

- Written from scratch on personal time and personal equipment. No government code, prompts, data or system names.
- Uses Claude Code only. Mythos is never used.
- Every finding in the public write-up comes from Juice Shop. Juice Shop is deliberately vulnerable, so this is safe to publish.

## Stack

| Piece | Choice | Why |
|---|---|---|
| Language | TypeScript, Node 22.12+ | Strongest language; Juice Shop is TypeScript too |
| CLI | `commander` | Simple, well known |
| Schemas | `zod` | Validates findings and parsed handback files |
| Ledger | `ledger.json` committed to the repo | Readable and git-diffable, so the history shows in commits |
| Handoff files | Markdown with YAML frontmatter, read with `js-yaml` (FAILSAFE schema) | Developers fill them in by hand; every value stays a string, so SHAs and dates are never mangled |
| Tests | `vitest` | Fast, TypeScript-native |
| Verification | Docker and Docker Compose | Starts the target app and checks each fix |
| CI | GitHub Actions | Runs lint and tests on every push |

To swap in Python later: Typer, Pydantic, PyYAML (`BaseLoader`), pytest. The design stays the same.

## Repo layout

```
fixloop/
  src/
    cli.ts            # command entry point
    ledger.ts         # load, save, query, state transitions
    schema.ts         # zod schemas: Finding, Cvss, HandbackForm
    fingerprint.ts    # dedupe hashing
    cvss.ts           # parse a CVSS 3.1 vector into a score and severity
    frontmatter.ts    # split and parse form frontmatter
    handoff.ts        # write markdown forms
    handback.ts       # parse filled forms and apply them to the ledger
    reverify.ts       # run verification checks in Docker
    report.ts         # markdown summary
  .claude/skills/
    scan/SKILL.md
    handoff/SKILL.md
    handback/SKILL.md
    reverify/SKILL.md
  checks/             # one verification script per finding (PoC requests)
  target/             # docker-compose.yml for Juice Shop
  rounds/round-01/    # generated handoff forms, then filled handback forms
  tests/
  ledger.json
  README.md
```

## Data model

```ts
Finding {
  id: string                 // "F-0001"
  fingerprint: string        // sha256 of CWE + normalized path + normalized sink snippet
  title: string
  cwe: string                // "CWE-89"
  cvss?: { vector: string; score: number; severity: "None"|"Low"|"Medium"|"High"|"Critical" }
  location: { file: string; line?: number; endpoint?: string; snippet?: string }  // snippet feeds the fingerprint
  description: string
  evidence: string           // why the scanner believes it is real
  remediation?: string       // suggested fix, shown on the form
  status: Status
  duplicateOf?: string       // id of the original finding
  round: number              // the handoff round it is in
  check?: string             // path to its verification script in checks/
  fixRef?: string            // commit SHA or patch path from the latest claimed fix
  dispute?: { rationale: string; outcome?: "accepted" | "rejected"; reviewerNote?: string }
  deferred?: { reason: string; until: string }   // until is YYYY-MM-DD
  falsePositiveReason?: string
  history: { at: string; from: Status; to: Status; by: "scanner"|"triage"|"dev"|"reverify"|"human"; note?: string }[]
}
```

### Statuses and transitions

```
new ─┬─> false_positive        (triage, reason required)
     ├─> duplicate             (dedupe, duplicateOf required)
     └─> open ──> handed_off ─┬─> fix_claimed ─┬─> verified_fixed
                              │                └─> not_fixed ──> handed_off (next round)
                              ├─> not_fixed ──────> handed_off (next round)
                              ├─> deferred ──> open   (reason and revisit date required; reopens after revisit)
                              └─> disputed ─┬─> false_positive    (dispute accepted)
                                            └─> handed_off        (dispute rejected, next round)
```

Any transition not on this map throws an error. Every transition appends to `history`. This is the core of the project, so test it heavily.

## CLI commands

| Command | Does |
|---|---|
| `fixloop init` | Creates an empty `ledger.json` and the folders |
| `fixloop import <findings.json>` | Validates raw scanner output, assigns ids and fingerprints, sets status `new` |
| `fixloop dedupe` | Marks findings with a matching fingerprint as `duplicate` of the earliest one |
| `fixloop triage <id> --status open\|false_positive --reason "…"` | Records the triage decision |
| `fixloop score <id> --vector "CVSS:3.1/AV:N/…"` | Stores the vector and computes score and severity |
| `fixloop handoff [--round N]` | Writes one form per open, not_fixed or due deferred finding to `rounds/round-NN/`, sorted by severity, with an `INDEX.md`, and marks them `handed_off`. The round defaults to the next one |
| `fixloop handback <dir> [--dry-run] [--allow-blank]` | Parses filled forms, validates all of them and applies the transitions only if every form is valid |
| `fixloop reverify` | Runs each `fix_claimed` finding's check against the container and marks it `verified_fixed` or `not_fixed` |
| `fixloop report` | Writes `REPORT.md`: counts by status and severity, noise reduction, open items by round |
| `fixloop list [--status …]`, `fixloop show <id>` | Inspects the ledger |

## Handoff form format

```markdown
---
id: F-0007
round: 1
title: SQL injection in product search
severity: Critical
# ---- developer fills in below ----
decision:        # fixed | not_fixed | deferred | dispute
fix_ref:         # commit SHA or patch file, required if fixed
defer_until:     # YYYY-MM-DD, required if deferred
---

## Finding
<description, location, evidence, suggested fix>

## Developer notes
<free text; for a dispute, explain why this is not a real issue>
```

`handback` rejects a form with a missing or invalid `decision`, or a missing required field, and names the file and the field. Notes are required for `deferred` and `dispute`. It also rejects unknown or mismatched ids, findings not in `handed_off`, forms from an earlier round and duplicate forms. If any form is bad, nothing is applied.

## Reverify design

- Each verified finding has a script in `checks/F-0007.ts` that tries the exploit, such as an HTTP request with an injection payload.
- The check passes when the exploit fails. Exit code 0 means fixed; non-zero means still vulnerable.
- `reverify` runs `docker compose up` on the patched target, waits for the health check, runs each `fix_claimed` check, records the result in history, then tears the container down.
- For a disputed finding, the reverify skill has Claude read the dispute and recommend accepting or rejecting it. A human confirms before the ledger changes. Put this human confirmation point in the README.

## Claude Code skills

- **scan:** reviews the target source and writes `findings.json` that matches the import schema.
- **handoff:** runs dedupe and handoff, then summarizes the round.
- **handback:** runs handback, then flags weak dispute rationales.
- **reverify:** runs reverify, drafts check scripts for findings that lack one, and reviews disputes with a human sign-off.

Each skill calls the CLI. The skills supply the judgment; the CLI keeps the ledger correct.

## Stages

### Stage 1: ledger and CLI core
Build: `schema.ts`, `ledger.ts`, `fingerprint.ts`, `cvss.ts`, and the commands `init`, `import`, `dedupe`, `triage`, `score`, `list`, `show`. Set up GitHub Actions.
Done when:
- [x] Every legal transition is tested, and every illegal one throws.
- [x] Dedupe catches the same flaw reported at a different line number or with different whitespace.
- [ ] CVSS scores match the official FIRST calculator for 5 sample vectors.
- [x] CI is green and the repo is public with a short README.

### Stage 2: handoff and handback
Build: `handoff.ts`, `handback.ts`, and the handoff and handback skills.
Done when:
- [x] A round goes from forms written, to forms filled, to ledger updated.
- [x] Bad forms are rejected with clear errors (tested).
- [x] A finding marked not fixed reappears in the next round with notes.

### Stage 3: reverify in Docker
Build: `target/docker-compose.yml` for Juice Shop, `reverify.ts`, the first check scripts, and the reverify skill.
Done when:
- [ ] A claimed fix that works is marked `verified_fixed`.
- [ ] A claimed fix that doesn't work is marked `not_fixed` and carried forward.
- [ ] The dispute review stops for human confirmation.

### Stage 4: Juice Shop run and write-up
Build: run the scan skill on Juice Shop, take 2 to 3 rounds to fix real findings in a fork, then generate `REPORT.md`.
Done when the README has:
- [ ] A diagram of the loop and the reason for each step.
- [ ] Real numbers: raw findings, false positives, duplicates, true positives, fixed and verified.
- [ ] 2 to 3 example findings, each with the finding, the fix and the reverify result.
- [ ] Notes on what the agent got wrong and how the loop caught it.

## Working with Claude Code

- Put this file at the repo root as `PLAN.md`, and add a `CLAUDE.md` that says "Follow PLAN.md; build one stage at a time; tests first."
- Start each stage in plan mode, review its plan, then let it build.
- Commit after each passing checklist item, so the history shows steady work.
- Write the README's reasoning sections yourself. That's the part a hiring manager reads.
