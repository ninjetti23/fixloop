# fixloop

An agent-driven vulnerability remediation loop: scan, triage, hand off to developers, take their responses back, and verify fixes in Docker. A git-diffable ledger tracks every finding from discovery to verified fix. The demo target is [OWASP Juice Shop](https://github.com/juice-shop/juice-shop).

> Status: Stage 2 (handoff and handback) done; Stage 3 (reverify in Docker) next. See [PLAN.md](PLAN.md).

## The finding lifecycle

```
new ─┬─> false_positive        (triage, reason required)
     ├─> duplicate             (dedupe, duplicateOf required)
     └─> open ──> handed_off ─┬─> fix_claimed ─┬─> verified_fixed
                              │                └─> not_fixed ──> handed_off (next round)
                              ├─> not_fixed ──────> handed_off (next round)
                              ├─> deferred ──> open   (reason and revisit date required)
                              └─> disputed ─┬─> false_positive    (dispute accepted)
                                            └─> handed_off        (dispute rejected, next round)
```

`src/ledger.ts` enforces this map: any other transition throws, and every transition is appended to the finding's history.

## Install

```sh
npm ci
npm run build
npx fixloop --help        # or, during development: npm run dev -- --help
```

Requires Node 22.12+.

## Commands

| Command | Does |
|---|---|
| `fixloop init [--force]` | Creates an empty `ledger.json` and the `checks/`, `target/` and `rounds/` folders |
| `fixloop import <findings.json>` | Validates raw scanner output, assigns ids and fingerprints, sets status `new` |
| `fixloop dedupe` | Marks new findings whose fingerprint matches an earlier one as `duplicate` |
| `fixloop triage <id> --status open\|false_positive [--reason "…"]` | Records a triage decision (reason required for false positives) |
| `fixloop score <id> --vector "CVSS:3.1/…"` | Stores the CVSS 3.1 vector and computes score and severity |
| `fixloop list [--status …] [--severity …]` | Lists findings |
| `fixloop show <id>` | Shows one finding and its history |
| `fixloop handoff [--round N]` | Writes one form per open, not_fixed or due deferred finding to `rounds/round-NN/`, most severe first, plus an `INDEX.md`, and marks them `handed_off` |
| `fixloop handback <dir> [--dry-run] [--allow-blank]` | Checks every filled form and applies the decisions, only if all forms are valid |

Every command accepts `--ledger <path>` (default `./ledger.json`).

### Import format

`import` reads a JSON array. Each item looks like this:

```json
{
  "title": "SQL injection in product search",
  "cwe": "CWE-89",
  "location": { "file": "routes/search.ts", "line": 23, "endpoint": "GET /rest/products/search", "snippet": "models.sequelize.query(`SELECT … '%${criteria}%' …`)" },
  "description": "…",
  "evidence": "…",
  "cvssVector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"
}
```

### Handoff forms

Each form is Markdown with YAML frontmatter. The developer fills in three fields and a notes section:

```markdown
---
id: F-0007
round: 1
title: "SQL injection in product search"
severity: Critical
# ---- developer fills in below ----
decision: fixed          # fixed | not_fixed | deferred | dispute
fix_ref: 0a1b2c3         # commit SHA or patch file, required if fixed
defer_until:             # YYYY-MM-DD, required if deferred
---
…finding details, evidence, suggested fix, earlier rounds' notes…

## Developer notes
Switched to bound replacements in sequelize.query.
```

| Decision | New status | Also required |
|---|---|---|
| `fixed` | `fix_claimed` | `fix_ref`: a 7 to 40 character commit SHA, or a `.patch`/`.diff` file next to the forms |
| `not_fixed` | `not_fixed` (handed off again next round, with the notes) | nothing |
| `deferred` | `deferred` (reopened once `defer_until` arrives) | a future `defer_until`, and notes saying why |
| `dispute` | `disputed` (a human rules on it in reverify) | notes saying why it is not a real issue |

`handback` checks every form before it changes anything and lists each problem as `file: field: message`. Run it with `--dry-run` first.

### How duplicates are detected

A fingerprint is the sha256 of the normalized CWE, file path and sink snippet. The line number is left out, so a flaw reported at a shifted line, with reflowed whitespace, a `./` or Windows-style path, or as `cwe89` still matches.

## Development

```sh
npm test            # vitest
npm run coverage
npm run lint
npm run typecheck
```

Claude Code skills for the agent steps are in `.claude/skills/`: `handoff` and `handback` (they call the CLI; the CLI keeps the ledger correct).

<!-- Why each step exists, results and lessons: to be written by the author. -->
