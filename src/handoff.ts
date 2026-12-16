/**
 * Handoff: pick the findings that are ready for developers, move them to
 * handed_off, and write one Markdown form per finding.
 */
import { existsSync, mkdirSync, writeFileSync } from "node:fs";
import { join } from "node:path";
import { transition } from "./ledger.js";
import { SEVERITIES, type Finding, type HistoryEntry, type Ledger } from "./schema.js";

export interface RoundPlan {
  /** The ledger after the handoff. */
  ledger: Ledger;
  /** The handed-off findings, most severe first. */
  picked: Finding[];
  /** Ids of deferred findings reopened because their revisit date arrived. */
  reopened: string[];
  /** Ids that were handed off in an earlier round. */
  carriedOver: string[];
  /** Findings still in `new`, which a handoff skips until they are triaged. */
  untriaged: number;
}

export function nextRound(ledger: Ledger): number {
  return ledger.findings.reduce((m, f) => Math.max(m, f.round), 0) + 1;
}

export function roundDir(base: string, round: number): string {
  return join(base, "rounds", `round-${String(round).padStart(2, "0")}`);
}

/** Pure: works out round `round` without touching the disk. `today` is YYYY-MM-DD. */
export function planRound(ledger: Ledger, round: number, today: string, now = new Date()): RoundPlan {
  const next = nextRound(ledger);
  if (round < next) throw new Error(`round ${round} is already used; the next round is ${next}`);

  const reopened: string[] = [];
  const carriedOver: string[] = [];
  const picked: Finding[] = [];

  const findings = ledger.findings.map((f) => {
    let g = f;
    if (g.status === "deferred" && g.deferred && g.deferred.until <= today) {
      g = transition(g, "open", "triage", { note: `revisit date ${g.deferred.until} reached`, now });
      reopened.push(g.id);
    }
    if (g.status !== "open" && g.status !== "not_fixed") return f === g ? f : g;

    if (f.round > 0) carriedOver.push(f.id);
    g = { ...transition(g, "handed_off", "triage", { note: `round ${round}`, now }), round };
    picked.push(g);
    return g;
  });

  return {
    ledger: { ...ledger, findings },
    picked: picked.sort(bySeverity),
    reopened,
    carriedOver,
    untriaged: ledger.findings.filter((f) => f.status === "new").length,
  };
}

function bySeverity(a: Finding, b: Finding): number {
  const rank = (f: Finding) => (f.cvss ? SEVERITIES.indexOf(f.cvss.severity) : -1);
  return (
    rank(b) - rank(a) ||
    (b.cvss?.score ?? -1) - (a.cvss?.score ?? -1) ||
    Number(a.id.slice(2)) - Number(b.id.slice(2))
  );
}

export function severityLabel(f: Finding): string {
  return f.cvss ? `${f.cvss.severity} ${f.cvss.score.toFixed(1)}` : "Unscored";
}

/** A code fence longer than any run of backticks inside the code. */
function fence(code: string): string {
  const longest = Math.max(0, ...(code.match(/`+/g) ?? []).map((m) => m.length));
  return "`".repeat(Math.max(3, longest + 1));
}

/** History worth showing a developer: skip the import entry and the routine round markers. */
function earlierNotes(f: Finding): HistoryEntry[] {
  return f.history.filter((h) => h.from !== "new" && !(h.to === "handed_off" && h.by === "triage"));
}

export function renderForm(f: Finding): string {
  const loc = [f.location.file, f.location.line].filter(Boolean).join(":");
  const rows = [
    ["Severity", f.cvss ? `${severityLabel(f)} (\`${f.cvss.vector}\`)` : "Unscored"],
    ["CWE", f.cwe],
    ["Location", `\`${loc}\``],
    ...(f.location.endpoint ? [["Endpoint", f.location.endpoint]] : []),
  ];

  const out = [
    "---",
    `id: ${f.id}`,
    `round: ${f.round}`,
    // JSON strings are valid YAML double-quoted strings, so any title is safe.
    `title: ${JSON.stringify(f.title)}`,
    `severity: ${f.cvss?.severity ?? "Unscored"}`,
    "# ---- developer fills in below ----",
    "decision:        # fixed | not_fixed | deferred | dispute",
    "fix_ref:         # commit SHA or patch file, required if fixed",
    "defer_until:     # YYYY-MM-DD, required if deferred",
    "---",
    "",
    `# ${f.id}: ${f.title}`,
    "",
    "## Finding",
    "",
    "| | |",
    "|---|---|",
    ...rows.map(([k, v]) => `| ${k} | ${v!.replace(/\|/g, "\\|")} |`),
    "",
    f.description,
    "",
    `**Evidence:** ${f.evidence}`,
    "",
  ];

  if (f.location.snippet) {
    const fen = fence(f.location.snippet);
    out.push(fen, f.location.snippet, fen, "");
  }

  out.push("### Suggested fix", "", f.remediation ?? "No suggested fix was recorded for this finding.", "");

  const notes = earlierNotes(f);
  if (notes.length) {
    out.push("## Previous rounds", "");
    for (const h of notes) {
      const text = h.note ? `: ${h.note.replace(/\n/g, "\n  ")}` : "";
      out.push(`- ${h.at.slice(0, 10)} ${h.from} -> ${h.to} (${h.by})${text}`);
    }
    out.push("");
  }

  out.push(
    "## Developer notes",
    "",
    "<!-- Write your notes below this comment. They are required for deferred and dispute:",
    "     say why the fix must wait, or why this is not a real issue. -->",
    "",
  );
  return out.join("\n");
}

function renderIndex(plan: RoundPlan, round: number, today: string): string {
  const n = plan.picked.length;
  const lines = [
    `# Round ${round}`,
    "",
    `Handed off ${today}: ${n} finding${n === 1 ? "" : "s"}, most severe first.`,
    "Fill in `decision` (and `fix_ref` or `defer_until` when needed) at the top of each form.",
    "",
    "| # | Finding | Severity | Title | Carried over |",
    "|---|---|---|---|---|",
    ...plan.picked.map(
      (f, i) =>
        `| ${i + 1} | [${f.id}](${f.id}.md) | ${severityLabel(f)} | ${f.title.replace(/\|/g, "\\|")} | ${
          plan.carriedOver.includes(f.id) ? "yes" : ""
        } |`,
    ),
    "",
  ];
  return lines.join("\n");
}

/** Writes the forms and INDEX.md. Refuses to touch an existing round folder. */
export function writeRound(dir: string, plan: RoundPlan, round: number, today: string): void {
  if (existsSync(dir)) throw new Error(`${dir} already exists; each round gets a new folder`);
  mkdirSync(dir, { recursive: true });
  for (const f of plan.picked) writeFileSync(join(dir, `${f.id}.md`), renderForm(f));
  writeFileSync(join(dir, "INDEX.md"), renderIndex(plan, round, today));
}
