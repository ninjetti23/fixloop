import { mkdirSync, mkdtempSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { describe, expect, it } from "vitest";
import { developerNotes, formatError, handback, readForms } from "../src/handback.js";
import { renderForm } from "../src/handoff.js";
import type { Finding, Ledger, Status } from "../src/schema.js";

const NOW = new Date("2026-12-16T10:00:00.000Z");
const TODAY = "2026-12-16";

function finding(id: string, status: Status = "handed_off", round = 1): Finding {
  return {
    id,
    fingerprint: "a".repeat(64),
    title: `Finding ${id}`,
    cwe: "CWE-89",
    location: { file: "routes/search.ts", line: 23 },
    description: "desc",
    evidence: "ev",
    status,
    round,
    history: [],
  };
}

const ledgerOf = (...findings: Finding[]): Ledger => ({ version: 1, findings });

interface Fill {
  decision?: string;
  fix_ref?: string;
  defer_until?: string;
  notes?: string;
}

/** Fills a rendered form the way a developer would, by editing the text. */
function fill(f: Finding, values: Fill): string {
  let text = renderForm(f);
  for (const key of ["decision", "fix_ref", "defer_until"] as const) {
    const v = values[key];
    if (v !== undefined) text = text.replace(new RegExp(`^${key}:.*$`, "m"), `${key}: ${v}`);
  }
  if (values.notes) text += `\n${values.notes}\n`;
  return text;
}

function formsDir(files: Record<string, string>): string {
  const dir = mkdtempSync(join(tmpdir(), "fixloop-handback-"));
  for (const [name, text] of Object.entries(files)) writeFileSync(join(dir, name), text);
  return dir;
}

function run(ledger: Ledger, files: Record<string, string>, opts: { allowBlank?: boolean } = {}) {
  const dir = formsDir(files);
  const { forms, errors } = readForms(dir);
  const result = handback(ledger, forms, { today: TODAY, now: NOW, formDir: dir, baseDir: dir, ...opts });
  return { ...result, errors: [...errors, ...result.errors].map(formatError), dir };
}

describe("developerNotes", () => {
  it("returns the text under the Developer notes heading, without HTML comments", () => {
    expect(developerNotes("## Finding\nx\n\n## Developer notes\n\n<!-- help\ntext -->\n\nIt is fixed.\nSee PR 12.\n")).toBe(
      "It is fixed.\nSee PR 12.",
    );
  });

  it("is empty when the section is missing or only has the comment", () => {
    expect(developerNotes("## Finding\nx\n")).toBe("");
    expect(developerNotes("## Developer notes\n\n<!-- write here -->\n")).toBe("");
  });

  it("stops at the next level-2 heading", () => {
    expect(developerNotes("## Developer notes\nmine\n## Appendix\nnot mine\n")).toBe("mine");
  });
});

describe("applying decisions", () => {
  it("applies all four decisions and stores the notes", () => {
    const l = ledgerOf(finding("F-0001"), finding("F-0002"), finding("F-0003"), finding("F-0004"));
    const r = run(l, {
      "F-0001.md": fill(l.findings[0]!, { decision: "fixed", fix_ref: "0123abc", notes: "Parameterized the query." }),
      "F-0002.md": fill(l.findings[1]!, { decision: "not_fixed", notes: "Needs the ORM upgrade first." }),
      "F-0003.md": fill(l.findings[2]!, { decision: "deferred", defer_until: "2027-03-01", notes: "Waiting on the Q1 rewrite." }),
      "F-0004.md": fill(l.findings[3]!, { decision: "dispute", notes: "The input is a server-side constant." }),
      "INDEX.md": "# Round 1\n",
    });
    expect(r.errors).toEqual([]);
    const [a, b, c, d] = r.ledger.findings;
    expect(a).toMatchObject({ status: "fix_claimed", fixRef: "0123abc" });
    expect(a?.history.at(-1)).toMatchObject({ from: "handed_off", to: "fix_claimed", by: "dev", note: "Parameterized the query." });
    expect(b?.status).toBe("not_fixed");
    expect(b?.history.at(-1)?.note).toBe("Needs the ORM upgrade first.");
    expect(c).toMatchObject({ status: "deferred", deferred: { reason: "Waiting on the Q1 rewrite.", until: "2027-03-01" } });
    expect(d).toMatchObject({ status: "disputed", dispute: { rationale: "The input is a server-side constant." } });
    expect(r.applied.map((x) => `${x.id}:${x.to}`)).toEqual([
      "F-0001:fix_claimed",
      "F-0002:not_fixed",
      "F-0003:deferred",
      "F-0004:disputed",
    ]);
  });

  it("notes the fix reference when a fixed form has no notes", () => {
    const l = ledgerOf(finding("F-0001"));
    const r = run(l, { "F-0001.md": fill(l.findings[0]!, { decision: "fixed", fix_ref: "abcdef1" }) });
    expect(r.ledger.findings[0]?.history.at(-1)?.note).toBe("fix abcdef1");
  });

  it("accepts a patch file next to the forms and stores its path from the ledger folder", () => {
    const l = ledgerOf(finding("F-0001"));
    const base = mkdtempSync(join(tmpdir(), "fixloop-handback-"));
    const dir = join(base, "rounds", "round-01");
    mkdirSync(join(dir, "patches"), { recursive: true });
    writeFileSync(join(dir, "patches", "F-0001.patch"), "diff --git a b\n");
    writeFileSync(join(dir, "F-0001.md"), fill(l.findings[0]!, { decision: "fixed", fix_ref: "patches/F-0001.patch" }));
    const { forms } = readForms(dir);
    const r = handback(l, forms, { today: TODAY, now: NOW, formDir: dir, baseDir: base });
    expect(r.errors).toEqual([]);
    expect(r.ledger.findings[0]?.fixRef).toBe("rounds/round-01/patches/F-0001.patch");
  });

  it("skips blank forms with allowBlank and applies the rest", () => {
    const l = ledgerOf(finding("F-0001"), finding("F-0002"));
    const r = run(
      l,
      {
        "F-0001.md": fill(l.findings[0]!, { decision: "not_fixed" }),
        "F-0002.md": renderForm(l.findings[1]!),
      },
      { allowBlank: true },
    );
    expect(r.errors).toEqual([]);
    expect(r.skipped).toEqual(["F-0002"]);
    expect(r.ledger.findings.map((f) => f.status)).toEqual(["not_fixed", "handed_off"]);
  });

  it("changes nothing when any form is bad", () => {
    const l = ledgerOf(finding("F-0001"), finding("F-0002"));
    const r = run(l, {
      "F-0001.md": fill(l.findings[0]!, { decision: "not_fixed" }),
      "F-0002.md": fill(l.findings[1]!, { decision: "fixd" }),
    });
    expect(r.errors).toHaveLength(1);
    expect(r.ledger).toBe(l);
    expect(r.applied).toEqual([]);
  });

  it("reports every problem at once, in file order", () => {
    const l = ledgerOf(finding("F-0001"), finding("F-0002"));
    const r = run(l, {
      "F-0002.md": fill(l.findings[1]!, { decision: "fixed" }),
      "F-0001.md": renderForm(l.findings[0]!),
    });
    expect(r.errors).toEqual([
      "F-0001.md: decision: missing; choose fixed, not_fixed, deferred or dispute",
      "F-0002.md: fix_ref: required when decision is fixed",
    ]);
  });
});

describe("rejecting bad forms", () => {
  const l = ledgerOf(finding("F-0001"), finding("F-0002", "fix_claimed"), finding("F-0003", "handed_off", 2));
  const f1 = l.findings[0]!;

  const CASES: [string, Record<string, string>, string][] = [
    ["missing decision", { "F-0001.md": renderForm(f1) }, "F-0001.md: decision: missing"],
    ["invalid decision", { "F-0001.md": fill(f1, { decision: "done" }) }, 'F-0001.md: decision: "done" is not one of fixed, not_fixed, deferred, dispute'],
    ["fixed without fix_ref", { "F-0001.md": fill(f1, { decision: "fixed" }) }, "F-0001.md: fix_ref: required when decision is fixed"],
    ["fixed with a bad fix_ref", { "F-0001.md": fill(f1, { decision: "fixed", fix_ref: "my-branch" }) }, 'F-0001.md: fix_ref: "my-branch" is not a commit SHA'],
    ["fixed with a missing patch file", { "F-0001.md": fill(f1, { decision: "fixed", fix_ref: "nope.patch" }) }, 'F-0001.md: fix_ref: "nope.patch" is not a commit SHA'],
    ["deferred without a date", { "F-0001.md": fill(f1, { decision: "deferred", notes: "later" }) }, "F-0001.md: defer_until: required when decision is deferred"],
    ["deferred with a bad date", { "F-0001.md": fill(f1, { decision: "deferred", defer_until: "2027-02-30", notes: "later" }) }, "F-0001.md: defer_until: must be a real date in YYYY-MM-DD"],
    ["deferred to the past", { "F-0001.md": fill(f1, { decision: "deferred", defer_until: TODAY, notes: "later" }) }, `F-0001.md: defer_until: must be after today (${TODAY})`],
    ["deferred without notes", { "F-0001.md": fill(f1, { decision: "deferred", defer_until: "2027-03-01" }) }, "F-0001.md: notes: say why the fix must wait"],
    ["dispute without notes", { "F-0001.md": fill(f1, { decision: "dispute" }) }, "F-0001.md: notes: say why this is not a real issue"],
    ["unknown id", { "F-0009.md": fill({ ...f1, id: "F-0009" }, { decision: "not_fixed" }) }, "F-0009.md: id: no finding F-0009 in the ledger"],
    ["missing id", { "F-0001.md": fill(f1, { decision: "not_fixed" }).replace(/^id: .*\n/m, "") }, "F-0001.md: id: missing"],
    ["id that does not match the file", { "F-0001.md": fill({ ...l.findings[2]!, round: 1, id: "F-0003" }, { decision: "not_fixed" }) }, "F-0001.md: id: F-0003 does not match the file name"],
    ["finding not handed off", { "F-0002.md": fill({ ...f1, id: "F-0002" }, { decision: "not_fixed" }) }, "F-0002.md: id: F-0002 is fix_claimed, not handed_off"],
    ["stale round", { "F-0003.md": fill({ ...l.findings[2]!, round: 1 }, { decision: "not_fixed" }) }, "F-0003.md: round: this form is from round 1, but F-0003 is in round 2"],
    ["same id twice", { "F-0001.md": fill(f1, { decision: "not_fixed" }), "F-0001 (copy).md": fill(f1, { decision: "not_fixed" }) }, "F-0001.md: id: F-0001 also appears in F-0001 (copy).md"],
    ["no frontmatter", { "F-0001.md": "# notes only\n" }, "F-0001.md: frontmatter: missing frontmatter"],
    ["broken YAML", { "F-0001.md": "---\nid: [\n---\n" }, "F-0001.md: frontmatter: invalid YAML"],
  ];

  it.each(CASES)("%s", (_name, files, expected) => {
    const r = run(l, files);
    expect(r.errors.join("\n")).toContain(expected);
    expect(r.ledger).toBe(l);
  });

  it("refuses a folder with no forms in it", () => {
    const dir = formsDir({ "INDEX.md": "# Round 1\n", "notes.txt": "x" });
    expect(() => readForms(dir)).toThrow(/no forms \(F-\*\.md\)/);
  });
});
