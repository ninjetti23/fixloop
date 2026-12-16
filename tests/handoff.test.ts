import { existsSync, mkdirSync, mkdtempSync, readdirSync, readFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { describe, expect, it } from "vitest";
import { splitFrontmatter } from "../src/frontmatter.js";
import { nextRound, planRound, renderForm, roundDir, writeRound } from "../src/handoff.js";
import { transition } from "../src/ledger.js";
import type { Cvss, Finding, Ledger, Status } from "../src/schema.js";

const NOW = new Date("2026-12-16T10:00:00.000Z");
const TODAY = "2026-12-16";

function finding(id: string, status: Status, extra: Partial<Finding> = {}): Finding {
  return {
    id,
    fingerprint: "a".repeat(64),
    title: `Finding ${id}`,
    cwe: "CWE-89",
    location: { file: "routes/search.ts", line: 23 },
    description: "desc",
    evidence: "ev",
    status,
    round: 0,
    history: [],
    ...extra,
  };
}

const cvss = (score: number, severity: Cvss["severity"]): Cvss => ({ vector: "CVSS:3.1/x", score, severity });
const ledgerOf = (...findings: Finding[]): Ledger => ({ version: 1, findings });

describe("nextRound", () => {
  it("is 1 for a fresh ledger and one past the highest round otherwise", () => {
    expect(nextRound(ledgerOf(finding("F-0001", "open")))).toBe(1);
    expect(nextRound(ledgerOf(finding("F-0001", "not_fixed", { round: 2 }), finding("F-0002", "open")))).toBe(3);
  });
});

describe("planRound", () => {
  it("hands off open and not_fixed findings and sets their round", () => {
    const plan = planRound(
      ledgerOf(finding("F-0001", "open"), finding("F-0002", "not_fixed", { round: 1 })),
      2,
      TODAY,
      NOW,
    );
    expect(plan.picked.map((f) => f.id).sort()).toEqual(["F-0001", "F-0002"]);
    for (const f of plan.ledger.findings) {
      expect(f.status).toBe("handed_off");
      expect(f.round).toBe(2);
      expect(f.history.at(-1)).toMatchObject({ to: "handed_off", by: "triage", note: "round 2" });
    }
  });

  it("leaves every other status alone and counts untriaged findings", () => {
    const others: Status[] = ["new", "new", "false_positive", "duplicate", "handed_off", "fix_claimed", "verified_fixed", "disputed"];
    const l = ledgerOf(...others.map((s, i) => finding(`F-000${i + 1}`, s)));
    const plan = planRound(l, 1, TODAY, NOW);
    expect(plan.picked).toEqual([]);
    expect(plan.ledger).toEqual(l);
    expect(plan.untriaged).toBe(2);
  });

  it("reopens deferred findings whose revisit date has arrived, and only those", () => {
    const due = finding("F-0001", "deferred", { deferred: { reason: "r", until: TODAY } });
    const past = finding("F-0002", "deferred", { deferred: { reason: "r", until: "2026-01-01" } });
    const later = finding("F-0003", "deferred", { deferred: { reason: "r", until: "2026-12-17" } });
    const plan = planRound(ledgerOf(due, past, later), 1, TODAY, NOW);
    expect(plan.reopened).toEqual(["F-0001", "F-0002"]);
    expect(plan.picked.map((f) => f.id)).toEqual(["F-0001", "F-0002"]);
    const [a, , c] = plan.ledger.findings;
    expect(a?.history.map((h) => `${h.from}->${h.to}`)).toEqual(["deferred->open", "open->handed_off"]);
    expect(a?.history[0]?.note).toBe(`revisit date ${TODAY} reached`);
    expect(a?.deferred).toBeUndefined();
    expect(c?.status).toBe("deferred");
  });

  it("sorts by severity, unscored last, then by id", () => {
    const plan = planRound(
      ledgerOf(
        finding("F-0001", "open"),
        finding("F-0002", "open", { cvss: cvss(5, "Medium") }),
        finding("F-0003", "open", { cvss: cvss(9.8, "Critical") }),
        finding("F-0004", "open", { cvss: cvss(0, "None") }),
        finding("F-0005", "open", { cvss: cvss(5.5, "Medium") }),
        finding("F-0006", "open", { cvss: cvss(9.1, "Critical") }),
      ),
      1,
      TODAY,
      NOW,
    );
    // Same severity sorts by score, highest first, then by id.
    expect(plan.picked.map((f) => f.id)).toEqual(["F-0003", "F-0006", "F-0005", "F-0002", "F-0004", "F-0001"]);
  });

  it("refuses a round that is already used", () => {
    const l = ledgerOf(finding("F-0001", "not_fixed", { round: 2 }));
    expect(() => planRound(l, 2, TODAY, NOW)).toThrow("round 2 is already used; the next round is 3");
    expect(() => planRound(l, 0, TODAY, NOW)).toThrow(/already used/);
  });

  it("does not mutate the ledger it is given", () => {
    const l = ledgerOf(finding("F-0001", "open"));
    planRound(l, 1, TODAY, NOW);
    expect(l.findings[0]?.status).toBe("open");
  });
});

describe("renderForm", () => {
  const f = finding("F-0007", "handed_off", {
    title: 'SQL injection in "search": a | b',
    cvss: { vector: "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H", score: 9.8, severity: "Critical" },
    location: { file: "routes/search.ts", line: 23, endpoint: "GET /rest/products/search", snippet: "query(`SELECT ${q}`)\n```" },
    remediation: "Use a parameterized query.",
    round: 1,
  });

  it("produces frontmatter that parses back with blank developer fields", () => {
    const { data } = splitFrontmatter(renderForm(f));
    expect(data).toEqual({
      id: "F-0007",
      round: "1",
      title: 'SQL injection in "search": a | b',
      severity: "Critical",
      decision: "",
      fix_ref: "",
      defer_until: "",
    });
  });

  it("includes the finding details, a safe code fence and the developer notes section", () => {
    const text = renderForm(f);
    expect(text).toContain("`routes/search.ts:23`");
    expect(text).toContain("GET /rest/products/search");
    expect(text).toContain("Critical 9.8");
    expect(text).toContain("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H");
    expect(text).toContain("Use a parameterized query.");
    // The snippet contains ``` so the fence must be longer.
    expect(text).toContain("````\nquery(`SELECT ${q}`)\n```\n````");
    expect(text).toMatch(/## Developer notes\n\n<!--[^]*-->\n$/);
    expect(text).not.toContain("## Previous rounds");
  });

  it("says so when there is no score or suggested fix", () => {
    const text = renderForm(finding("F-0001", "handed_off", { round: 1 }));
    expect(splitFrontmatter(text).data.severity).toBe("Unscored");
    expect(text).toContain("No suggested fix");
  });

  it("lists earlier rounds' notes on a carried-over finding", () => {
    let g = finding("F-0003", "open");
    g = transition(g, "handed_off", "triage", { note: "round 1", now: NOW });
    g = transition(g, "not_fixed", "dev", { note: "Needs the ORM upgrade first.\nTracked in JIRA-1.", now: NOW });
    g = { ...transition(g, "handed_off", "triage", { note: "round 2", now: NOW }), round: 2 };
    const text = renderForm(g);
    expect(text).toContain("## Previous rounds");
    expect(text).toContain("- 2026-12-16 handed_off -> not_fixed (dev): Needs the ORM upgrade first.\n  Tracked in JIRA-1.");
    expect(text).not.toContain("(triage): round 2");
  });
});

describe("writeRound", () => {
  it("writes one form per finding and an index sorted by severity", () => {
    const base = mkdtempSync(join(tmpdir(), "fixloop-handoff-"));
    const plan = planRound(
      ledgerOf(finding("F-0001", "open"), finding("F-0002", "not_fixed", { round: 1, cvss: cvss(9.8, "Critical") })),
      2,
      TODAY,
      NOW,
    );
    const dir = roundDir(base, 2);
    expect(dir).toBe(join(base, "rounds", "round-02"));
    writeRound(dir, plan, 2, TODAY);
    expect(readdirSync(dir).sort()).toEqual(["F-0001.md", "F-0002.md", "INDEX.md"]);
    const index = readFileSync(join(dir, "INDEX.md"), "utf8");
    expect(index).toContain("# Round 2");
    expect(index.indexOf("F-0002")).toBeLessThan(index.indexOf("F-0001"));
    expect(index).toMatch(/F-0002.*\| yes \|/);
  });

  it("refuses to write into an existing round folder", () => {
    const base = mkdtempSync(join(tmpdir(), "fixloop-handoff-"));
    const dir = roundDir(base, 1);
    mkdirSync(dir, { recursive: true });
    const plan = planRound(ledgerOf(finding("F-0001", "open")), 1, TODAY, NOW);
    expect(() => writeRound(dir, plan, 1, TODAY)).toThrow(/already exists/);
    expect(existsSync(join(dir, "F-0001.md"))).toBe(false);
  });
});
