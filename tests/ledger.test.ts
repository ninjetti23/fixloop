import { mkdtempSync, writeFileSync, readFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { describe, expect, it } from "vitest";
import {
  IllegalTransitionError,
  MissingFieldError,
  TRANSITIONS,
  emptyLedger,
  findById,
  load,
  nextId,
  save,
  transition,
  type TransitionOptions,
} from "../src/ledger.js";
import { STATUSES, type Finding, type Status } from "../src/schema.js";

const NOW = new Date("2026-01-02T03:04:05.000Z");

function finding(status: Status, id = "F-0001"): Finding {
  return {
    id,
    fingerprint: "a".repeat(64),
    title: "SQL injection in search",
    cwe: "CWE-89",
    location: { file: "routes/search.ts", line: 23 },
    description: "d",
    evidence: "e",
    status,
    round: 0,
    history: [],
  };
}

/** The extra fields each target status needs, so legal transitions can succeed. */
const REQUIRED: Partial<Record<Status, TransitionOptions>> = {
  false_positive: { reason: "test fixture only" },
  duplicate: { duplicateOf: "F-0002" },
  deferred: { reason: "needs a schema migration", until: "2027-03-01" },
  disputed: { reason: "input is a constant" },
  fix_claimed: { fixRef: "abc1234" },
};

const LEGAL: [Status, Status][] = [
  ["new", "false_positive"],
  ["new", "duplicate"],
  ["new", "open"],
  ["open", "handed_off"],
  ["handed_off", "fix_claimed"],
  ["handed_off", "not_fixed"],
  ["handed_off", "deferred"],
  ["handed_off", "disputed"],
  ["fix_claimed", "verified_fixed"],
  ["fix_claimed", "not_fixed"],
  ["not_fixed", "handed_off"],
  ["deferred", "open"],
  ["disputed", "false_positive"],
  ["disputed", "handed_off"],
];

describe("transition map", () => {
  it("matches the map in PLAN.md exactly", () => {
    const fromTable = STATUSES.flatMap((from) =>
      TRANSITIONS[from].map((to) => `${from}->${to}`),
    ).sort();
    expect(fromTable).toEqual(LEGAL.map(([f, t]) => `${f}->${t}`).sort());
  });

  it.each(["false_positive", "duplicate", "verified_fixed"] as const)(
    "%s is terminal",
    (s) => expect(TRANSITIONS[s]).toEqual([]),
  );

  const allPairs = STATUSES.flatMap((from) => STATUSES.map((to) => [from, to] as const));
  const isLegal = (f: Status, t: Status) => LEGAL.some(([a, b]) => a === f && b === t);

  it.each(allPairs.filter(([f, t]) => isLegal(f, t)))("allows %s -> %s", (from, to) => {
    const next = transition(finding(from), to, "triage", { ...REQUIRED[to], note: "n", now: NOW });
    expect(next.status).toBe(to);
    expect(next.history).toEqual([
      { at: NOW.toISOString(), from, to, by: "triage", note: "n" },
    ]);
  });

  it.each(allPairs.filter(([f, t]) => !isLegal(f, t)))("rejects %s -> %s", (from, to) => {
    expect(() => transition(finding(from), to, "triage", { ...REQUIRED[to], now: NOW })).toThrow(
      IllegalTransitionError,
    );
  });
});

describe("transition", () => {
  it("does not mutate its input", () => {
    const f = finding("new");
    transition(f, "open", "triage", { now: NOW });
    expect(f.status).toBe("new");
    expect(f.history).toEqual([]);
  });

  it("names the finding and both statuses in the error", () => {
    expect(() => transition(finding("new", "F-0042"), "verified_fixed", "reverify")).toThrow(
      "F-0042: illegal transition new -> verified_fixed",
    );
  });

  it("requires a reason to mark a false positive", () => {
    expect(() => transition(finding("new"), "false_positive", "triage")).toThrow(MissingFieldError);
    expect(() => transition(finding("new"), "false_positive", "triage", { reason: "  " })).toThrow(
      /reason/,
    );
    const next = transition(finding("new"), "false_positive", "triage", { reason: "dead code" });
    expect(next.falsePositiveReason).toBe("dead code");
    expect(next.history[0]?.note).toBe("dead code");
  });

  it("requires duplicateOf to mark a duplicate, and not itself", () => {
    expect(() => transition(finding("new"), "duplicate", "triage")).toThrow(/duplicateOf/);
    expect(() =>
      transition(finding("new"), "duplicate", "triage", { duplicateOf: "F-0001" }),
    ).toThrow(/itself/);
    expect(transition(finding("new"), "duplicate", "triage", { duplicateOf: "F-0009" }).duplicateOf).toBe(
      "F-0009",
    );
  });

  it("requires a reason and a valid revisit date to defer", () => {
    const f = finding("handed_off");
    expect(() => transition(f, "deferred", "dev", { until: "2027-01-01" })).toThrow(/reason/);
    expect(() => transition(f, "deferred", "dev", { reason: "r" })).toThrow(/until/);
    expect(() => transition(f, "deferred", "dev", { reason: "r", until: "next week" })).toThrow(
      /YYYY-MM-DD/,
    );
    expect(() => transition(f, "deferred", "dev", { reason: "r", until: "2027-02-30" })).toThrow(
      /YYYY-MM-DD/,
    );
    const next = transition(f, "deferred", "dev", { reason: "r", until: "2027-01-01" });
    expect(next.deferred).toEqual({ reason: "r", until: "2027-01-01" });
  });

  it("clears the deferral when a deferred finding reopens", () => {
    const d = transition(finding("handed_off"), "deferred", "dev", { reason: "r", until: "2027-01-01" });
    expect(transition(d, "open", "triage").deferred).toBeUndefined();
  });

  it("requires a fix reference to claim a fix, and keeps the latest one", () => {
    expect(() => transition(finding("handed_off"), "fix_claimed", "dev")).toThrow(/fixRef/);
    const claimed = transition(finding("handed_off"), "fix_claimed", "dev", { fixRef: " abc1234 " });
    expect(claimed.fixRef).toBe("abc1234");
    const failed = transition(claimed, "not_fixed", "reverify");
    expect(failed.fixRef).toBe("abc1234");
    const again = transition(transition(failed, "handed_off", "triage"), "fix_claimed", "dev", { fixRef: "def5678" });
    expect(again.fixRef).toBe("def5678");
  });

  it("records the dispute rationale", () => {
    expect(() => transition(finding("handed_off"), "disputed", "dev")).toThrow(/reason/);
    const next = transition(finding("handed_off"), "disputed", "dev", { reason: "constant input" });
    expect(next.dispute).toEqual({ rationale: "constant input" });
  });

  it("records the dispute outcome when a human resolves it", () => {
    const d = transition(finding("handed_off"), "disputed", "dev", { reason: "constant input" });
    const accepted = transition(d, "false_positive", "human", { reason: "confirmed constant" });
    expect(accepted.dispute).toEqual({
      rationale: "constant input",
      outcome: "accepted",
      reviewerNote: "confirmed constant",
    });
    const rejected = transition(d, "handed_off", "human", { note: "user-controlled via query" });
    expect(rejected.dispute?.outcome).toBe("rejected");
    expect(rejected.dispute?.reviewerNote).toBe("user-controlled via query");
  });

  it("appends to existing history", () => {
    const a = transition(finding("new"), "open", "triage", { now: NOW });
    const b = transition(a, "handed_off", "triage", { now: NOW });
    expect(b.history.map((h) => h.to)).toEqual(["open", "handed_off"]);
  });
});

describe("ledger helpers", () => {
  it("allocates sequential ids after the highest one", () => {
    expect(nextId(emptyLedger())).toBe("F-0001");
    const l = { version: 1 as const, findings: [finding("new", "F-0001"), finding("new", "F-0007")] };
    expect(nextId(l)).toBe("F-0008");
  });

  it("finds by id or throws a clear error", () => {
    const l = { version: 1 as const, findings: [finding("new", "F-0003")] };
    expect(findById(l, "F-0003").id).toBe("F-0003");
    expect(() => findById(l, "F-0004")).toThrow("no finding with id F-0004");
  });
});

describe("load and save", () => {
  const dir = mkdtempSync(join(tmpdir(), "fixloop-ledger-"));

  it("round-trips a ledger as stable, diff-friendly JSON", () => {
    const path = join(dir, "ledger.json");
    const l = { version: 1 as const, findings: [transition(finding("new"), "open", "triage", { now: NOW })] };
    save(path, l);
    const text = readFileSync(path, "utf8");
    expect(text.endsWith("}\n")).toBe(true);
    expect(text).toContain('\n  "findings": [');
    expect(load(path)).toEqual(l);
  });

  it("rejects a malformed ledger, naming the path and field", () => {
    const path = join(dir, "bad.json");
    writeFileSync(path, JSON.stringify({ version: 1, findings: [{ id: "nope" }] }));
    expect(() => load(path)).toThrow(/bad\.json.*findings\.0\.id/s);
  });

  it("rejects invalid JSON", () => {
    const path = join(dir, "broken.json");
    writeFileSync(path, "{ not json");
    expect(() => load(path)).toThrow(/broken\.json/);
  });

  it("explains a missing ledger", () => {
    expect(() => load(join(dir, "missing.json"))).toThrow(/fixloop init/);
  });
});
