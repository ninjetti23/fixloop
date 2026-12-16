import { existsSync, mkdtempSync, readdirSync, readFileSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join, resolve } from "node:path";
import { beforeEach, describe, expect, it } from "vitest";
import { runCli } from "../src/cli.js";
import { load } from "../src/ledger.js";

const FIXTURE = resolve(import.meta.dirname, "fixtures/raw.json");

let dir: string;
const run = (...args: string[]) => runCli(args, { cwd: dir });
const ledger = () => load(join(dir, "ledger.json"));

beforeEach(() => {
  dir = mkdtempSync(join(tmpdir(), "fixloop-cli-"));
});

describe("init", () => {
  it("creates an empty ledger and the working folders", async () => {
    const r = await run("init");
    expect(r.code).toBe(0);
    expect(ledger()).toEqual({ version: 1, findings: [] });
    for (const d of ["checks", "target", "rounds"]) expect(existsSync(join(dir, d))).toBe(true);
  });

  it("refuses to overwrite an existing ledger without --force", async () => {
    await run("init");
    await run("import", FIXTURE);
    const again = await run("init");
    expect(again.code).toBe(1);
    expect(again.err).toMatch(/already exists.*--force/);
    expect(ledger().findings).toHaveLength(5);
    expect((await run("init", "--force")).code).toBe(0);
    expect(ledger().findings).toHaveLength(0);
  });
});

describe("full Stage 1 flow", () => {
  it("imports, dedupes, triages, scores, lists and shows", async () => {
    await run("init");

    const imp = await run("import", FIXTURE);
    expect(imp.code).toBe(0);
    expect(imp.out).toContain("Imported 5 findings (F-0001..F-0005)");
    const imported = ledger().findings;
    expect(imported.map((f) => f.id)).toEqual(["F-0001", "F-0002", "F-0003", "F-0004", "F-0005"]);
    expect(imported.every((f) => f.status === "new")).toBe(true);
    expect(imported[0]?.history[0]).toMatchObject({ from: "new", to: "new", by: "scanner" });
    expect(imported[0]?.cvss).toMatchObject({ score: 9.8, severity: "Critical" });
    expect(imported[1]?.cwe).toBe("CWE-89");
    expect(imported[3]?.cwe).toBe("CWE-89");
    expect(imported[3]?.location.file).toBe("routes/login.ts");

    const dd = await run("dedupe");
    expect(dd.code).toBe(0);
    expect(dd.out).toContain("F-0002 is a duplicate of F-0001");
    expect(dd.out).toContain("F-0004 is a duplicate of F-0003");
    expect(dd.out).toContain("2 duplicates");
    const afterDedupe = ledger().findings;
    expect(afterDedupe.filter((f) => f.status === "duplicate").map((f) => [f.id, f.duplicateOf])).toEqual([
      ["F-0002", "F-0001"],
      ["F-0004", "F-0003"],
    ]);

    // Running dedupe again changes nothing.
    expect((await run("dedupe")).out).toContain("0 duplicates");

    expect((await run("triage", "F-0001", "--status", "open")).code).toBe(0);
    expect((await run("triage", "F-0003", "--status", "open", "--reason", "reachable from /login")).code).toBe(0);

    const fp = await run("triage", "F-0005", "--status", "false_positive");
    expect(fp.code).toBe(1);
    expect(fp.err).toMatch(/reason/);
    expect((await run("triage", "F-0005", "--status", "false_positive", "--reason", "test key, not used in prod")).code).toBe(0);

    const sc = await run("score", "F-0003", "--vector", "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:N");
    expect(sc.code).toBe(0);
    expect(sc.out).toContain("F-0003: 9.1 Critical");

    const final = ledger().findings;
    expect(final.map((f) => f.status)).toEqual(["open", "duplicate", "open", "duplicate", "false_positive"]);
    expect(final[2]?.history.at(-1)).toMatchObject({ from: "new", to: "open", by: "triage", note: "reachable from /login" });
    expect(final[4]?.falsePositiveReason).toBe("test key, not used in prod");

    const list = await run("list", "--status", "open");
    expect(list.out).toContain("F-0001");
    expect(list.out).toContain("F-0003");
    expect(list.out).not.toContain("F-0002");

    const bySev = await run("list", "--severity", "Critical");
    expect(bySev.out.match(/F-\d{4}/g)).toEqual(["F-0001", "F-0003"]);

    const show = await run("show", "F-0003");
    expect(show.out).toContain("SQL injection in login");
    expect(show.out).toContain("routes/login.ts:34");
    expect(show.out).toContain("new -> open (triage) reachable from /login");
  });
});

describe("errors", () => {
  beforeEach(async () => {
    await run("init");
  });

  it("names the item and field of an invalid import", async () => {
    const bad = join(dir, "bad.json");
    writeFileSync(bad, JSON.stringify([{ title: "ok", cwe: "SQLi", location: { file: "a.ts" }, description: "d", evidence: "e" }]));
    const r = await run("import", bad);
    expect(r.code).toBe(1);
    expect(r.err).toMatch(/\[0\]\.cwe/);
    expect(ledger().findings).toHaveLength(0);
  });

  it("rejects a bad CVSS vector on import without writing anything", async () => {
    const bad = join(dir, "bad.json");
    const raw = JSON.parse(readFileSync(FIXTURE, "utf8"));
    raw[1].cvssVector = "CVSS:3.1/AV:Q";
    writeFileSync(bad, JSON.stringify(raw));
    const r = await run("import", bad);
    expect(r.code).toBe(1);
    expect(r.err).toMatch(/\[1\].*CVSS/);
    expect(ledger().findings).toHaveLength(0);
  });

  it("reports an illegal transition", async () => {
    await run("import", FIXTURE);
    await run("triage", "F-0001", "--status", "open");
    const r = await run("triage", "F-0001", "--status", "false_positive", "--reason", "x");
    expect(r.code).toBe(1);
    expect(r.err).toContain("F-0001: illegal transition open -> false_positive");
  });

  it("only allows open or false_positive from triage", async () => {
    await run("import", FIXTURE);
    const r = await run("triage", "F-0001", "--status", "verified_fixed");
    expect(r.code).toBe(1);
    expect(r.err).toMatch(/open.*false_positive/);
  });

  it("reports an unknown id", async () => {
    const r = await run("show", "F-0999");
    expect(r.code).toBe(1);
    expect(r.err).toContain("no finding with id F-0999");
  });

  it("uses --ledger to point at another file", async () => {
    const other = join(dir, "other.json");
    expect((await run("--ledger", other, "init")).code).toBe(0);
    expect((await run("--ledger", other, "import", FIXTURE)).code).toBe(0);
    expect(load(other).findings).toHaveLength(5);
    expect(ledger().findings).toHaveLength(0);
  });
});

describe("handoff and handback rounds", () => {
  const TODAY = "2026-12-16";

  /** Edits a form on disk the way a developer would. */
  function fillForm(path: string, values: Record<string, string>, notes = "") {
    let text = readFileSync(path, "utf8");
    for (const [key, v] of Object.entries(values)) {
      text = text.replace(new RegExp(`^${key}:.*$`, "m"), `${key}: ${v}`);
    }
    writeFileSync(path, notes ? `${text}\n${notes}\n` : text);
  }

  it("takes two findings through a round and carries the unfixed one into the next", async () => {
    await run("init");
    await run("import", FIXTURE);
    await run("dedupe");
    await run("triage", "F-0001", "--status", "open");
    await run("triage", "F-0003", "--status", "open");
    await run("triage", "F-0005", "--status", "false_positive", "--reason", "test key");

    // Round 1: forms written.
    const h1 = await run("handoff", "--today", TODAY);
    expect(h1.code).toBe(0);
    expect(h1.out).toContain(`Round 1: handed off 2 findings to ${join("rounds", "round-01")}`);
    const r1 = join(dir, "rounds", "round-01");
    expect(readdirSync(r1).sort()).toEqual(["F-0001.md", "F-0003.md", "INDEX.md"]);
    expect(ledger().findings.filter((f) => f.status === "handed_off").map((f) => [f.id, f.round])).toEqual([
      ["F-0001", 1],
      ["F-0003", 1],
    ]);

    // Forms filled.
    fillForm(join(r1, "F-0001.md"), { decision: "fixed", fix_ref: "0a1b2c3" }, "Switched to replacements: in sequelize.query.");
    fillForm(join(r1, "F-0003.md"), { decision: "not_fixed" }, "The login query is still built by hand; it needs the auth refactor.");

    // A dry run changes nothing.
    const before = readFileSync(join(dir, "ledger.json"), "utf8");
    const dry = await run("handback", "rounds/round-01", "--dry-run", "--today", TODAY);
    expect(dry.code).toBe(0);
    expect(dry.out).toContain("F-0001: fixed -> fix_claimed (0a1b2c3)");
    expect(dry.out).toContain("Dry run: 2 forms would be applied");
    expect(readFileSync(join(dir, "ledger.json"), "utf8")).toBe(before);

    // Ledger updated.
    const hb = await run("handback", "rounds/round-01", "--today", TODAY);
    expect(hb.code).toBe(0);
    expect(hb.out).toContain("F-0003: not_fixed -> not_fixed");
    expect(hb.out).toContain("Applied 2 forms.");
    const [f1, , f3] = ledger().findings;
    expect(f1).toMatchObject({ status: "fix_claimed", fixRef: "0a1b2c3" });
    expect(f3?.status).toBe("not_fixed");
    expect(f3?.history.at(-1)).toMatchObject({ by: "dev", note: "The login query is still built by hand; it needs the auth refactor." });

    // Handing the same folder back twice is refused.
    const again = await run("handback", "rounds/round-01", "--today", TODAY);
    expect(again.code).toBe(1);
    expect(again.err).toContain("F-0001 is fix_claimed, not handed_off");

    // Round 2 carries over only the unfixed finding, with its notes.
    const h2 = await run("handoff", "--today", TODAY);
    expect(h2.out).toContain(`Round 2: handed off 1 finding to ${join("rounds", "round-02")}`);
    expect(h2.out).toContain("Carried over: F-0003");
    const r2 = join(dir, "rounds", "round-02");
    expect(readdirSync(r2).sort()).toEqual(["F-0003.md", "INDEX.md"]);
    const form = readFileSync(join(r2, "F-0003.md"), "utf8");
    expect(form).toContain("round: 2");
    expect(form).toContain("## Previous rounds");
    expect(form).toContain("handed_off -> not_fixed (dev): The login query is still built by hand; it needs the auth refactor.");
    expect(readFileSync(join(r2, "INDEX.md"), "utf8")).toMatch(/F-0003.*\| yes \|/);

    // A bad form in round 2 is rejected with the file and field named, and nothing changes.
    fillForm(join(r2, "F-0003.md"), { decision: "fixed" });
    const before2 = readFileSync(join(dir, "ledger.json"), "utf8");
    const bad = await run("handback", "rounds/round-02", "--today", TODAY);
    expect(bad.code).toBe(1);
    expect(bad.err).toContain(
      "1 problem in rounds/round-02; nothing was changed:\n  F-0003.md: fix_ref: required when decision is fixed",
    );
    expect(readFileSync(join(dir, "ledger.json"), "utf8")).toBe(before2);

    // Nothing is ready, so a third handoff writes nothing.
    const h3 = await run("handoff", "--today", TODAY);
    expect(h3.out).toContain("Nothing to hand off.");
    expect(existsSync(join(dir, "rounds", "round-03"))).toBe(false);
  });

  it("warns about untriaged findings", async () => {
    await run("init");
    await run("import", FIXTURE);
    await run("triage", "F-0001", "--status", "open");
    const r = await run("handoff", "--today", TODAY);
    expect(r.out).toContain("Warning: 4 findings are still new and not handed off; triage first.");
  });

  it("rejects bad --round and --today values", async () => {
    await run("init");
    expect((await run("handoff", "--round", "0")).err).toMatch(/whole number/);
    expect((await run("handoff", "--today", "2026-13-01")).err).toMatch(/real date/);
    expect((await run("handback", "rounds/round-01", "--today", "soon")).err).toMatch(/real date/);
  });
});
