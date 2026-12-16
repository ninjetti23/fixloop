#!/usr/bin/env node
import { existsSync, mkdirSync, readFileSync, realpathSync } from "node:fs";
import { basename, dirname, join, relative, resolve } from "node:path";
import { pathToFileURL } from "node:url";
import { Command, CommanderError, InvalidArgumentError, Option } from "commander";
import { scoreVector } from "./cvss.js";
import { fingerprint, normalizeCwe, normalizePath } from "./fingerprint.js";
import { formatError, handback, readForms } from "./handback.js";
import { nextRound, planRound, roundDir, writeRound } from "./handoff.js";
import {
  emptyLedger,
  findById,
  isRealDate,
  load,
  nextId,
  replace,
  save,
  transition,
} from "./ledger.js";
import {
  RawFindings,
  SEVERITIES,
  STATUSES,
  type Finding,
  type Ledger,
} from "./schema.js";

export interface CliResult {
  code: number;
  out: string;
  err: string;
}

const WORK_DIRS = ["checks", "target", "rounds"];

export async function runCli(args: string[], { cwd }: { cwd: string }): Promise<CliResult> {
  let out = "";
  let err = "";
  const print = (s = "") => {
    out += s + "\n";
  };

  const program = new Command("fixloop")
    .description("Agent-driven vulnerability remediation loop")
    .option("--ledger <path>", "ledger file", "ledger.json")
    .exitOverride()
    .configureOutput({
      writeOut: (s) => (out += s),
      writeErr: (s) => (err += s),
    });

  const ledgerPath = () => resolve(cwd, program.opts<{ ledger: string }>().ledger);
  const update = (fn: (l: Ledger) => Ledger) => {
    const path = ledgerPath();
    save(path, fn(load(path)));
  };

  program
    .command("init")
    .description("create an empty ledger and the working folders")
    .option("--force", "overwrite an existing ledger")
    .action((opts: { force?: boolean }) => {
      const path = ledgerPath();
      if (existsSync(path) && !opts.force) {
        throw new Error(`${path} already exists; pass --force to replace it`);
      }
      for (const d of WORK_DIRS) mkdirSync(join(dirname(path), d), { recursive: true });
      save(path, emptyLedger());
      print(`Created ${path}`);
    });

  program
    .command("import <file>")
    .description("validate raw scanner output and add it to the ledger as new findings")
    .action((file: string) => {
      const src = resolve(cwd, file);
      const raws = parseRawFindings(src);
      const now = new Date();
      update((ledger) => {
        const added: Finding[] = [];
        let working: Ledger = ledger;
        raws.forEach((raw, i) => {
          let cvss;
          if (raw.cvssVector) {
            try {
              cvss = scoreVector(raw.cvssVector);
            } catch (e) {
              throw new Error(`${src}: [${i}].cvssVector: ${(e as Error).message}`, { cause: e });
            }
          }
          const f: Finding = {
            id: nextId(working),
            fingerprint: fingerprint(raw.cwe, raw.location.file, raw.location.snippet),
            title: raw.title,
            cwe: normalizeCwe(raw.cwe),
            ...(cvss ? { cvss } : {}),
            location: { ...raw.location, file: normalizePath(raw.location.file) },
            description: raw.description,
            evidence: raw.evidence,
            ...(raw.remediation ? { remediation: raw.remediation } : {}),
            status: "new",
            round: 0,
            history: [
              { at: now.toISOString(), from: "new", to: "new", by: "scanner", note: `imported from ${basename(src)}` },
            ],
          };
          added.push(f);
          working = { ...working, findings: [...working.findings, f] };
        });
        const range = added.length ? ` (${added[0]!.id}..${added.at(-1)!.id})` : "";
        print(`Imported ${added.length} finding${added.length === 1 ? "" : "s"}${range}`);
        return working;
      });
    });

  program
    .command("dedupe")
    .description("mark new findings whose fingerprint matches an earlier finding as duplicates")
    .action(() => {
      update((ledger) => {
        const originals = new Map<string, string>();
        for (const f of [...ledger.findings].sort(byId)) {
          if (f.status !== "duplicate" && !originals.has(f.fingerprint)) {
            originals.set(f.fingerprint, f.id);
          }
        }
        let n = 0;
        let next = ledger;
        for (const f of ledger.findings) {
          const original = originals.get(f.fingerprint);
          if (f.status === "new" && original && original !== f.id) {
            next = replace(next, transition(f, "duplicate", "triage", { duplicateOf: original }));
            print(`${f.id} is a duplicate of ${original}`);
            n++;
          }
        }
        print(`${n} duplicate${n === 1 ? "" : "s"} found`);
        return next;
      });
    });

  program
    .command("triage <id>")
    .description("record a triage decision for a new finding")
    .addOption(new Option("--status <status>", "decision").choices(["open", "false_positive"]).makeOptionMandatory())
    .option("--reason <text>", "why (required for false_positive)")
    .action((id: string, opts: { status: "open" | "false_positive"; reason?: string }) => {
      update((ledger) => {
        const f = transition(findById(ledger, id), opts.status, "triage", { reason: opts.reason });
        print(`${id}: ${opts.status}`);
        return replace(ledger, f);
      });
    });

  program
    .command("score <id>")
    .description("set a finding's CVSS 3.1 vector and compute its score")
    .requiredOption("--vector <vector>", 'e.g. "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"')
    .action((id: string, opts: { vector: string }) => {
      update((ledger) => {
        const cvss = scoreVector(opts.vector);
        print(`${id}: ${cvss.score.toFixed(1)} ${cvss.severity}`);
        return replace(ledger, { ...findById(ledger, id), cvss });
      });
    });

  program
    .command("handoff")
    .description("write a form for each finding ready for developers and mark them handed_off")
    .option("--round <n>", "round number (default: the next one)", parseRound)
    .option("--today <date>", "treat this YYYY-MM-DD date as today", parseDate)
    .action((opts: { round?: number; today?: string }) => {
      const path = ledgerPath();
      const ledger = load(path);
      const round = opts.round ?? nextRound(ledger);
      const today = opts.today ?? localToday();
      const plan = planRound(ledger, round, today);
      if (plan.untriaged) {
        print(`Warning: ${plan.untriaged} finding${plan.untriaged === 1 ? " is" : "s are"} still new and not handed off; triage first.`);
      }
      if (!plan.picked.length) return print("Nothing to hand off.");

      const dir = roundDir(dirname(path), round);
      writeRound(dir, plan, round, today);
      save(path, plan.ledger);
      const n = plan.picked.length;
      print(`Round ${round}: handed off ${n} finding${n === 1 ? "" : "s"} to ${relative(cwd, dir) || "."}`);
      if (plan.carriedOver.length) print(`Carried over: ${plan.carriedOver.join(", ")}`);
      if (plan.reopened.length) print(`Reopened after deferral: ${plan.reopened.join(", ")}`);
    });

  program
    .command("handback <dir>")
    .description("apply the decisions in a folder of filled-in forms")
    .option("--dry-run", "check the forms and show what would change, without saving")
    .option("--allow-blank", "skip forms whose decision is still blank")
    .option("--today <date>", "treat this YYYY-MM-DD date as today", parseDate)
    .action((dir: string, opts: { dryRun?: boolean; allowBlank?: boolean; today?: string }) => {
      const path = ledgerPath();
      const formDir = resolve(cwd, dir);
      const ledger = load(path);
      const { forms, errors: readErrors } = readForms(formDir);
      const r = handback(ledger, forms, {
        today: opts.today ?? localToday(),
        formDir,
        baseDir: dirname(path),
        allowBlank: opts.allowBlank,
      });
      const errors = [...readErrors, ...r.errors];
      if (errors.length) {
        const n = errors.length;
        throw new Error(
          `${n} problem${n === 1 ? "" : "s"} in ${dir}; nothing was changed:\n` +
            errors.map((e) => `  ${formatError(e)}`).join("\n"),
        );
      }

      for (const a of r.applied) print(`${a.id}: ${a.decision} -> ${a.to}${a.fixRef ? ` (${a.fixRef})` : ""}`);
      if (r.skipped.length) print(`Skipped, decision left blank: ${r.skipped.join(", ")}`);
      const n = r.applied.length;
      const formCount = `${n} form${n === 1 ? "" : "s"}`;
      if (opts.dryRun) return print(`Dry run: ${formCount} would be applied; the ledger was not changed.`);
      save(path, r.ledger);
      print(`Applied ${formCount}.`);
    });

  program
    .command("list")
    .description("list findings")
    .addOption(new Option("--status <status>").choices(STATUSES))
    .addOption(new Option("--severity <severity>").choices(SEVERITIES))
    .action((opts: { status?: string; severity?: string }) => {
      const rows = load(ledgerPath()).findings.filter(
        (f) =>
          (!opts.status || f.status === opts.status) &&
          (!opts.severity || f.cvss?.severity === opts.severity),
      );
      if (!rows.length) return print("No findings.");
      print(
        table(
          ["ID", "STATUS", "SEVERITY", "CWE", "TITLE"],
          rows.map((f) => [
            f.id,
            f.status,
            f.cvss ? `${f.cvss.severity} ${f.cvss.score.toFixed(1)}` : "-",
            f.cwe,
            f.title,
          ]),
        ),
      );
    });

  program
    .command("show <id>")
    .description("show one finding and its history")
    .action((id: string) => {
      const f = findById(load(ledgerPath()), id);
      const loc = [f.location.file, f.location.line].filter(Boolean).join(":");
      print(`${f.id}  ${f.title}`);
      print(`status:      ${f.status}${f.duplicateOf ? ` (of ${f.duplicateOf})` : ""}`);
      print(`cwe:         ${f.cwe}`);
      print(`cvss:        ${f.cvss ? `${f.cvss.score.toFixed(1)} ${f.cvss.severity}  ${f.cvss.vector}` : "-"}`);
      print(`location:    ${loc}${f.location.endpoint ? `  (${f.location.endpoint})` : ""}`);
      print(`fingerprint: ${f.fingerprint.slice(0, 12)}`);
      if (f.falsePositiveReason) print(`fp reason:   ${f.falsePositiveReason}`);
      if (f.deferred) print(`deferred:    ${f.deferred.reason} (revisit ${f.deferred.until})`);
      if (f.dispute) print(`dispute:     ${f.dispute.rationale}${f.dispute.outcome ? ` [${f.dispute.outcome}]` : ""}`);
      print();
      print(f.description);
      print();
      print(`Evidence: ${f.evidence}`);
      if (f.location.snippet) {
        print();
        print(f.location.snippet);
      }
      print();
      print("History:");
      for (const h of f.history) {
        print(`  ${h.at}  ${h.from} -> ${h.to} (${h.by})${h.note ? ` ${h.note}` : ""}`);
      }
    });

  try {
    await program.parseAsync(args, { from: "user" });
    return { code: 0, out, err };
  } catch (e) {
    if (e instanceof CommanderError) return { code: e.exitCode, out, err };
    err += `error: ${(e as Error).message}\n`;
    return { code: 1, out, err };
  }
}

function parseRawFindings(path: string) {
  let json: unknown;
  try {
    json = JSON.parse(readFileSync(path, "utf8"));
  } catch (e) {
    throw new Error(`cannot read ${path}: ${(e as Error).message}`, { cause: e });
  }
  const parsed = RawFindings.safeParse(json);
  if (!parsed.success) {
    const issues = parsed.error.issues.map((i) => {
      const [index, ...rest] = i.path;
      const where = index === undefined ? "(root)" : `[${String(index)}]${rest.map((p) => `.${String(p)}`).join("")}`;
      return `  ${where}: ${i.message}`;
    });
    throw new Error(`${path} has invalid findings:\n${issues.join("\n")}`);
  }
  return parsed.data;
}

function parseRound(value: string): number {
  if (!/^\d+$/.test(value) || Number(value) < 1) throw new InvalidArgumentError("must be a whole number, 1 or more");
  return Number(value);
}

function parseDate(value: string): string {
  if (!isRealDate(value)) throw new InvalidArgumentError("must be a real date in YYYY-MM-DD");
  return value;
}

/** Today's date in the local time zone, as YYYY-MM-DD. */
function localToday(): string {
  const d = new Date();
  return `${d.getFullYear()}-${String(d.getMonth() + 1).padStart(2, "0")}-${String(d.getDate()).padStart(2, "0")}`;
}

const byId = (a: Finding, b: Finding) => Number(a.id.slice(2)) - Number(b.id.slice(2));

function table(header: string[], rows: string[][]): string {
  const widths = header.map((h, i) => Math.max(h.length, ...rows.map((r) => r[i]!.length)));
  const line = (cells: string[]) =>
    cells.map((c, i) => (i === cells.length - 1 ? c : c.padEnd(widths[i]!))).join("  ");
  return [line(header), ...rows.map(line)].join("\n");
}

function isMain(): boolean {
  const entry = process.argv[1];
  if (!entry) return false;
  try {
    return import.meta.url === pathToFileURL(realpathSync(entry)).href;
  } catch {
    return false;
  }
}

if (isMain()) {
  const r = await runCli(process.argv.slice(2), { cwd: process.cwd() });
  process.stdout.write(r.out);
  process.stderr.write(r.err);
  process.exitCode = r.code;
}
