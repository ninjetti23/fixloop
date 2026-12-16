/**
 * The ledger and its state machine. Every status change goes through
 * `transition`, which enforces the map below and appends to history.
 */
import { readFileSync, renameSync, writeFileSync } from "node:fs";
import { Ledger, type Actor, type Finding, type Status } from "./schema.js";

export const TRANSITIONS: Readonly<Record<Status, readonly Status[]>> = {
  new: ["false_positive", "duplicate", "open"],
  open: ["handed_off"],
  handed_off: ["fix_claimed", "not_fixed", "deferred", "disputed"],
  fix_claimed: ["verified_fixed", "not_fixed"],
  not_fixed: ["handed_off"],
  deferred: ["open"],
  disputed: ["false_positive", "handed_off"],
  false_positive: [],
  duplicate: [],
  verified_fixed: [],
};

export class IllegalTransitionError extends Error {
  override name = "IllegalTransitionError";
  constructor(id: string, from: Status, to: Status) {
    const allowed = TRANSITIONS[from];
    super(
      `${id}: illegal transition ${from} -> ${to} ` +
        (allowed.length ? `(allowed: ${allowed.join(", ")})` : `(${from} is final)`),
    );
  }
}

export class MissingFieldError extends Error {
  override name = "MissingFieldError";
}

export interface TransitionOptions {
  /** Why: required for false_positive, deferred and disputed. */
  reason?: string;
  duplicateOf?: string;
  /** Revisit date for deferred, YYYY-MM-DD. */
  until?: string;
  /** Commit SHA or patch file: required for fix_claimed. */
  fixRef?: string;
  note?: string;
  now?: Date;
}

/** True for a YYYY-MM-DD string that names a real calendar date. */
export function isRealDate(s: string): boolean {
  if (!/^\d{4}-\d{2}-\d{2}$/.test(s)) return false;
  const d = new Date(`${s}T00:00:00Z`);
  return !Number.isNaN(d.getTime()) && d.toISOString().startsWith(s);
}

function requireText(id: string, to: Status, field: string, value: string | undefined): string {
  if (!value?.trim()) throw new MissingFieldError(`${id}: moving to ${to} requires ${field}`);
  return value.trim();
}

/** Returns a new finding in status `to`. Never mutates `f`. */
export function transition(f: Finding, to: Status, by: Actor, opts: TransitionOptions = {}): Finding {
  if (!TRANSITIONS[f.status].includes(to)) throw new IllegalTransitionError(f.id, f.status, to);

  const next: Finding = structuredClone(f);
  let note = opts.note;

  switch (to) {
    case "false_positive": {
      const reason = requireText(f.id, to, "a reason", opts.reason);
      next.falsePositiveReason = reason;
      if (f.status === "disputed" && next.dispute) {
        next.dispute.outcome = "accepted";
        next.dispute.reviewerNote = reason;
      }
      note ??= reason;
      break;
    }
    case "fix_claimed":
      next.fixRef = requireText(f.id, to, "a fix reference (fixRef)", opts.fixRef);
      break;
    case "duplicate": {
      const of = requireText(f.id, to, "duplicateOf", opts.duplicateOf);
      if (of === f.id) throw new MissingFieldError(`${f.id}: cannot be a duplicate of itself`);
      next.duplicateOf = of;
      break;
    }
    case "deferred": {
      const reason = requireText(f.id, to, "a reason", opts.reason);
      const until = requireText(f.id, to, "a revisit date (until)", opts.until);
      if (!isRealDate(until)) {
        throw new MissingFieldError(`${f.id}: revisit date must be a real date in YYYY-MM-DD, got ${until}`);
      }
      next.deferred = { reason, until };
      note ??= `${reason} (revisit ${until})`;
      break;
    }
    case "disputed": {
      const rationale = requireText(f.id, to, "a reason (the dispute rationale)", opts.reason);
      next.dispute = { rationale };
      note ??= rationale;
      break;
    }
    case "handed_off":
      if (f.status === "disputed" && next.dispute) {
        next.dispute.outcome = "rejected";
        if (opts.note ?? opts.reason) next.dispute.reviewerNote = opts.note ?? opts.reason;
      }
      break;
    case "open":
      delete next.deferred;
      note ??= opts.reason;
      break;
  }

  next.status = to;
  next.history.push({
    at: (opts.now ?? new Date()).toISOString(),
    from: f.status,
    to,
    by,
    ...(note ? { note } : {}),
  });
  return next;
}

export function emptyLedger(): Ledger {
  return { version: 1, findings: [] };
}

export function nextId(ledger: Ledger): string {
  const max = ledger.findings.reduce((m, f) => Math.max(m, Number(f.id.slice(2))), 0);
  return `F-${String(max + 1).padStart(4, "0")}`;
}

export function findById(ledger: Ledger, id: string): Finding {
  const f = ledger.findings.find((x) => x.id === id);
  if (!f) throw new Error(`no finding with id ${id}`);
  return f;
}

/** Returns a new ledger with `f` replacing the finding with the same id. */
export function replace(ledger: Ledger, f: Finding): Ledger {
  findById(ledger, f.id);
  return { ...ledger, findings: ledger.findings.map((x) => (x.id === f.id ? f : x)) };
}

export function load(path: string): Ledger {
  let text: string;
  try {
    text = readFileSync(path, "utf8");
  } catch (e) {
    if ((e as NodeJS.ErrnoException).code === "ENOENT") {
      throw new Error(`no ledger at ${path}; run "fixloop init" first`, { cause: e });
    }
    throw e;
  }
  let json: unknown;
  try {
    json = JSON.parse(text);
  } catch (e) {
    throw new Error(`${path} is not valid JSON: ${(e as Error).message}`, { cause: e });
  }
  const parsed = Ledger.safeParse(json);
  if (!parsed.success) {
    const issues = parsed.error.issues.map((i) => `  ${i.path.map(String).join(".")}: ${i.message}`).join("\n");
    throw new Error(`${path} is not a valid ledger:\n${issues}`);
  }
  return parsed.data;
}

/** Writes atomically (temp file + rename) so a crash never leaves a half-written ledger. */
export function save(path: string, ledger: Ledger): void {
  const valid = Ledger.parse(ledger);
  const tmp = `${path}.${process.pid}.tmp`;
  writeFileSync(tmp, JSON.stringify(valid, null, 2) + "\n");
  renameSync(tmp, path);
}
