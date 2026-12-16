/**
 * Handback: read the forms developers filled in, check every one, and apply
 * them to the ledger only if all of them are valid.
 */
import { existsSync, readdirSync, readFileSync, statSync } from "node:fs";
import { join, relative, resolve, sep } from "node:path";
import { splitFrontmatter } from "./frontmatter.js";
import { findById, isRealDate, replace, transition } from "./ledger.js";
import { DECISIONS, type Decision, type Ledger, type Status } from "./schema.js";

export interface ParsedForm {
  file: string;
  data: Record<string, unknown>;
  notes: string;
}

export interface FormError {
  file: string;
  field: string;
  message: string;
}

export interface Applied {
  id: string;
  decision: Decision;
  to: Status;
  fixRef?: string;
}

export interface HandbackResult {
  /** The updated ledger, or the original one (same object) if there were errors. */
  ledger: Ledger;
  applied: Applied[];
  /** Ids of forms left blank, when allowBlank is set. */
  skipped: string[];
  errors: FormError[];
}

export interface HandbackOptions {
  /** YYYY-MM-DD; a deferral must be later than this. */
  today: string;
  /** Folder the forms are in; patch-file fix_refs are relative to it. */
  formDir: string;
  /** Folder of the ledger; stored patch paths are relative to it. */
  baseDir: string;
  allowBlank?: boolean;
  now?: Date;
}

const TARGET: Record<Decision, Status> = {
  fixed: "fix_claimed",
  not_fixed: "not_fixed",
  deferred: "deferred",
  dispute: "disputed",
};

const FORM_FILE = /^F-.*\.md$/;
const SHA = /^[0-9a-f]{7,40}$/i;

export function formatError(e: FormError): string {
  return `${e.file}: ${e.field}: ${e.message}`;
}

/** The developer's text under "## Developer notes", without HTML comments. */
export function developerNotes(body: string): string {
  const m = /^## Developer notes[ \t]*$/m.exec(body);
  if (!m) return "";
  const rest = body.slice(m.index + m[0].length);
  const next = /^## /m.exec(rest);
  return (next ? rest.slice(0, next.index) : rest).replace(/<!--[^]*?-->/g, "").trim();
}

/** Reads every F-*.md file in `dir`, in name order. Unparseable files become errors. */
export function readForms(dir: string): { forms: ParsedForm[]; errors: FormError[] } {
  const files = readdirSync(dir)
    .filter((name) => FORM_FILE.test(name) && statSync(join(dir, name)).isFile())
    .sort();
  if (!files.length) throw new Error(`no forms (F-*.md) in ${dir}`);

  const forms: ParsedForm[] = [];
  const errors: FormError[] = [];
  for (const file of files) {
    try {
      const { data, body } = splitFrontmatter(readFileSync(join(dir, file), "utf8"));
      forms.push({ file, data, notes: developerNotes(body) });
    } catch (e) {
      errors.push({ file, field: "frontmatter", message: (e as Error).message });
    }
  }
  return { forms, errors };
}

/** A frontmatter value as trimmed text; anything that is not a plain value is shown as JSON. */
function text(v: unknown): string {
  if (v === undefined || v === null) return "";
  return typeof v === "string" ? v.trim() : JSON.stringify(v);
}

interface Valid {
  form: ParsedForm;
  id: string;
  decision: Decision;
  fixRef?: string;
  deferUntil?: string;
}

export function handback(ledger: Ledger, forms: ParsedForm[], opts: HandbackOptions): HandbackResult {
  const errors: FormError[] = [];
  const valid: Valid[] = [];
  const skipped: string[] = [];
  const seen = new Map<string, string>();

  for (const form of forms) {
    const err = (field: string, message: string) => errors.push({ file: form.file, field, message });

    const id = text(form.data.id);
    if (!id) {
      err("id", "missing");
      continue;
    }
    const fileId = /^F-\d+/.exec(form.file)?.[0];
    if (fileId && fileId !== id) err("id", `${id} does not match the file name`);
    const firstFile = seen.get(id);
    if (firstFile) err("id", `${id} also appears in ${firstFile}`);
    seen.set(id, firstFile ?? form.file);

    const finding = ledger.findings.find((f) => f.id === id);
    if (!finding) {
      err("id", `no finding ${id} in the ledger`);
      continue;
    }
    if (finding.status !== "handed_off") {
      err("id", `${id} is ${finding.status}, not handed_off; was this form already handed back?`);
      continue;
    }
    const round = text(form.data.round);
    if (round !== String(finding.round)) {
      err("round", `this form is from round ${round || "?"}, but ${id} is in round ${finding.round}; use the latest form`);
    }

    const raw = text(form.data.decision);
    if (!raw) {
      if (opts.allowBlank) skipped.push(id);
      else err("decision", `missing; choose ${DECISIONS.slice(0, -1).join(", ")} or ${DECISIONS.at(-1)}`);
      continue;
    }
    const decision = raw.toLowerCase() as Decision;
    if (!DECISIONS.includes(decision)) {
      err("decision", `"${raw}" is not one of ${DECISIONS.join(", ")}`);
      continue;
    }

    const v: Valid = { form, id, decision };
    if (decision === "fixed") {
      const ref = text(form.data.fix_ref);
      if (!ref) err("fix_ref", "required when decision is fixed");
      else if (SHA.test(ref)) v.fixRef = ref.toLowerCase();
      else if (/\.(patch|diff)$/.test(ref) && existsSync(resolve(opts.formDir, ref))) {
        v.fixRef = relative(opts.baseDir, resolve(opts.formDir, ref)).split(sep).join("/");
      } else {
        err("fix_ref", `"${ref}" is not a commit SHA (7 to 40 hex characters) or an existing .patch or .diff file`);
      }
    }
    if (decision === "deferred") {
      const until = text(form.data.defer_until);
      if (!until) err("defer_until", "required when decision is deferred");
      else if (!isRealDate(until)) err("defer_until", `must be a real date in YYYY-MM-DD, got "${until}"`);
      else if (until <= opts.today) err("defer_until", `must be after today (${opts.today})`);
      else v.deferUntil = until;
      if (!form.notes) err("notes", "say why the fix must wait in the Developer notes section");
    }
    if (decision === "dispute" && !form.notes) {
      err("notes", "say why this is not a real issue in the Developer notes section");
    }
    valid.push(v);
  }

  if (errors.length) return { ledger, applied: [], skipped: [], errors };

  let next = ledger;
  const applied: Applied[] = [];
  for (const v of valid) {
    const to = TARGET[v.decision];
    const notes = v.form.notes || undefined;
    const f = transition(findById(next, v.id), to, "dev", {
      fixRef: v.fixRef,
      until: v.deferUntil,
      reason: notes,
      note: notes ?? (v.fixRef ? `fix ${v.fixRef}` : undefined),
      now: opts.now,
    });
    next = replace(next, f);
    applied.push({ id: v.id, decision: v.decision, to, ...(v.fixRef ? { fixRef: v.fixRef } : {}) });
  }
  return { ledger: next, applied, skipped, errors };
}
