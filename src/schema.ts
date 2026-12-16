import { z } from "zod";

export const STATUSES = [
  "new",
  "false_positive",
  "duplicate",
  "open",
  "handed_off",
  "fix_claimed",
  "verified_fixed",
  "not_fixed",
  "deferred",
  "disputed",
] as const;
export const Status = z.enum(STATUSES);
export type Status = z.infer<typeof Status>;

export const SEVERITIES = ["None", "Low", "Medium", "High", "Critical"] as const;
export const Severity = z.enum(SEVERITIES);
export type Severity = z.infer<typeof Severity>;

export const Actor = z.enum(["scanner", "triage", "dev", "reverify", "human"]);
export type Actor = z.infer<typeof Actor>;

export const FindingId = z.string().regex(/^F-\d{4,}$/, "expected an id like F-0001");

export const Cwe = z
  .string()
  .regex(/^cwe-?\d+$/i, 'expected a CWE id like "CWE-89"');

export const Cvss = z.object({
  vector: z.string(),
  score: z.number().min(0).max(10),
  severity: Severity,
});
export type Cvss = z.infer<typeof Cvss>;

export const Location = z.object({
  file: z.string().min(1),
  line: z.number().int().positive().optional(),
  endpoint: z.string().optional(),
  /** The vulnerable sink code. Part of the fingerprint. */
  snippet: z.string().optional(),
});
export type Location = z.infer<typeof Location>;

export const HistoryEntry = z.object({
  at: z.string().datetime(),
  from: Status,
  to: Status,
  by: Actor,
  note: z.string().optional(),
});
export type HistoryEntry = z.infer<typeof HistoryEntry>;

export const Dispute = z.object({
  rationale: z.string(),
  outcome: z.enum(["accepted", "rejected"]).optional(),
  reviewerNote: z.string().optional(),
});

export const Deferral = z.object({
  reason: z.string().min(1),
  until: z.string().regex(/^\d{4}-\d{2}-\d{2}$/, "expected YYYY-MM-DD"),
});

export const Finding = z.object({
  id: FindingId,
  fingerprint: z.string().regex(/^[0-9a-f]{64}$/),
  title: z.string().min(1),
  cwe: Cwe,
  cvss: Cvss.optional(),
  location: Location,
  description: z.string(),
  evidence: z.string(),
  /** Suggested fix, shown on the handoff form. */
  remediation: z.string().optional(),
  status: Status,
  duplicateOf: FindingId.optional(),
  falsePositiveReason: z.string().optional(),
  round: z.number().int().nonnegative(),
  check: z.string().optional(),
  /** Commit SHA or patch file from the latest claimed fix. */
  fixRef: z.string().optional(),
  dispute: Dispute.optional(),
  deferred: Deferral.optional(),
  history: z.array(HistoryEntry),
});
export type Finding = z.infer<typeof Finding>;

export const Ledger = z.object({
  version: z.literal(1),
  findings: z.array(Finding),
});
export type Ledger = z.infer<typeof Ledger>;

/** What a scanner (or the scan skill) emits; `fixloop import` reads an array of these. */
export const RawFinding = z.object({
  title: z.string().min(1),
  cwe: Cwe,
  location: Location,
  description: z.string().min(1),
  evidence: z.string().min(1),
  remediation: z.string().optional(),
  cvssVector: z.string().optional(),
});
export type RawFinding = z.infer<typeof RawFinding>;

export const RawFindings = z.array(RawFinding);

/** What a developer may answer on a handoff form. */
export const DECISIONS = ["fixed", "not_fixed", "deferred", "dispute"] as const;
export type Decision = (typeof DECISIONS)[number];
