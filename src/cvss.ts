/**
 * CVSS v3.1 base score, per the FIRST specification:
 * https://www.first.org/cvss/v3.1/specification-document (section 7 and Appendix A).
 */
import type { Cvss, Severity } from "./schema.js";

const PREFIX = "CVSS:3.1";

const WEIGHTS = {
  AV: { N: 0.85, A: 0.62, L: 0.55, P: 0.2 },
  AC: { L: 0.77, H: 0.44 },
  PR: { N: 0.85, L: 0.62, H: 0.27 }, // scope unchanged; see prWeight for changed
  UI: { N: 0.85, R: 0.62 },
  S: { U: 0, C: 0 }, // a flag, not a weight
  C: { H: 0.56, L: 0.22, N: 0 },
  I: { H: 0.56, L: 0.22, N: 0 },
  A: { H: 0.56, L: 0.22, N: 0 },
} as const;

type BaseMetric = keyof typeof WEIGHTS;
export type BaseMetrics = { [K in BaseMetric]: keyof (typeof WEIGHTS)[K] };

const BASE_METRICS = Object.keys(WEIGHTS) as BaseMetric[];

/** Temporal and environmental metrics: allowed in a vector, ignored for the base score. */
const OTHER_METRICS = new Set([
  "E", "RL", "RC", "CR", "IR", "AR", "MAV", "MAC", "MPR", "MUI", "MS", "MC", "MI", "MA",
]);

export class CvssError extends Error {
  override name = "CvssError";
}

export function parseVector(vector: string): BaseMetrics {
  const [prefix, ...parts] = vector.trim().split("/");
  if (prefix !== PREFIX) {
    throw new CvssError(`CVSS vector must start with "${PREFIX}/": ${JSON.stringify(vector)}`);
  }
  const seen = new Map<string, string>();
  for (const part of parts) {
    const m = /^([A-Z]+):([A-Za-z0-9]+)$/.exec(part);
    if (!m) throw new CvssError(`malformed CVSS metric ${JSON.stringify(part)} in ${vector}`);
    const [, key, value] = m as unknown as [string, string, string];
    if (seen.has(key)) throw new CvssError(`duplicate CVSS metric ${key} in ${vector}`);
    if (!(key in WEIGHTS) && !OTHER_METRICS.has(key)) {
      throw new CvssError(`unknown metric ${key} in ${vector}`);
    }
    if (key in WEIGHTS && !(value in WEIGHTS[key as BaseMetric])) {
      throw new CvssError(`invalid CVSS value ${key}:${value} in ${vector}`);
    }
    seen.set(key, value);
  }
  const missing = BASE_METRICS.filter((k) => !seen.has(k));
  if (missing.length) {
    throw new CvssError(`CVSS vector is missing base metrics ${missing.join(", ")}: ${vector}`);
  }
  return Object.fromEntries(BASE_METRICS.map((k) => [k, seen.get(k)])) as BaseMetrics;
}

/**
 * Round up to one decimal place, as defined in CVSS 3.1 Appendix A.
 * Works in integers to avoid floating-point noise (e.g. 0.1 + 0.2).
 */
export function roundup(input: number): number {
  const intInput = Math.round(input * 100000);
  if (intInput % 10000 === 0) return intInput / 100000;
  return (Math.floor(intInput / 10000) + 1) / 10;
}

export function severityFor(score: number): Severity {
  if (score === 0) return "None";
  if (score < 4) return "Low";
  if (score < 7) return "Medium";
  if (score < 9) return "High";
  return "Critical";
}

function prWeight(pr: BaseMetrics["PR"], scopeChanged: boolean): number {
  if (scopeChanged && pr === "L") return 0.68;
  if (scopeChanged && pr === "H") return 0.5;
  return WEIGHTS.PR[pr];
}

export function baseScore(m: BaseMetrics): number {
  const changed = m.S === "C";
  const iss = 1 - (1 - WEIGHTS.C[m.C]) * (1 - WEIGHTS.I[m.I]) * (1 - WEIGHTS.A[m.A]);
  const impact = changed ? 7.52 * (iss - 0.029) - 3.25 * Math.pow(iss - 0.02, 15) : 6.42 * iss;
  const exploitability =
    8.22 * WEIGHTS.AV[m.AV] * WEIGHTS.AC[m.AC] * prWeight(m.PR, changed) * WEIGHTS.UI[m.UI];

  if (impact <= 0) return 0;
  return changed
    ? roundup(Math.min(1.08 * (impact + exploitability), 10))
    : roundup(Math.min(impact + exploitability, 10));
}

export function scoreVector(vector: string): Cvss {
  const v = vector.trim();
  const score = baseScore(parseVector(v));
  return { vector: v, score, severity: severityFor(score) };
}
