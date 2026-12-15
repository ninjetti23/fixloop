/**
 * Duplicate detection. Two reports are the same flaw when they share a CWE,
 * a file and a sink snippet. The line number is left out on purpose: it drifts
 * between scans and between scanners.
 */
import { createHash } from "node:crypto";

export function normalizeCwe(cwe: string): string {
  const m = /^cwe-?0*(\d+)$/i.exec(cwe.trim());
  if (!m) throw new Error(`not a CWE id: ${JSON.stringify(cwe)} (expected e.g. "CWE-89")`);
  return `CWE-${m[1]}`;
}

export function normalizePath(file: string): string {
  return file
    .trim()
    .replace(/\\/g, "/")
    .split("/")
    .filter((seg) => seg !== "" && seg !== ".")
    .join("/");
}

export function normalizeSnippet(snippet: string): string {
  return snippet.replace(/\s+/g, " ").trim();
}

export function fingerprint(cwe: string, file: string, snippet = ""): string {
  // JSON-encode the tuple so that no choice of separator can make fields collide.
  const key = JSON.stringify([normalizeCwe(cwe), normalizePath(file), normalizeSnippet(snippet)]);
  return createHash("sha256").update(key).digest("hex");
}
