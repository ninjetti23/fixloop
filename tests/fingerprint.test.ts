import { describe, expect, it } from "vitest";
import { fingerprint, normalizeCwe, normalizePath, normalizeSnippet } from "../src/fingerprint.js";

const SNIPPET = "models.sequelize.query(`SELECT * FROM Products WHERE name LIKE '%${criteria}%'`)";
const base = fingerprint("CWE-89", "routes/search.ts", SNIPPET);

describe("fingerprint", () => {
  it("is a sha256 hex digest", () => {
    expect(base).toMatch(/^[0-9a-f]{64}$/);
  });

  it("ignores whitespace and indentation differences", () => {
    const reflowed = "  models.sequelize.query(`SELECT *  FROM Products\n\tWHERE name LIKE '%${criteria}%'`)  ";
    expect(fingerprint("CWE-89", "routes/search.ts", reflowed)).toBe(base);
  });

  it("ignores path prefix and separator differences", () => {
    expect(fingerprint("CWE-89", "./routes/search.ts", SNIPPET)).toBe(base);
    expect(fingerprint("CWE-89", "routes\\search.ts", SNIPPET)).toBe(base);
    expect(fingerprint("CWE-89", ".\\routes\\search.ts", SNIPPET)).toBe(base);
  });

  it("ignores CWE spelling differences", () => {
    expect(fingerprint("cwe-89", "routes/search.ts", SNIPPET)).toBe(base);
    expect(fingerprint("CWE89", "routes/search.ts", SNIPPET)).toBe(base);
    expect(fingerprint("CWE-089", "routes/search.ts", SNIPPET)).toBe(base);
  });

  it("changes when the CWE, file or snippet changes", () => {
    expect(fingerprint("CWE-79", "routes/search.ts", SNIPPET)).not.toBe(base);
    expect(fingerprint("CWE-89", "routes/login.ts", SNIPPET)).not.toBe(base);
    expect(fingerprint("CWE-89", "routes/search.ts", SNIPPET.replace("Products", "Users"))).not.toBe(base);
  });

  it("does not let field boundaries collide", () => {
    expect(fingerprint("CWE-1", "a|b", "c")).not.toBe(fingerprint("CWE-1", "a", "b|c"));
  });

  it("falls back to file-level identity when there is no snippet", () => {
    expect(fingerprint("CWE-89", "routes/search.ts")).toBe(fingerprint("CWE-89", "./routes/search.ts", "  "));
  });
});

describe("normalizers", () => {
  it.each([
    ["CWE-89", "CWE-89"],
    ["cwe-89", "CWE-89"],
    ["CWE89", "CWE-89"],
    ["cwe-0079", "CWE-79"],
  ])("normalizeCwe(%s) = %s", (input, out) => expect(normalizeCwe(input)).toBe(out));

  it("rejects something that is not a CWE", () => {
    expect(() => normalizeCwe("SQLi")).toThrow(/CWE/);
  });

  it.each([
    ["routes/search.ts", "routes/search.ts"],
    ["./routes/search.ts", "routes/search.ts"],
    ["routes\\search.ts", "routes/search.ts"],
    ["././routes//search.ts", "routes/search.ts"],
  ])("normalizePath(%s) = %s", (input, out) => expect(normalizePath(input)).toBe(out));

  it("collapses snippet whitespace", () => {
    expect(normalizeSnippet(" a \n\t b  c ")).toBe("a b c");
  });
});
