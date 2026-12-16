import { describe, expect, it } from "vitest";
import { splitFrontmatter } from "../src/frontmatter.js";

describe("splitFrontmatter", () => {
  it("reads every value as a string, so SHAs and dates survive intact", () => {
    const { data } = splitFrontmatter(
      ["---", "fix_ref: 0123456", "defer_until: 2027-01-01", "round: 1", "flag: true", "---", "body"].join("\n"),
    );
    expect(data).toEqual({ fix_ref: "0123456", defer_until: "2027-01-01", round: "1", flag: "true" });
  });

  it("reads a blank value or comment-only value as an empty string", () => {
    const { data } = splitFrontmatter("---\ndecision:        # fixed | not_fixed\nfix_ref:\n---\n");
    expect(data).toEqual({ decision: "", fix_ref: "" });
  });

  it("returns the body after the closing fence", () => {
    const { body } = splitFrontmatter("---\na: b\n---\n\n## Finding\ntext\n");
    expect(body).toBe("\n## Finding\ntext\n");
  });

  it("accepts Windows line endings", () => {
    const { data, body } = splitFrontmatter("---\r\na: b\r\n---\r\nbody\r\n");
    expect(data).toEqual({ a: "b" });
    expect(body).toBe("body\n");
  });

  it("tolerates a leading byte-order mark", () => {
    expect(splitFrontmatter("\uFEFF---\na: b\n---\n").data).toEqual({ a: "b" });
  });

  it("rejects a file with no frontmatter", () => {
    expect(() => splitFrontmatter("# just markdown\n")).toThrow(/frontmatter.*---/);
  });

  it("rejects an unclosed block", () => {
    expect(() => splitFrontmatter("---\na: b\n\nbody")).toThrow(/closing ---/);
  });

  it("rejects invalid YAML with its location", () => {
    expect(() => splitFrontmatter("---\na: [\n---\n")).toThrow(/invalid YAML.*\(\d+:\d+\)/);
  });

  it("rejects frontmatter that is not a key/value map", () => {
    expect(() => splitFrontmatter("---\n- a\n- b\n---\n")).toThrow(/key: value/);
    expect(() => splitFrontmatter("---\njust text\n---\n")).toThrow(/key: value/);
  });

  it("treats an empty or comment-only block as no fields", () => {
    expect(splitFrontmatter("---\n---\nbody").data).toEqual({});
    expect(splitFrontmatter("---\n# nothing yet\n\n---\nbody").data).toEqual({});
  });
});
