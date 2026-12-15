import { describe, expect, it } from "vitest";
import { parseVector, roundup, scoreVector, severityFor } from "../src/cvss.js";

// Expected scores taken from the FIRST CVSS v3.1 calculator
// (https://www.first.org/cvss/calculator/3.1).
const SAMPLES: [string, number, string][] = [
  ["CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H", 9.8, "Critical"],
  ["CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:H", 10.0, "Critical"],
  ["CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:C/C:L/I:L/A:N", 6.1, "Medium"],
  ["CVSS:3.1/AV:L/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:H", 7.8, "High"],
  ["CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:L/I:N/A:N", 3.7, "Low"],
  ["CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:N/A:N", 6.5, "Medium"],
  ["CVSS:3.1/AV:N/AC:L/PR:H/UI:N/S:C/C:H/I:H/A:H", 9.1, "Critical"],
  ["CVSS:3.1/AV:P/AC:H/PR:H/UI:R/S:U/C:L/I:N/A:N", 1.6, "Low"],
  ["CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:N", 0.0, "None"],
];

describe("scoreVector", () => {
  it.each(SAMPLES)("%s = %d (%s)", (vector, score, severity) => {
    expect(scoreVector(vector)).toEqual({ vector, score, severity });
  });

  it("accepts metrics in any order", () => {
    expect(scoreVector("CVSS:3.1/A:H/I:H/C:H/S:U/UI:N/PR:N/AC:L/AV:N").score).toBe(9.8);
  });

  it("ignores temporal and environmental metrics for the base score", () => {
    expect(scoreVector("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H/E:P/RL:O").score).toBe(9.8);
  });
});

describe("parseVector rejects malformed vectors", () => {
  it.each([
    ["AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H", /CVSS:3\.1/],
    ["CVSS:3.0/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H", /CVSS:3\.1/],
    ["CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H", /missing.*A/],
    ["CVSS:3.1/AV:N/AV:L/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H", /duplicate.*AV/],
    ["CVSS:3.1/AV:X/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H", /AV:X/],
    ["CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H/ZZ:1", /unknown metric ZZ/],
    ["CVSS:3.1/AV:N//AC:L", /malformed/],
    ["", /CVSS:3\.1/],
  ])("%s", (vector, message) => {
    expect(() => parseVector(vector)).toThrow(message);
  });
});

describe("helpers", () => {
  it("roundup follows the CVSS 3.1 spec, avoiding float noise", () => {
    expect(roundup(4.02)).toBe(4.1);
    expect(roundup(4.0)).toBe(4.0);
    expect(roundup(4.00001)).toBe(4.1);
    // The spec works to 5 decimal places, so anything smaller is noise.
    expect(roundup(4.000001)).toBe(4.0);
    // 0.1 + 0.2 = 0.30000000000000004 in floating point; must not round up to 0.4.
    expect(roundup(0.1 + 0.2)).toBe(0.3);
  });

  it.each([
    [0, "None"],
    [0.1, "Low"],
    [3.9, "Low"],
    [4.0, "Medium"],
    [6.9, "Medium"],
    [7.0, "High"],
    [8.9, "High"],
    [9.0, "Critical"],
    [10, "Critical"],
  ])("severityFor(%d) = %s", (score, sev) => expect(severityFor(score)).toBe(sev));
});
