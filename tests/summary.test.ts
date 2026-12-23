import { describe, expect, test } from "vitest";
import path from "node:path";
import { getInputs } from "../src/inputs";
import { buildSummary, decideFailure } from "../src/summary";
import { runCheck } from "../../cra-check/src/check";

const fixtures = path.join(__dirname, "../../cra-check/tests/fixtures");

describe("action inputs", () => {
  test("defaults", () => {
    expect(getInputs({})).toEqual({ path: ".", sbomName: "sbom.cdx.json", failOn: "critical", uploadSbom: true, offline: false });
  });
  test("reads INPUT_* variables with the names GitHub sets (hyphens kept)", () => {
    expect(
      getInputs({ INPUT_PATH: "sub/dir", "INPUT_SBOM-NAME": "x.json", "INPUT_FAIL-ON": "high", "INPUT_UPLOAD-SBOM": "false", INPUT_OFFLINE: "true" }),
    ).toEqual({ path: "sub/dir", sbomName: "x.json", failOn: "high", uploadSbom: false, offline: true });
  });
  test("rejects bad values", () => {
    expect(() => getInputs({ "INPUT_FAIL-ON": "apocalyptic" })).toThrow();
    expect(() => getInputs({ "INPUT_UPLOAD-SBOM": "maybe" })).toThrow();
    expect(() => getInputs({ "INPUT_SBOM-NAME": "../evil.json" })).toThrow();
  });
});

describe("action summary and failure decision", () => {
  test("offline report never fails and summary has the checklist", async () => {
    const report = await runCheck({ target: path.join(fixtures, "rust-app"), sbomPath: null, offline: true });
    expect(decideFailure(report, "critical")).toEqual({ failed: false });
    const md = buildSummary(report, null, "critical");
    expect(md).toContain("CRA Check");
    expect(md).toContain("| Components |");
    expect(md).toContain("CRA items this tool cannot check for you");
    expect(md).toContain("Not legal advice");
    expect(md).toContain("not run");
  });

  test("fails on findings at or above the threshold", () => {
    const base = { vulnerabilities: { findings: [] }, severity: {} } as never;
    const report = {
      ...(base as object),
      vulnerabilities: {
        findings: [
          { severity: "CRITICAL", id: "A", score: 9.8, url: "", component: { name: "a", version: "1" }, fixedVersions: [] },
          { severity: "LOW", id: "B", score: 2, url: "", component: { name: "b", version: "1" }, fixedVersions: [] },
        ],
        scanned: 2,
        skipped: 0,
        warnings: [],
      },
    } as never;
    expect(decideFailure(report, "critical")).toMatchObject({ failed: true });
    expect(decideFailure(report, "low")).toMatchObject({ failed: true });
    expect(decideFailure(report, "none")).toEqual({ failed: false });
  });
});
