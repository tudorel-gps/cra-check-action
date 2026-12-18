import type { CheckReport } from "../../cra-check/src/check";
import type { FailOn } from "./inputs";

const SEV_ORDER = ["CRITICAL", "HIGH", "MEDIUM", "LOW", "UNKNOWN", "NONE"] as const;
type Sev = (typeof SEV_ORDER)[number];

const THRESHOLD: Record<Exclude<FailOn, "none">, Sev> = { critical: "CRITICAL", high: "HIGH", medium: "MEDIUM", low: "LOW" };

export interface Decision {
  failed: boolean;
  /** e.g. "3 critical finding(s)" */
  reason?: string;
}

/** Decide whether the job fails, based on findings at or above the configured severity. */
export function decideFailure(report: CheckReport, failOn: FailOn): Decision {
  if (failOn === "none" || !report.vulnerabilities) return { failed: false };
  const cutoff = SEV_ORDER.indexOf(THRESHOLD[failOn]);
  const relevant = report.vulnerabilities.findings.filter((f) => SEV_ORDER.indexOf(f.severity) <= cutoff && f.severity !== "NONE");
  if (relevant.length === 0) return { failed: false };
  const worst = relevant.map((f) => f.severity).sort((a, b) => SEV_ORDER.indexOf(a) - SEV_ORDER.indexOf(b))[0];
  return { failed: true, reason: `${relevant.length} finding(s) at or above "${failOn}" (worst: ${worst})` };
}

/** Markdown for the GitHub job summary page. */
export function buildSummary(report: CheckReport, sbomPath: string | null, failOn: FailOn): string {
  const s = report.severity;
  const lines: string[] = [];
  lines.push(`## CRA Check - ${report.product.name}${report.product.version ? ` ${report.product.version}` : ""}`);
  lines.push("");
  if (report.vulnerabilities) {
    const counts = SEV_ORDER.filter((k) => s[k] > 0)
      .map((k) => `${k} ${s[k]}`)
      .join(", ");
    lines.push(`**${report.vulnerabilities.findings.length}** known vulnerability finding(s)${counts ? `: ${counts}` : "."}`);
  } else {
    lines.push("Vulnerability check: **not run** (offline or OSV.dev unreachable). No findings does not mean no vulnerabilities.");
  }
  lines.push("");
  lines.push(`| Metric | Value |`);
  lines.push(`| --- | --- |`);
  lines.push(`| Files scanned | ${report.files.length} |`);
  lines.push(`| Components | ${report.components} (${report.direct} direct) |`);
  lines.push(`| Ecosystems | ${report.ecosystems.join(", ") || "n/a"} |`);
  lines.push(`| SBOM | ${sbomPath ? `\`${sbomPath}\` (CycloneDX ${report.sbom.specVersion})` : "not written"} |`);
  lines.push(`| Fail on | ${failOn} |`);
  lines.push("");
  const findings = report.vulnerabilities?.findings.slice(0, 15) ?? [];
  if (findings.length) {
    lines.push("### Findings");
    lines.push("");
    lines.push("| Severity | CVSS | ID | Component | Fixed in |");
    lines.push("| --- | --- | --- | --- | --- |");
    for (const f of findings) {
      lines.push(`| ${f.severity} | ${f.score ?? "-"} | [${f.id}](${f.url}) | ${f.component.name}@${f.component.version} | ${f.fixedVersions.join(", ") || "no known fix"} |`);
    }
    lines.push("");
  }
  const flagged = report.licenses.filter((l) => l.risk !== "permissive");
  if (flagged.length) {
    lines.push("### Licenses to review");
    lines.push("");
    for (const l of flagged.slice(0, 10)) lines.push(`- ${l.license}: ${l.riskLabel} (${l.count} component(s))`);
    lines.push("");
  }
  lines.push("### CRA items this tool cannot check for you");
  lines.push("");
  for (const item of CHECKLIST_FOR_SUMMARY) lines.push(`- [ ] ${item}`);
  lines.push("");
  lines.push("_Templates and a guided checklist: https://cra.tefitzco.com_");
  lines.push("");
  lines.push("_Not legal advice. Verify against Regulation (EU) 2024/2847._");
  return lines.join("\n");
}

const CHECKLIST_FOR_SUMMARY = [
  "Scope and product category (Art. 2, Art. 7, Annex III-IV)",
  "Cybersecurity risk assessment (Art. 13(2)-(3))",
  "Technical documentation (Art. 31, Annex VII)",
  "Conformity assessment and CE marking (Art. 28-32)",
  "Support period decided and published (Art. 13(8))",
  "Coordinated vulnerability disclosure policy and contact (Annex I Part II(5)-(6))",
  "Article 14 reporting runbook (24h / 72h / final)",
];
