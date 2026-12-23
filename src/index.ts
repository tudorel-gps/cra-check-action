import fs from "node:fs";
import path from "node:path";
import { DefaultArtifactClient } from "@actions/artifact";
import { runCheck } from "../../cra-check/src/check";
import { renderText } from "../../cra-check/src/cli";
import { getInputs } from "./inputs";
import { buildSummary, decideFailure } from "./summary";

function setOutput(name: string, value: string) {
  const file = process.env.GITHUB_OUTPUT;
  if (file) fs.appendFileSync(file, `${name}=${value}\n`, "utf8");
  else console.log(`::set-output name=${name}::${value}`);
}

function writeSummary(md: string) {
  const file = process.env.GITHUB_STEP_SUMMARY;
  if (file) fs.appendFileSync(file, md + "\n", "utf8");
  else console.log(md);
}

async function uploadArtifact(sbomPath: string, artifactName: string) {
  const client = new DefaultArtifactClient();
  const res = await client.uploadArtifact(artifactName, [sbomPath], path.dirname(sbomPath), { retentionDays: 30 });
  return res.id;
}

export async function run(): Promise<number> {
  const inputs = getInputs(process.env);
  const sbomPath = path.join(process.cwd(), inputs.sbomName);
  const report = await runCheck({ target: inputs.path, sbomPath, offline: inputs.offline, fetchImpl: fetch });
  console.log(renderText(report, false));

  setOutput("sbom-path", sbomPath);
  setOutput("findings", String(report.vulnerabilities?.findings.length ?? 0));
  setOutput("critical", String(report.severity.CRITICAL));
  setOutput("high", String(report.severity.HIGH));

  if (inputs.uploadSbom && report.sbomPath) {
    if (process.env.ACTIONS_RUNTIME_TOKEN) {
      try {
        const id = await uploadArtifact(report.sbomPath, "cra-check-sbom");
        console.log(`SBOM uploaded as artifact cra-check-sbom (id ${id}).`);
      } catch (e) {
        console.log(`::warning::Could not upload the SBOM artifact: ${(e as Error).message}`);
      }
    } else {
      console.log("::notice::Artifact upload skipped (not running inside GitHub Actions).");
    }
  }

  writeSummary(buildSummary(report, report.sbomPath, inputs.failOn));

  if (report.incomplete) console.log(`::warning::CRA Check: the vulnerability check is incomplete. ${report.incomplete}`);

  const decision = decideFailure(report, inputs.failOn);
  if (decision.failed) {
    console.log(`::error::CRA Check: ${decision.reason}`);
    return 1;
  }
  return 0;
}

run()
  .then((code) => {
    process.exitCode = code;
  })
  .catch((e: Error) => {
    console.log(`::error::CRA Check failed: ${e.message}`);
    process.exitCode = 1;
  });
