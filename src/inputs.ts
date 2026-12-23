export type FailOn = "none" | "critical" | "high" | "medium" | "low";

export interface ActionInputs {
  path: string;
  sbomName: string;
  failOn: FailOn;
  uploadSbom: boolean;
  offline: boolean;
}

const FAIL_ON: FailOn[] = ["none", "critical", "high", "medium", "low"];

/** Read action inputs from the INPUT_* environment variables set by GitHub, which keeps hyphens: `fail-on` is INPUT_FAIL-ON. */
export function getInputs(env: Record<string, string | undefined>): ActionInputs {
  const raw = (name: string, fallback: string) => (env[`INPUT_${name.replace(/ /g, "_").toUpperCase()}`] ?? fallback).trim() || fallback;
  const bool = (name: string, fallback: boolean) => {
    const v = raw(name, String(fallback)).toLowerCase();
    if (["true", "1", "yes"].includes(v)) return true;
    if (["false", "0", "no"].includes(v)) return false;
    throw new Error(`Input "${name}" must be true or false, got "${v}".`);
  };
  const failOn = raw("fail-on", "critical").toLowerCase() as FailOn;
  if (!FAIL_ON.includes(failOn)) throw new Error(`Input "fail-on" must be one of ${FAIL_ON.join(", ")}.`);
  const sbomName = raw("sbom-name", "sbom.cdx.json");
  if (/[\\/]/.test(sbomName) || sbomName.startsWith(".")) throw new Error('Input "sbom-name" must be a plain file name.');
  return { path: raw("path", "."), sbomName, failOn, uploadSbom: bool("upload-sbom", true), offline: bool("offline", false) };
}
