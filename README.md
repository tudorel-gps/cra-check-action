# CRA Check Action

Part of the [Tefitzco tools](https://tefitzco.com).

Runs [`cra-check`](https://github.com/tudorel-gps/cra-check) on a repository in CI: generates a **CycloneDX 1.5 SBOM**, checks every dependency against **OSV.dev**, uploads the SBOM as a workflow artifact, writes a summary to the job page and fails (or warns) on serious vulnerabilities.

> **Not legal advice.** It is an information tool that helps you prepare for EU Cyber Resilience Act (Regulation (EU) 2024/2847) compliance. Verify against the official text.

## Usage

```yaml
name: CRA check
on: [push, pull_request]

permissions:
  contents: read

jobs:
  cra:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - uses: tudorel-gps/cra-check-action@v1
        with:
          path: .
          fail-on: critical   # none | critical | high | medium | low
```

The SBOM is available in the run as the `cra-check-sbom` artifact and in the job summary.

## Inputs

| Input | Default | Description |
| --- | --- | --- |
| `path` | `.` | Directory or dependency file to scan |
| `sbom-name` | `sbom.cdx.json` | SBOM file name |
| `fail-on` | `critical` | Fail on findings at or above this severity (`none` never fails) |
| `upload-sbom` | `true` | Upload the SBOM as a workflow artifact |
| `offline` | `false` | Skip the OSV.dev lookup |

Malicious-package advisories (`MAL-...`) count as critical. Other advisories without a severity, such as many Rust ones, are listed as `UNKNOWN` and do not trigger `fail-on`. If OSV.dev cannot be reached, the job does not fail; the run shows a warning that the check is incomplete.

## Outputs

`sbom-path`, `findings`, `critical`, `high`.

## Supported manifests

`package.json`, `package-lock.json`, `yarn.lock`, `pnpm-lock.yaml`, `requirements.txt`, `poetry.lock`, `Pipfile.lock`, `go.mod`, `go.sum`, `Cargo.lock`, `composer.lock`, `pom.xml`, `Gemfile.lock`.

## Development

```bash
npm install
npm run build     # esbuild bundle -> dist/index.js (commit it: JS actions run dist)
```

Tests live in `tests/` and run with vitest from the monorepo root.

## License

MIT
