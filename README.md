# OneQueue Scan

A GitHub Action that runs Trivy, Semgrep and
Gitleaks inside your own pipeline and uploads only **redacted findings** to
OneQueue.

**Your source code never leaves the runner.** Scanning happens in your job.
What is uploaded is a small, rebuilt SARIF document made of rule IDs, file
paths, line numbers and rule text. It never contains code snippets, secret
values or environment variables. Scoring, de-duplication and policy run on
the OneQueue servers; none of that logic is in this repository.

This action is public so you can review exactly what it sends. It is not open
source; see [LICENSE](LICENSE).

## Quick start

```yaml
# .github/workflows/onequeue.yml
name: OneQueue

on:
  workflow_dispatch:
  push:
    branches: [main, master] # change to your default branch if different, e.g. develop
  pull_request:
  schedule:
    - cron: '0 3 * * *' # daily, so new vulnerabilities in unchanged code show up

permissions:
  contents: read

jobs:
  scan:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@3d3c42e5aac5ba805825da76410c181273ba90b1 # v7.0.1
        with:
          persist-credentials: false

      - uses: onequeuedev/onequeue@v1
        with:
          api-key: ${{ secrets.ONEQUEUE_API_KEY }}
```

After you commit the file, open the Actions tab → OneQueue Scan → Run workflow, to create your first
scan right away (it scans the default branch, which becomes your baseline). If you skip this, your
first full scan runs tonight.

`@v1` follows every 1.x release. To pin an exact release instead, use its
40-character commit SHA (shown on the release page): `onequeuedev/onequeue@<full-commit-sha> # v1.1.0`.
A pinned SHA can't change under you; see [Which version to use](#which-version-to-use).

Do not use `pull_request_target` with this action. Plain `pull_request` is
safe: pull requests from forks get no secrets, so `api-key` is empty. The
action then prints a warning, uploads nothing, and exits successfully. It
still runs Gitleaks locally (see [Forked pull requests](#forked-pull-requests)).

### Which version to use

- **`@v1` (recommended): automatic updates within 1.x.** `v1` is a tag that moves to every 1.x release, so you get fixes and new
  features without touching your workflow. Nothing in 1.x removes or changes an input or a result in a breaking way; those changes
  go to a new major version (`@v2`), which you choose yourself.
- **A commit SHA, kept fresh by Dependabot: the strictest.** Pin the 40-character SHA of a release (it is shown on the release
  page), and let Dependabot open a pull request when a new release is out:

  ```yaml
  # .github/dependabot.yml
  version: 2
  updates:
    - package-ecosystem: github-actions
      directory: /
      schedule:
        interval: weekly
  ```

  A pinned SHA can never change under you; the tag `v1` can (that is its point).

The examples below show `@v1`. In the dashboard, the API keys page has both forms ready to copy.

### Gate mode

```yaml
      - uses: onequeuedev/onequeue@v1
        with:
          api-key: ${{ secrets.ONEQUEUE_API_KEY }}
          mode: gate
          fail-on: high        # critical (default), high or none
          gate-timeout: 60     # seconds to wait for the verdict
          on-timeout: pass     # pass (warn only, default) or fail
```

A complete, commented workflow that uploads on pushes to the default branch and
on a daily schedule, and gates pull requests, is in
[`examples/onequeue.yml`](examples/onequeue.yml).

`schedule` runs are uploaded like pushes to the default branch (use `mode: upload`
for them). A daily run matters: a vulnerability can be published against a package
you already use, and nothing in your code changed to trigger a scan.

## Requirements

- Linux runners only (`ubuntu-*` or self-hosted Linux with Docker). This is a
  Docker container action, published for `linux/amd64` and `linux/arm64`.
- Outbound HTTPS to the OneQueue API. Scanners also need to download data:
  Trivy downloads its vulnerability database, and Semgrep downloads its
  rules from the Semgrep Registry. No code is sent to either.

## Inputs

| Input | Default | Description |
| --- | --- | --- |
| `api-key` | (required) | OneQueue API key. Use the secret `ONEQUEUE_API_KEY`. Masked with `::add-mask::` and never logged. |
| `api-url` | `https://api.onequeue.dev` | API base URL. Leave unset to use the OneQueue API. Must be `https://`; `http://` is allowed only for `localhost`. |
| `scanners` | `trivy,semgrep,gitleaks` | Comma-separated list. Only these scanners run. |
| `mode` | `upload` | `upload` or `gate`. |
| `fail-on` | `critical` | Gate mode: `critical`, `high` or `none`. Sent to the server, which computes the verdict. |
| `gate-timeout` | `30` | Gate mode: seconds to wait for the verdict (1–3600). |
| `on-timeout` | `pass` | Gate mode: `pass` (warn) or `fail` when there is no verdict in time or the upload fails. |
| `semgrep-config` | `p/default` | Comma-separated Semgrep configs: registry rulesets or paths in your repo (for example `p/owasp-top-ten,.semgrep/`). |
| `gitleaks-history` | `false` | Scan git history instead of only current files. Needs `fetch-depth: 0` on checkout. |
| `dry-run` | `false` | Write the exact payload to `output-file` instead of uploading. Never fails the build. See [Dry run](#dry-run-inspect-exactly-what-would-be-sent). |
| `output-file` | `onequeue-payload.json` | Dry run only. Path relative to the workspace (no absolute paths, no `..`). |

## Outputs

| Output | Description |
| --- | --- |
| `upload-id` | OneQueue upload ID, empty if nothing was uploaded. |
| `findings` | Number of redacted findings. |
| `verdict` | `pass`, `fail`, `warn` or `n/a`. |

## Behaviour

1. Each enabled scanner runs against `$GITHUB_WORKSPACE` and writes SARIF to
   a private temp directory, which is deleted at the end of the step. If a
   scanner crashes, the action prints a warning and continues with the others.
2. Every SARIF file is redacted (see below).
3. The redacted findings are uploaded to `POST {api-url}/v1/uploads` as
   raw gzip bytes of the JSON envelope (`Content-Type: application/gzip`),
   with a `Bearer` token and an `Idempotency-Key` (one per run). Network errors, `408`, `429` and `5xx` are retried up
   to 3 times with exponential backoff (1 s, 2 s, 4 s). The same
   `Idempotency-Key` is used on every retry, so a retry can't create a
   duplicate upload. Redirects are never followed.
4. **Upload mode** finishes as soon as the upload is done and **never fails
   the build**, not even when the upload fails. Problems are printed as
   warnings.
5. **Gate mode** then polls `GET {api-url}/v1/uploads/{id}/verdict` every 2
   seconds, for up to `gate-timeout` seconds:
   - verdict `fail`: the step fails and prints the server's reason;
   - verdict `pass`: the step passes;
   - `404` (the verdict does not exist yet, which is normal right after an
     upload): treated as pending, polling continues until `gate-timeout`;
   - no verdict in time, upload failed, or verdict unavailable: `on-timeout`
     decides. An upload answered with `402` (the company's plan is not accepting
   uploads) is a **warning**, never a failure: nothing is uploaded and the
   build passes.

   **Secrets in gate mode** are decided by the server verdict whenever an
   `api-key` is present: the OneQueue baseline, your triage decisions and the
   build rules apply, and a new secret still fails the build. Gitleaks no
   longer fails the build on its own in that case. **If no verdict arrives**
   (upload failed, `402`, timeout), secrets are not waved through: a secret on a
   line the pull request itself changed fails the build, while older secrets
   only produce a warning (when the pull request's diff cannot be read, the
   log says the secrets could not be checked). `on-timeout` still decides
   about everything else. Without an `api-key` a local rule applies, see
   [Forked pull requests](#forked-pull-requests).
6. A short summary is written to the job summary: scanners run, findings
   uploaded, upload ID and gate result.

### Forked pull requests

Pull requests from forks cannot read repository secrets, so `api-key` is
empty. The action then:

- prints a warning and **uploads nothing**,
- still runs **Gitleaks locally** (the other scanners are skipped),
- in `upload` mode, warns about Gitleaks findings and exits 0,
- in `gate` mode, fails the build only for secrets **in lines the pull request
  added or changed**, and otherwise exits 0. Secrets that were already in the
  repository are reported as a warning but do not fail the check.

How the changed lines are found: on a pull request the action compares the base
commit (from the event payload) with the checked-out commit using
`git diff --unified=0`; the default checkout of a pull request is the merge of
the PR into its base, so that diff is exactly the PR. If the base commit is not
in the checkout, the action fetches it (depth 1), which works for public
repositories. Only the diff's line numbers are used; nothing from it is logged
or sent. The rule **fails closed**: if the diff cannot be read, or the run is
not a pull request, every Gitleaks finding in the workspace fails the build.
With `gitleaks-history: true` a finding counts when its file was changed by the
pull request (line numbers of older commits do not match the current file).

### Ignoring a known secret: `.gitleaksignore`

A `.gitleaksignore` file at the root of the repository is honored in every case
(the action passes `--gitleaks-ignore-path` to Gitleaks). Each line is the
fingerprint Gitleaks prints for a finding, `path:rule-id:line` (for example
`config/settings.py:github-pat:3`), or `commit:path:rule-id:line` with
`gitleaks-history: true`; `#` starts a comment. Ignored findings are not
counted, not uploaded and not part of the gate. The log says
`Honoring .gitleaksignore (N entries)`; the entries themselves are never
printed. Use it for real false positives and rotate anything that was a real
secret.

## Dry run: inspect exactly what would be sent

Set `dry-run: true` to see the exact payload before anything leaves your
runner. The action runs the scanners and the redactor as usual, then writes
the final JSON envelope to `output-file`. That file is byte for byte the
JSON that a real run gzips and uploads. Nothing is sent to the OneQueue
API, no `api-key` is needed, and the step never fails the build, in either
mode.

```yaml
      - uses: onequeuedev/onequeue@v1
        with:
          api-key: ${{ secrets.ONEQUEUE_API_KEY }}   # optional in a dry run
          dry-run: true
          output-file: onequeue-payload.json         # relative to the workspace

      - uses: actions/upload-artifact@cf430e030ddbb5b0abf93d22962f4752f3646cd9 # v7.0.2
        with:
          name: onequeue-payload
          path: onequeue-payload.json
```

Then download the artifact and read it, or search it for anything you
don't want to share, for example `grep -F 'my-secret-value' onequeue-payload.json`.

Notes:

- The scanners still download their own data (Trivy's vulnerability
  database, Semgrep's rules), as in a normal run. Only the OneQueue API is
  never contacted.
- The same secret tripwire applies: if the payload contained a secret value
  Gitleaks found, the file is not written.
- `mode` and `fail-on` are recorded in the payload as they would be sent. A
  dry run in gate mode warns about Gitleaks findings but does not fail.
- The outputs are `upload-id` empty, `findings` the number of findings, and
  `verdict` `n/a`.

## What is sent, and what is removed

The redactor does **not** edit your SARIF files. It builds a new document
from scratch and copies across only the fields listed here. Any field not on
this list, including fields that future scanner versions add, is dropped.

### Sent

| Data | Source |
| --- | --- |
| Tool name and version | SARIF `tool.driver` and the image's pinned versions |
| Rule ID | `result.ruleId` |
| Rule name, short description | `rule.name`, `rule.shortDescription` (scrubbed, max 256/512 chars) |
| Rule help link | `rule.helpUri` (`https://` only) |
| Severity | `result.level`, `rule.properties["security-severity"]` (number) |
| File path | repository-relative path only |
| Line range | `startLine`, `endLine` |
| Message | rebuilt per scanner (see below), scrubbed, max 1000 chars |
| Fixed version | Trivy's `Fixed Version`, as `result.properties.fixedVersion` |
| Run metadata | repository, commit SHA, ref, event name, the repository's default branch, PR number (and head SHA and branch names, scrubbed), run ID, run attempt, run URL, action version, scanner versions, status and finding counts, `mode`, `fail-on` |
| Coverage gaps | scanners that failed or were not enabled (name and a short reason such as `exited with code 2`), and the base images named in your Dockerfiles' `FROM` lines that were not scanned (the image reference only, for example `node:24-slim`; nothing is pulled, and no file paths are sent) |

### Removed

- **Source code:** `region.snippet`, `contextRegion`, `artifactContent`,
  `run.artifacts` (contents and hashes), `fixes`, `codeFlows`,
  `relatedLocations`, `stacks`, `attachments`, `graphs`.
- **Secrets:** the Gitleaks `Secret` and `Match` values, snippets,
  `fingerprints` / `partialFingerprints` (including the Gitleaks fingerprint,
  which embeds the secret), and the matched code that Semgrep interpolates
  into its messages.
- **Commit author data:** commit SHA of the leak, author, email, date and
  commit message (Gitleaks history mode).
- **Environment:** `invocations` (command line, environment variables,
  working directory, machine, account), `originalUriBaseIds` (absolute runner
  paths), and every `properties` bag apart from the two keys listed above.
  Environment variables are never read into the payload.
- **Paths outside the workspace:** a finding whose path is absolute outside
  `$GITHUB_WORKSPACE`, contains `..`, or is a non-file URI keeps its rule and
  message but loses its location.

### Per-scanner rules

| Scanner | Command | Message sent |
| --- | --- | --- |
| Trivy | `trivy fs --scanners vuln,misconfig --disable-telemetry` | Rebuilt from the `Package`, `Installed Version`, `Vulnerability`, `Severity`, `Fixed Version`, `Artifact`, `Type`, `Message` and `Link` lines only. Trivy's secret scanner is off, and any Trivy result tagged `secret` is dropped. |
| Semgrep | `semgrep scan --metrics=off` | The rule's static description. The result message is never used, because Semgrep inserts matched code into it. |
| Gitleaks | `gitleaks dir` (or `gitleaks git` with `gitleaks-history: true`) | Generated by the action: `<rule-id>: secret detected`. |

### Extra safeguards

- **Scrubbing.** Every string that is kept (rule ids, names and descriptions, link targets without query strings, branch names, coverage notes) is scanned for secret patterns (cloud
  keys, tokens, JWTs, private keys, `password=...`, credentials in URLs, long
  random strings), which are replaced with `[REDACTED]`.
- **Tripwire.** Before uploading, the action checks the final payload for
  every secret value Gitleaks found on the runner, in raw, JSON-escaped,
  URL-encoded and base64 form. If one is found, the upload is aborted.
- **Logs.** Scanner stdout is discarded. On a crash, the tail of stderr is
  printed with workflow commands disabled, and the API key and Gitleaks
  secret values are replaced with `***`.

The unit tests plant fake secrets in every one of these fields, plus
randomly generated extra fields, and check that the secrets never appear in
the gzip payload ([test/redact.test.ts](test/redact.test.ts),
[test/run.test.ts](test/run.test.ts)).

### Sample payload

An example of the decompressed body of `POST /v1/uploads`, trimmed to one
finding per scanner. The scanned repository contained `lodash@4.17.20`, a SQL
query built with string formatting, and a hard-coded GitHub token. The
Semgrep and Gitleaks entries are copied from the smoke test's real output.
The metadata values are illustrative.

```json
{
  "schemaVersion": 1,
  "mode": "gate",
  "failOn": "critical",
  "metadata": {
    "repository": "acme/app",
    "sha": "9f2c1e0d4b7a8c6e5f3d2b1a0c9e8d7f6a5b4c3d",
    "ref": "refs/pull/42/merge",
    "eventName": "pull_request",
    "defaultBranch": "main",
    "branch": "feature/login",
    "baseRef": "main",
    "pullRequest": { "number": 42, "headSha": "1a2b3c4d5e6f7a8b9c0d1e2f3a4b5c6d7e8f9a0b", "headRef": "feature/login", "baseRef": "main" },
    "runId": "11873465",
    "runAttempt": "1",
    "runUrl": "https://github.com/acme/app/actions/runs/11873465",
    "actionVersion": "1.1.0",
    "scanners": {
      "trivy": { "status": "ok", "findings": 1, "version": "0.76.1" },
      "semgrep": { "status": "ok", "findings": 1, "version": "1.182.1" },
      "gitleaks": { "status": "ok", "findings": 1, "version": "8.30.1" }
    },
    "coverage": [
      { "type": "base_image_not_scanned", "detail": "node:24-slim" }
    ]
  },
  "sarif": {
    "version": "2.1.0",
    "runs": [
      {
        "tool": {
          "driver": {
            "name": "Trivy",
            "version": "0.76.1",
            "rules": [
              {
                "id": "CVE-2021-23337",
                "name": "LanguageSpecificPackageVulnerability",
                "shortDescription": { "text": "nodejs-lodash: command injection via template" },
                "helpUri": "https://avd.aquasec.com/nvd/cve-2021-23337",
                "properties": { "security-severity": "7.2" }
              }
            ]
          }
        },
        "results": [
          {
            "ruleId": "CVE-2021-23337",
            "level": "error",
            "message": {
              "text": "Package: lodash\nInstalled Version: 4.17.20\nVulnerability: CVE-2021-23337\nSeverity: HIGH\nFixed Version: 4.17.21\nLink: [CVE-2021-23337](https://avd.aquasec.com/nvd/cve-2021-23337)"
            },
            "locations": [
              { "physicalLocation": { "artifactLocation": { "uri": "package-lock.json" }, "region": { "startLine": 1, "endLine": 1 } } }
            ],
            "properties": { "fixedVersion": "4.17.21" }
          }
        ]
      },
      {
        "tool": {
          "driver": {
            "name": "Semgrep OSS",
            "version": "1.182.1",
            "rules": [
              {
                "id": "python.lang.security.audit.formatted-sql-query.formatted-sql-query",
                "name": "python.lang.security.audit.formatted-sql-query.formatted-sql-query",
                "shortDescription": { "text": "Semgrep Finding: python.lang.security.audit.formatted-sql-query.formatted-sql-query" },
                "helpUri": "https://semgrep.dev/r/python.lang.security.audit.formatted-sql-query.formatted-sql-query"
              }
            ]
          }
        },
        "results": [
          {
            "ruleId": "python.lang.security.audit.formatted-sql-query.formatted-sql-query",
            "level": "warning",
            "message": { "text": "Detected possible formatted SQL query. Use parameterized queries instead." },
            "locations": [
              { "physicalLocation": { "artifactLocation": { "uri": "app/db.py" }, "region": { "startLine": 6, "endLine": 6 } } }
            ]
          }
        ]
      },
      {
        "tool": { "driver": { "name": "gitleaks", "version": "8.30.1", "rules": [{ "id": "github-pat" }] } },
        "results": [
          {
            "ruleId": "github-pat",
            "level": "error",
            "message": { "text": "github-pat: secret detected" },
            "locations": [
              { "physicalLocation": { "artifactLocation": { "uri": "app/settings.py" }, "region": { "startLine": 1, "endLine": 1 } } }
            ]
          }
        ]
      }
    ]
  }
}
```

Request headers: `Authorization: Bearer <api-key>`, `Content-Type:
application/gzip`, `Idempotency-Key: <uuid>` (one per run, reused on
retries), `User-Agent: onequeue-action/<version>`. There is no
`Content-Encoding` header: the body is the gzip file itself.

The full API contract is in [docs/openapi.yaml](docs/openapi.yaml).

## Supply chain

- The image is pinned by digest in [action.yml](action.yml) and built by
  [.github/workflows/release.yml](.github/workflows/release.yml), with SBOM
  and build provenance attestations. You can verify it with
  `gh attestation verify oci://index.docker.io/onequeuedev/onequeue@<digest> --owner onequeuedev`.
- Base images are pinned by digest. Trivy and Gitleaks release tarballs are
  checked against pinned SHA256 values. Semgrep is installed from a
  hash-locked requirements file (`pip --require-hashes --only-binary=:all:`).
- Every action used in this repository's workflows is pinned by commit SHA.
  Dependabot keeps npm packages, actions, base images and Semgrep up to date.

## Releasing

For maintainers. The image lives at `docker.io/onequeuedev/onequeue` (the name is set once, as `IMAGE_NAME` in
[release.yml](.github/workflows/release.yml)); older releases stay available under their old image and digest.

1. In the repository settings add the secrets `DOCKERHUB_USERNAME` and `DOCKERHUB_TOKEN` (once).
2. Actions, **Release image**, **Run workflow**, version `1.1.0`. It tests, builds for `linux/amd64` and `linux/arm64`, pushes the
   `1.1.0` and `v1.1.0` tags, attests the build, and prints the digest in the job summary.
3. `scripts/pin-image.sh sha256:<digest> 1.1.0` points `runs.image` in [action.yml](action.yml) at that digest. Commit and push it.
4. `scripts/release-tag.sh 1.1.0` tags that commit `v1.1.0` and moves the major tag `v1` to it (it asks you to type the version
   first, and again before it pushes). Breaking changes are released as `2.0.0` and move `v2`; `v1` stays where it was.
5. Create the GitHub Release for `v1.1.0` with notes in plain English (every change since the last release). Its commit SHA is
   what people who pin use.
6. Update the version in the OneQueue dashboard (`ACTION_RELEASE_VERSION` and `ACTION_RELEASE_SHA` in `src/lib/actionRelease.ts`).

## Development

Requires Node.js 24.

```sh
npm ci
npm run typecheck
npm test                 # unit and integration tests against the mock API
npm run build            # bundles to dist/main.js (inside the image only)
docker build -t onequeue-action:local .
test/smoke/smoke.sh      # real scanners + mock API (needs network, ~2 GB disk)
```

`src/lib/` holds the scanner runner, redactor, API client and gate logic,
with no GitHub Actions dependencies, so it can be reused by a CLI later.
`src/run.ts` is the Actions-specific glue.

## Security

To report a vulnerability, use GitHub private vulnerability reporting: the
repository's **Security** tab, then **Report a vulnerability**. Please do not
open a public issue. See [SECURITY.md](SECURITY.md).

## License

Proprietary. See [LICENSE](LICENSE) and
[THIRD_PARTY_NOTICES.md](THIRD_PARTY_NOTICES.md) for the third-party
scanners included in the image.
