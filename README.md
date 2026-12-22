# universal-devsecops-pipeline

[![devsecops](https://github.com/pacebale11/universal-devsecops-pipeline/actions/workflows/devsecops.yml/badge.svg?branch=main)](https://github.com/pacebale11/universal-devsecops-pipeline/actions/workflows/devsecops.yml)
[![self-test](https://github.com/pacebale11/universal-devsecops-pipeline/actions/workflows/self-test.yml/badge.svg?branch=main)](https://github.com/pacebale11/universal-devsecops-pipeline/actions/workflows/self-test.yml)

**One security pipeline for GitHub Actions, GitLab CI/CD and Bitbucket Pipelines. Fast on every push, strict before merge.**

The scans, the policy and the report are the same on every platform and on your laptop.
Only a thin pipeline file differs.

```mermaid
flowchart TB
    push["Push to a pull request"] --> quick["<b>quick-checks</b><br/>feedback in under a minute"]
    push --> scans

    subgraph scans["Full scan, all in parallel"]
        direction LR
        secrets["Secrets<br/>Gitleaks"]
        code["Code<br/>Semgrep"]
        deps["Dependencies and<br/>infrastructure<br/>Trivy"]
        image["Container image<br/>and SBOM<br/>Trivy, Syft"]
    end

    scans --> gate{"<b>security-gate</b><br/>required to merge"}
    gate -- "serious finding,<br/>or a scan crashed" --> blocked["Merge blocked"]
    blocked -- "fix and push again" --> push
    gate -- clean --> main["Merge to main"]
    main --> after["Rescan, then optionally<br/>publish and sign the image"]
    night["Every night"] --> known["Rescan for newly<br/>disclosed vulnerabilities"]

    classDef bad fill:#cf222e,stroke:#a40e26,color:#ffffff
    classDef good fill:#1a7f37,stroke:#116329,color:#ffffff
    class blocked bad
    class main good
```

**See it work:** [this open pull request](https://github.com/pacebale11/universal-devsecops-pipeline/pull/3) adds a leaked key, an SQL injection, outdated packages and an open SSH port. The gate blocks it. It is an example and is never merged.

## What it checks

| Check | Tool | Blocks a merge on |
|---|---|---|
| Leaked secrets, in every commit of the change | [Gitleaks](https://github.com/gitleaks/gitleaks) | any secret |
| Code flaws | [Semgrep](https://github.com/semgrep/semgrep) with registry packs and [local rules](.devsecops/rules/code.yml) | high and up |
| Vulnerable dependencies | [Trivy](https://github.com/aquasecurity/trivy) | high and up, if a fix exists |
| Terraform, Kubernetes, Dockerfile mistakes | Trivy | high and up |
| Container image and SBOM | Trivy and [Syft](https://github.com/anchore/syft) | high and up, if a fix exists |
| The pipeline files themselves | [Local rules](.devsecops/rules/pipeline.yml) | unpinned actions and images, `curl \| sh`, `pull_request_target` |

Everything below the threshold is reported without blocking. Thresholds are in [policy.toml](.devsecops/policy.toml).

## Languages

[demo/prove.sh](demo/prove.sh) proves each of these on every change: a vulnerable demo must be blocked for its code flaws and for a vulnerable dependency, and the fixed version must pass.

| Language | Vulnerable dependencies are read from |
|---|---|
| Go | `go.mod` |
| Python | `requirements.txt` with exact versions, `uv.lock`, `poetry.lock`, `Pipfile.lock` |
| Node (JavaScript, TypeScript) | `package-lock.json`, `yarn.lock`, `pnpm-lock.yaml` |
| Frontend (React and plain browser code) | Same as Node |
| PHP | `composer.lock` |
| Java | `pom.xml`, `gradle.lockfile` |
| Ruby | `Gemfile.lock` |
| C# | `packages.lock.json` |

The [local rules](.devsecops/rules/code.yml) catch SQL and command injection in each server language, and cross-site scripting and unsafe redirects in the browser. Semgrep's registry packs add many more.

**Commit your lock file.** Without exact versions there is nothing to compare with known vulnerabilities. The report then names the file as "NOT checked". Development-only Node packages are not scanned.

Semgrep and Trivy support more languages, but those are not tested here. Vue and Angular templates are not tested either.

## Fast and secure

- **All scanners run in parallel in one job.** For the demo app on GitHub's hosted runners, the quick checks take about 45 seconds and the full scan, including the image build, about a minute.
- **Only new code findings block a pull request.** Old ones are listed as "already there", so an existing project can adopt this without fixing its whole history first.
- **A new push cancels the old scan** on GitHub and GitLab.
- **Drafts get the quick checks only** on GitHub and GitLab. The full scan is required before the merge, so problems show up in the pull request and not after it.
- **It fails closed.** A scanner that crashes blocks the merge. It never counts as "nothing found".

One thing can still appear after a merge: a vulnerability that nobody knew about at the time. The nightly scan is there for that.

## Proof

[demo/prove.sh](demo/prove.sh) runs in CI on every change. It commits the [vulnerable app](demo/vulnerable-app) and requires a block by every code check, then commits the [fixed app](demo/fixed-app) and requires a pass.

See what a report looks like: [blocked](docs/sample-report-blocked.md) and [passed](docs/sample-report-passed.md).

## Use it in your project

1. Copy the `.devsecops/` folder and the file for your platform:

   | Platform | File |
   |---|---|
   | GitHub | `.github/workflows/devsecops.yml` |
   | GitLab | `.gitlab-ci.yml` |
   | Bitbucket | `bitbucket-pipelines.yml` |

2. In `.devsecops/policy.toml`, empty the `exclude` list and set `[image]` to your Dockerfile, or to `""` if you have none.
3. Make the gate required. This is one setting per platform, see the [setup guide](docs/setup.md).

Run the same scan before you push (Linux, Python 3.11 or newer, committed files only):

```sh
BASE_SHA=origin/main .devsecops/run.sh fast
```

## Where the results go

| | GitHub | GitLab | Bitbucket |
|---|---|---|---|
| Summary | Run page, and on the changed lines | Merge request, code quality widget | Pull request, Code Insights |
| Full report (Markdown, JSON, SARIF, SBOM) | Artifact | Artifact | Artifact |
| Security dashboard | Security tab, free for public repositories | Ultimate plan only, not used here | None |
| Gate can be enforced on the free plan | Public repositories | Yes | No, needs Premium |

Reports never contain a secret's value or source code. Sending them to [DefectDojo](docs/setup.md#defectdojo-optional) is optional.

## Status

The GitHub pipeline runs on every change to this repository. The GitLab and Bitbucket files use the same scripts and pass their platform's schema check, but have not run on those platforms yet. The optional image publishing and DefectDojo upload have not been tried against a real registry or server yet either.

## Accepting a risk

Add it to [exceptions.toml](.devsecops/exceptions.toml) with a reason, an owner and an expiry date of at most 90 days. When it expires, the finding blocks again. Inline comments such as `nosemgrep` and `gitleaks:allow` are ignored on purpose.

## How the pipeline protects itself

Security scanners are targets too: in March 2026 [Trivy's own release and GitHub Actions were compromised](https://github.com/aquasecurity/trivy/security/advisories/GHSA-69fq-xp46-6x23). The [security design](docs/security-design.md) explains how this repository deals with that, and what it does not cover.

## License

[MIT](LICENSE)
