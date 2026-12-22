# Security design

## Protecting the pipeline

| Risk | What this repository does |
|---|---|
| A scanner release is compromised | Scanners are downloaded by exact version and checked against a SHA-256 in [tools.lock](../.devsecops/tools.lock), also when they come from a cache. Semgrep's Python packages are all pinned by hash. |
| A brand new release is malicious and nobody has noticed yet | Only scanner releases that are at least 14 days old are adopted. Dependabot waits 14 days too. |
| An action's tag is moved to malicious code | Actions are pinned by full commit SHA and CI images by digest. A local rule blocks anything unpinned. |
| The pipeline's token is stolen | GitHub jobs start with no permissions and get only what they need. The job that scans can only read. |
| An outside contributor steals secrets | Pull request jobs use no secrets, and `pull_request_target` is blocked by a rule. |
| Long-lived signing keys leak | GitHub and GitLab sign with a short-lived identity. Bitbucket needs a key, because Sigstore does not accept its tokens. |
| The published image differs from the scanned one | The exact archive that was scanned is pushed. It is not built again. |
| A finding is silenced quietly | Inline ignores for secrets and code are off. Exceptions need a reason, an owner and an expiry date. |
| A pull request brings its own Trivy configuration | Trivy only reads [trivy.yaml](../.devsecops/trivy.yaml) from the pipeline's own folder. |
| A pull request hides files with a `.gitattributes` or `.gitleaksignore` | Neither has an effect on the scans for secrets, dependencies and infrastructure code. |
| A secret is typed into a merge commit | Merge commits are scanned too. |
| A pull request hides code from Semgrep with a `.semgrepignore` | The file has no effect. Folders to skip are set in [policy.toml](../.devsecops/policy.toml). |
| Java packages are skipped because Maven Central refuses requests | A second server has the same packages. If none of them answers, the merge is blocked. |
| A scanner crashes and looks clean | A missing, broken or failed report blocks the merge. |
| The report leaks something | Secret values are redacted, and source snippets and commit authors are removed. |

## What it does not cover

- **A pull request can edit the pipeline itself.** The report points this out, and [CODEOWNERS](../.github/CODEOWNERS) can require a review, but the rules live in the same repository. Teams that need more should keep `.devsecops/` in a separate repository that they control.
- **Trivy's inline ignores still work** (`#trivy:ignore`), because Trivy cannot turn them off. Look for them in review.
- **Semgrep's registry rules and Trivy's vulnerability database are not pinned.** They have to be current to be useful, so a result can change from one day to the next.
- **Dependencies of private Java packages.** Packages that are not on Maven Central are listed in the report as "NOT checked".
- **Code that Semgrep skips on its own.** It does not look into folders such as `tests/`, `vendor/` and `node_modules/`, or at files over 1 MB. Gitleaks skips `node_modules/`.
- **A vulnerability without a released fix is reported, not blocked.** Set `fixable_only = false` to change that.
- **No tests against the running app (DAST).** Add those after a deployment to a test environment.
- **Checksums prove that a file has not changed since it was pinned.** They do not prove that the release was clean on that day. The 14 days are there for that.

## Updating a scanner

1. Pick a release that is at least 14 days old, and check the project's security advisories.
2. Replace the version, the URL and the SHA-256 (from the release's checksums file) in `tools.lock`.
3. For Semgrep, change `requirements.in` and run:

   ```sh
   uv pip compile --universal --python-version 3.11 --generate-hashes --no-header \
     --override .devsecops/overrides.txt .devsecops/requirements.in -o .devsecops/requirements.txt
   ```

4. Open a pull request. The self-test proves that the vulnerable app is still blocked.
