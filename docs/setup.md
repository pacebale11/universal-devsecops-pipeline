# Setup

## GitHub

1. Go to Settings > Rules > Rulesets and create a branch ruleset for the default branch.
2. Turn on **Require a pull request before merging** and **Require status checks to pass**.
3. Add the check **`security-gate`** and turn on **Require branches to be up to date before merging**. What you scan is then exactly what gets merged.

On the Free plan, rules can only be enforced in public repositories.

While a pull request is a draft, `security-gate` stays pending and only the quick checks run. Press **Ready for review** to start the full scan. If you have a merge queue (organizations only), the workflow supports it already.

To publish the scanned image to GitHub Packages, set the repository variable `PUBLISH_IMAGE` to `true`. The image gets a signed build provenance and a signed SBOM. This needs a public repository or GitHub Enterprise Cloud. Verify it with:

```sh
gh attestation verify oci://ghcr.io/OWNER/REPO@sha256:... --repo OWNER/REPO
```

## GitLab

1. Go to Settings > Merge requests and turn on **Pipelines must succeed**.
2. Go to Build > Pipeline schedules and add a nightly schedule for the default branch.

While a merge request is a draft, `security-gate` waits for you to press play. The pipeline is "blocked" until then, so the merge request cannot be merged. This needs GitLab 17.10 or newer. On older versions the full scan simply always runs.

The image is built with Docker-in-Docker, which works on GitLab.com's runners. Your own runners need privileged mode.

To publish and sign the scanned image, set the CI/CD variable `PUBLISH_IMAGE` to `true`. Signing is keyless on GitLab.com. On a self-managed instance, set `COSIGN_PRIVATE_KEY` and `COSIGN_PASSWORD`.

## Bitbucket

1. Turn on Pipelines in the repository settings.
2. Go to Repository settings > Branch restrictions, and for the main branch turn on the merge check **Minimum number of successful builds on the last commit**.
3. Go to Pipelines > Schedules and run the custom pipeline `nightly` every night.

Only Bitbucket Premium blocks a merge with an unresolved check. On other plans it is a warning.

The full scan runs on every push here, next to the quick checks. A manual "run the full scan" step would not be safe, because Bitbucket shows a pipeline that waits for a click as successful ([BCLOUD-16689](https://jira.atlassian.com/browse/BCLOUD-16689)).

To publish and sign the scanned image, set `PUBLISH_IMAGE` to `true` and add `REGISTRY`, `REGISTRY_IMAGE`, `REGISTRY_USER`, `REGISTRY_PASSWORD`, `COSIGN_PRIVATE_KEY` and `COSIGN_PASSWORD` as secured variables.

## DefectDojo (optional)

DefectDojo helps once you track findings across many repositories. For one repository the built-in reports are enough.

Set `DEFECTDOJO_URL` (must be https) as a variable and `DEFECTDOJO_TOKEN` as a masked secret. Results from the main branch and the nightly scan are then sent on GitHub and GitLab, and results from the main branch on Bitbucket. An upload that fails never changes whether a merge passes.
