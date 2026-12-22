## Security gate: PASSED

`fast` scan, 9 seconds. Compared with `5c0823715712`: code findings that were already there do not block.

Time per step, in seconds and mostly in parallel: sast 9, secrets 1, trivy 2, trivy_db 1.

| Check | Blocking | Reported only | Already there | Accepted |
|---|---|---|---|---|
| Secrets | 0 | 0 | 0 | 0 |
| Code (SAST) | 0 | 0 | 0 | 0 |
| Dependencies | 0 | 0 | 1 | 0 |
| Infrastructure code | 0 | 0 | 1 | 0 |

<details><summary>Not blocking</summary>

| Severity | Check | Where | Finding |
|---|---|---|---|
| medium | Dependencies | .devsecops/requirements.txt:1018 | wcmatch 8.5.2, fixed in 11.2 (CVE-2026-132276) |
| low | Infrastructure code | app/infra/main.tf:19 | S3 Bucket Logging (AWS-0089) |

</details>
