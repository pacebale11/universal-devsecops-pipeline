## Security gate: BLOCKED: 19 findings to fix

`fast` scan, 13 seconds. Compared with `9d917a7316ea`: code findings that were already there do not block.

| Check | Blocking | Reported only | Already there | Accepted |
|---|---|---|---|---|
| Secrets | 1 | 0 | 0 | 0 |
| Code (SAST) | 3 | 0 | 0 | 0 |
| Dependencies | 8 | 11 | 1 | 0 |
| Infrastructure code | 7 | 4 | 0 | 0 |

### Fix these to merge

| Severity | Check | Where | Finding |
|---|---|---|---|
| critical | Secrets | app/config.py:2 | Detected a Generic API Key, potentially exposing access to various services and sensitive operations. (generic-api-key) |
| high | Dependencies | app/requirements.txt:1 | Flask 2.2.2, fixed in 2.3.2, 2.2.5 (CVE-2023-30861) |
| high | Dependencies | app/requirements.txt:2 | Werkzeug 2.2.2, fixed in 2.2.3 (CVE-2023-25577) |
| high | Dependencies | app/requirements.txt:2 | Werkzeug 2.2.2, fixed in 3.0.3 (CVE-2024-34069) |
| high | Dependencies | app/requirements.txt:2 | Werkzeug 2.2.2, fixed in 3.0.6 (CVE-2024-49767) |
| high | Dependencies | app/requirements.txt:3 | Jinja2 3.1.2, fixed in 3.1.5 (CVE-2024-56201) |
| high | Dependencies | app/requirements.txt:3 | Jinja2 3.1.2, fixed in 3.1.5 (CVE-2024-56326) |
| high | Dependencies | app/requirements.txt:4 | gunicorn 20.1.0, fixed in 22.0.0 (CVE-2024-1135) |
| high | Dependencies | app/requirements.txt:4 | gunicorn 20.1.0, fixed in 22.0.0 (CVE-2024-6827) |
| high | Infrastructure code | app/Dockerfile:1 | Image user should not be 'root' (DS-0002) |
| high | Infrastructure code | app/infra/main.tf:10 | Security groups should not allow unrestricted ingress to SSH or RDP from any IP address. (AWS-0107) |
| high | Infrastructure code | app/infra/main.tf:14 | S3 encryption should use Customer Managed Keys (AWS-0132) |
| high | Infrastructure code | app/infra/main.tf:20 | S3 Access block should block public ACL (AWS-0086) |
| high | Infrastructure code | app/infra/main.tf:21 | S3 Access block should block public policy (AWS-0087) |
| high | Infrastructure code | app/infra/main.tf:22 | S3 Access Block should Ignore Public ACL (AWS-0091) |
| high | Infrastructure code | app/infra/main.tf:23 | S3 Access block should restrict public bucket to limit access (AWS-0093) |
| high | Code (SAST) | app/app.py:14 | SQL built from request data. Pass values as query parameters instead. (devsecops.rules.python-sql-injection) |
| high | Code (SAST) | app/app.py:21 | Request data reaches a shell. Pass a list of arguments and drop shell=True. (devsecops.rules.python-command-injection) |
| high | Code (SAST) | app/app.py:25 | Flask debug mode lets anyone who reaches the app run code on the server. (devsecops.rules.python-flask-debug) |

A leaked secret must be **revoked**, not only deleted: it stays in the git history.

<details><summary>Not blocking</summary>

| Severity | Check | Where | Finding |
|---|---|---|---|
| medium | Dependencies | .devsecops/requirements.txt:1018 | wcmatch 8.5.2, fixed in 11.2 (CVE-2026-132276) |
| medium | Dependencies | app/requirements.txt:2 | Werkzeug 2.2.2, fixed in 3.0.1, 2.3.8 (CVE-2023-46136) |
| medium | Dependencies | app/requirements.txt:2 | Werkzeug 2.2.2, fixed in 3.0.6 (CVE-2024-49766) |
| medium | Dependencies | app/requirements.txt:2 | Werkzeug 2.2.2, fixed in 3.1.4 (CVE-2025-66221) |
| medium | Dependencies | app/requirements.txt:2 | Werkzeug 2.2.2, fixed in 3.1.9 (CVE-2026-102598) |
| medium | Dependencies | app/requirements.txt:2 | Werkzeug 2.2.2, fixed in 3.1.5 (CVE-2026-21860) |
| medium | Dependencies | app/requirements.txt:2 | Werkzeug 2.2.2, fixed in 3.1.6 (CVE-2026-27199) |
| medium | Dependencies | app/requirements.txt:3 | Jinja2 3.1.2, fixed in 3.1.3 (CVE-2024-22195) |
| medium | Dependencies | app/requirements.txt:3 | Jinja2 3.1.2, fixed in 3.1.4 (CVE-2024-34064) |
| medium | Dependencies | app/requirements.txt:3 | Jinja2 3.1.2, fixed in 3.1.6 (CVE-2025-27516) |
| medium | Infrastructure code | app/Dockerfile:1 | ':latest' tag used (DS-0001) |
| medium | Infrastructure code | app/infra/main.tf:14 | S3 Data should be versioned (AWS-0090) |
| low | Dependencies | app/requirements.txt:1 | Flask 2.2.2, fixed in 3.1.3 (CVE-2026-27205) |
| low | Dependencies | app/requirements.txt:2 | Werkzeug 2.2.2, fixed in 2.2.3 (CVE-2023-23934) |
| low | Infrastructure code | app/Dockerfile:1 | No HEALTHCHECK defined (DS-0026) |
| low | Infrastructure code | app/infra/main.tf:14 | S3 Bucket Logging (AWS-0089) |

</details>
