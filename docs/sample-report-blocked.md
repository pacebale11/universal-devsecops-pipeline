## Security gate: BLOCKED: 34 findings to fix

`fast` scan, 10 seconds. Compared with `11cefaa4385d`: code findings that were already there do not block.

Time per step, in seconds and mostly in parallel: sast 10, secrets 1, trivy 1, trivy_db 1.

| Check | Blocking | Reported only | Already there | Accepted |
|---|---|---|---|---|
| Secrets | 1 | 0 | 0 | 0 |
| Code (SAST) | 7 | 0 | 0 | 0 |
| Dependencies | 19 | 23 | 1 | 0 |
| Infrastructure code | 7 | 4 | 0 | 0 |

### Fix these to merge

| Severity | Check | Where | Finding |
|---|---|---|---|
| critical | Secrets | app/config.py:2 | Detected a Generic API Key, potentially exposing access to various services and sensitive operations. (generic-api-key) |
| high | Dependencies | app/go/go.mod:1 | golang.org/x/text v0.3.7, fixed in 0.3.8 (CVE-2022-32149) |
| high | Dependencies | app/go/go.mod:1 | golang.org/x/text v0.3.7, fixed in 0.41.0 (CVE-2026-56851) |
| high | Dependencies | app/go/go.mod:1 | golang.org/x/text v0.3.7, fixed in 0.39.0 (CVE-2026-56852) |
| high | Dependencies | app/node/package-lock.json:32 | body-parser 1.19.0, fixed in 1.20.3 (CVE-2024-45590) |
| high | Dependencies | app/node/package-lock.json:32 | body-parser 1.19.0, fixed in 2.4.0, 1.20.9 (CVE-2026-111181) |
| high | Dependencies | app/node/package-lock.json:272 | lodash 4.17.20, fixed in 4.17.21 (CVE-2021-23337) |
| high | Dependencies | app/node/package-lock.json:272 | lodash 4.17.20, fixed in 4.18.0 (CVE-2026-4800) |
| high | Dependencies | app/node/package-lock.json:371 | path-to-regexp 0.1.7, fixed in 1.9.0, 0.1.10, 8.0.0, 3.3.0, 6.3.0 (CVE-2024-45296) |
| high | Dependencies | app/node/package-lock.json:371 | path-to-regexp 0.1.7, fixed in 0.1.12 (CVE-2024-52798) |
| high | Dependencies | app/node/package-lock.json:371 | path-to-regexp 0.1.7, fixed in 0.1.13 (CVE-2026-4867) |
| high | Dependencies | app/node/package-lock.json:394 | qs 6.7.0, fixed in 6.10.3, 6.9.7, 6.8.3, 6.7.3, 6.6.1, 6.5.3, 6.4.1, 6.3.3, 6.2.4 (CVE-2022-24999) |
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
| high | Code (SAST) | app/go/main.go:17 | SQL built from request data. Pass values as query parameters instead. (devsecops.rules.go-sql-injection) |
| high | Code (SAST) | app/go/main.go:28 | Request data reaches a shell. Run the program directly with separate arguments. (devsecops.rules.go-command-injection) |
| high | Code (SAST) | app/node/server.js:10 | SQL built from request data. Pass values as query parameters instead. (devsecops.rules.node-sql-injection) |
| high | Code (SAST) | app/node/server.js:15 | Request data reaches a shell. Use execFile with a list of arguments. (devsecops.rules.node-command-injection) |

A leaked secret must be **revoked**, not only deleted: it stays in the git history.

<details><summary>Not blocking</summary>

| Severity | Check | Where | Finding |
|---|---|---|---|
| medium | Dependencies | .devsecops/requirements.txt:1018 | wcmatch 8.5.2, fixed in 11.2 (CVE-2026-132276) |
| medium | Dependencies | app/node/package-lock.json:152 | express 4.17.1, fixed in 4.19.2, 5.0.0-beta.3 (CVE-2024-29041) |
| medium | Dependencies | app/node/package-lock.json:152 | express 4.17.1, fixed in 4.20.0, 5.0.0 (CVE-2024-43796) |
| medium | Dependencies | app/node/package-lock.json:272 | lodash 4.17.20, fixed in 4.17.21 (CVE-2020-28500) |
| medium | Dependencies | app/node/package-lock.json:272 | lodash 4.17.20, fixed in 4.17.23 (CVE-2025-13465) |
| medium | Dependencies | app/node/package-lock.json:394 | qs 6.7.0, fixed in 6.16.1 (CVE-2026-110816) |
| medium | Dependencies | app/node/package-lock.json:394 | qs 6.7.0, fixed in 6.16.0 (CVE-2026-82417) |
| medium | Dependencies | app/node/package-lock.json:439 | send 0.17.1, fixed in 0.19.0 (CVE-2024-43799) |
| medium | Dependencies | app/node/package-lock.json:469 | serve-static 1.14.1, fixed in 1.16.0, 2.1.0 (CVE-2024-43800) |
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
| low | Dependencies | app/node/package-lock.json:32 | body-parser 1.19.0, fixed in 1.20.6, 2.3.0 (CVE-2026-12590) |
| low | Dependencies | app/node/package-lock.json:83 | cookie 0.4.0, fixed in 0.7.0 (CVE-2024-47764) |
| low | Dependencies | app/node/package-lock.json:394 | qs 6.7.0, fixed in 6.14.1 (CVE-2025-15284) |
| low | Dependencies | app/node/package-lock.json:394 | qs 6.7.0, fixed in 6.14.2 (CVE-2026-2391) |
| low | Dependencies | app/requirements.txt:1 | Flask 2.2.2, fixed in 3.1.3 (CVE-2026-27205) |
| low | Dependencies | app/requirements.txt:2 | Werkzeug 2.2.2, fixed in 2.2.3 (CVE-2023-23934) |
| low | Infrastructure code | app/Dockerfile:1 | No HEALTHCHECK defined (DS-0026) |
| low | Infrastructure code | app/infra/main.tf:14 | S3 Bucket Logging (AWS-0089) |

</details>
