## Security gate: BLOCKED: 84 findings to fix

`fast` scan, 10 seconds. Compared with `f4816f7c0f30`: code findings that were already there do not block.

Time per step, in seconds and mostly in parallel: sast 10, secrets 1, trivy 1, trivy_db 2.

| Check | Blocking | Reported only | Already there | Accepted |
|---|---|---|---|---|
| Secrets | 1 | 0 | 0 | 0 |
| Code (SAST) | 18 | 0 | 0 | 0 |
| Dependencies | 58 | 81 | 1 | 0 |
| Infrastructure code | 7 | 4 | 0 | 0 |

### Fix these to merge

| Severity | Check | Where | Finding |
|---|---|---|---|
| critical | Dependencies | app/frontend/package-lock.json:13 | dompurify 3.0.0, fixed in 2.5.0, 3.1.3 (CVE-2024-47875) |
| critical | Dependencies | app/java/pom.xml:19 | org.apache.logging.log4j:log4j-core 2.14.1, fixed in 2.15.0, 2.3.1, 2.12.2 (CVE-2021-44228) |
| critical | Dependencies | app/java/pom.xml:19 | org.apache.logging.log4j:log4j-core 2.14.1, fixed in 2.16.0, 2.12.2, 2.3.1 (CVE-2021-45046) |
| critical | Dependencies | app/ruby/Gemfile.lock:6 | rack 2.2.2, fixed in ~&gt; 2.0.9, &gt;= 2.0.9.1, ~&gt; 2.1.4, &gt;= 2.1.4.1, &gt;= 2.2.3.1 (CVE-2022-30123) |
| critical | Secrets | app/config.py:2 | Detected a Generic API Key, potentially exposing access to various services and sensitive operations. (generic-api-key) |
| high | Dependencies | app/csharp/packages.lock.json:5 | Newtonsoft.Json 12.0.1, fixed in 13.0.1 (CVE-2024-21907) |
| high | Dependencies | app/frontend/package-lock.json:13 | dompurify 3.0.0, fixed in 2.5.4, 3.1.3 (CVE-2024-45801) |
| high | Dependencies | app/frontend/package-lock.json:13 | dompurify 3.0.0, fixed in 3.5.0 (CVE-2026-144292) |
| high | Dependencies | app/go/go.mod:1 | golang.org/x/text v0.3.7, fixed in 0.3.8 (CVE-2022-32149) |
| high | Dependencies | app/go/go.mod:1 | golang.org/x/text v0.3.7, fixed in 0.41.0 (CVE-2026-56851) |
| high | Dependencies | app/go/go.mod:1 | golang.org/x/text v0.3.7, fixed in 0.39.0 (CVE-2026-56852) |
| high | Dependencies | app/java/pom.xml:19 | org.apache.logging.log4j:log4j-core 2.14.1, fixed in 2.12.3, 2.17.0, 2.3.1 (CVE-2021-45105) |
| high | Dependencies | app/node/package-lock.json:32 | body-parser 1.19.0, fixed in 1.20.3 (CVE-2024-45590) |
| high | Dependencies | app/node/package-lock.json:32 | body-parser 1.19.0, fixed in 2.4.0, 1.20.9 (CVE-2026-111181) |
| high | Dependencies | app/node/package-lock.json:272 | lodash 4.17.20, fixed in 4.17.21 (CVE-2021-23337) |
| high | Dependencies | app/node/package-lock.json:272 | lodash 4.17.20, fixed in 4.18.0 (CVE-2026-4800) |
| high | Dependencies | app/node/package-lock.json:371 | path-to-regexp 0.1.7, fixed in 1.9.0, 0.1.10, 8.0.0, 3.3.0, 6.3.0 (CVE-2024-45296) |
| high | Dependencies | app/node/package-lock.json:371 | path-to-regexp 0.1.7, fixed in 0.1.12 (CVE-2024-52798) |
| high | Dependencies | app/node/package-lock.json:371 | path-to-regexp 0.1.7, fixed in 0.1.13 (CVE-2026-4867) |
| high | Dependencies | app/node/package-lock.json:394 | qs 6.7.0, fixed in 6.10.3, 6.9.7, 6.8.3, 6.7.3, 6.6.1, 6.5.3, 6.4.1, 6.3.3, 6.2.4 (CVE-2022-24999) |
| high | Dependencies | app/php/composer.lock:9 | guzzlehttp/guzzle 7.4.0, fixed in 7.4.3, 6.5.6 (CVE-2022-29248) |
| high | Dependencies | app/php/composer.lock:9 | guzzlehttp/guzzle 7.4.0, fixed in 6.5.7, 7.4.4 (CVE-2022-31042) |
| high | Dependencies | app/php/composer.lock:9 | guzzlehttp/guzzle 7.4.0, fixed in 7.4.4, 6.5.7 (CVE-2022-31043) |
| high | Dependencies | app/php/composer.lock:9 | guzzlehttp/guzzle 7.4.0, fixed in 7.4.5, 6.5.8 (CVE-2022-31090) |
| high | Dependencies | app/php/composer.lock:9 | guzzlehttp/guzzle 7.4.0, fixed in 7.4.5, 6.5.8 (CVE-2022-31091) |
| high | Dependencies | app/php/composer.lock:9 | guzzlehttp/guzzle 7.4.0, fixed in 7.15.2, 8.0.1 (CVE-2026-69246) |
| high | Dependencies | app/requirements.txt:1 | Flask 2.2.2, fixed in 2.3.2, 2.2.5 (CVE-2023-30861) |
| high | Dependencies | app/requirements.txt:2 | Werkzeug 2.2.2, fixed in 2.2.3 (CVE-2023-25577) |
| high | Dependencies | app/requirements.txt:2 | Werkzeug 2.2.2, fixed in 3.0.3 (CVE-2024-34069) |
| high | Dependencies | app/requirements.txt:2 | Werkzeug 2.2.2, fixed in 3.0.6 (CVE-2024-49767) |
| high | Dependencies | app/requirements.txt:3 | Jinja2 3.1.2, fixed in 3.1.5 (CVE-2024-56201) |
| high | Dependencies | app/requirements.txt:3 | Jinja2 3.1.2, fixed in 3.1.5 (CVE-2024-56326) |
| high | Dependencies | app/requirements.txt:4 | gunicorn 20.1.0, fixed in 22.0.0 (CVE-2024-1135) |
| high | Dependencies | app/requirements.txt:4 | gunicorn 20.1.0, fixed in 22.0.0 (CVE-2024-6827) |
| high | Dependencies | app/ruby/Gemfile.lock:6 | rack 2.2.2, fixed in ~&gt; 2.1.4, &gt;= 2.2.3 (CVE-2020-8184) |
| high | Dependencies | app/ruby/Gemfile.lock:6 | rack 2.2.2, fixed in ~&gt; 2.0.9, &gt;= 2.0.9.1, ~&gt; 2.1.4, &gt;= 2.1.4.1, &gt;= 2.2.3.1 (CVE-2022-30122) |
| high | Dependencies | app/ruby/Gemfile.lock:6 | rack 2.2.2, fixed in ~&gt; 2.0.9, &gt;= 2.0.9.2, ~&gt; 2.1.4, &gt;= 2.1.4.2, ~&gt; 2.2.6, &gt;= 2.2.6.2, &gt;= 3.0.4.1 (CVE-2022-44570) |
| high | Dependencies | app/ruby/Gemfile.lock:6 | rack 2.2.2, fixed in ~&gt; 2.0.9, &gt;= 2.0.9.2, ~&gt; 2.1.4, &gt;= 2.1.4.2, ~&gt; 2.2.6, &gt;= 2.2.6.1, &gt;= 3.0.4.1 (CVE-2022-44571) |
| high | Dependencies | app/ruby/Gemfile.lock:6 | rack 2.2.2, fixed in ~&gt; 2.0.9, &gt;= 2.0.9.2, ~&gt; 2.1.4, &gt;= 2.1.4.2, ~&gt; 2.2.6, &gt;= 2.2.6.1, &gt;= 3.0.4.1 (CVE-2022-44572) |
| high | Dependencies | app/ruby/Gemfile.lock:6 | rack 2.2.2, fixed in ~&gt; 2.0.9, &gt;= 2.0.9.3, ~&gt; 2.1.4, &gt;= 2.1.4.3, ~&gt; 2.2.6, &gt;= 2.2.6.3, &gt;= 3.0.4.2 (CVE-2023-27530) |
| high | Dependencies | app/ruby/Gemfile.lock:6 | rack 2.2.2, fixed in ~&gt; 2.2.8, &gt;= 2.2.8.1, &gt;= 3.0.9.1 (CVE-2024-26141) |
| high | Dependencies | app/ruby/Gemfile.lock:6 | rack 2.2.2, fixed in ~&gt; 2.0.9, &gt;= 2.0.9.4, ~&gt; 2.1.4, &gt;= 2.1.4.4, ~&gt; 2.2.8, &gt;= 2.2.8.1, &gt;= 3.0.9.1 (CVE-2024-26146) |
| high | Dependencies | app/ruby/Gemfile.lock:6 | rack 2.2.2, fixed in ~&gt; 2.2.12, ~&gt; 3.0.13, &gt;= 3.1.11 (CVE-2025-27111) |
| high | Dependencies | app/ruby/Gemfile.lock:6 | rack 2.2.2, fixed in ~&gt; 2.2.13, ~&gt; 3.0.14, &gt;= 3.1.12 (CVE-2025-27610) |
| high | Dependencies | app/ruby/Gemfile.lock:6 | rack 2.2.2, fixed in ~&gt; 2.2.14, ~&gt; 3.0.16, &gt;= 3.1.14 (CVE-2025-46727) |
| high | Dependencies | app/ruby/Gemfile.lock:6 | rack 2.2.2, fixed in &gt;= 2.2.18 (CVE-2025-59830) |
| high | Dependencies | app/ruby/Gemfile.lock:6 | rack 2.2.2, fixed in ~&gt; 2.2.19, ~&gt; 3.1.17, &gt;= 3.2.2 (CVE-2025-61770) |
| high | Dependencies | app/ruby/Gemfile.lock:6 | rack 2.2.2, fixed in ~&gt; 2.2.19, ~&gt; 3.1.17, &gt;= 3.2.2 (CVE-2025-61771) |
| high | Dependencies | app/ruby/Gemfile.lock:6 | rack 2.2.2, fixed in ~&gt; 2.2.19, ~&gt; 3.1.17, &gt;= 3.2.2 (CVE-2025-61772) |
| high | Dependencies | app/ruby/Gemfile.lock:6 | rack 2.2.2, fixed in ~&gt; 2.2.20, ~&gt; 3.1.18, &gt;= 3.2.3 (CVE-2025-61919) |

34 more in `findings.json`.

A leaked secret must be **revoked**, not only deleted: it stays in the git history.

<details><summary>Not blocking</summary>

| Severity | Check | Where | Finding |
|---|---|---|---|
| medium | Dependencies | .devsecops/requirements.txt:1018 | wcmatch 8.5.2, fixed in 11.2 (CVE-2026-132276) |
| medium | Dependencies | app/frontend/package-lock.json:13 | dompurify 3.0.0, fixed in 3.2.4 (CVE-2025-26791) |
| medium | Dependencies | app/frontend/package-lock.json:13 | dompurify 3.0.0, fixed in 3.4.18 (CVE-2026-140391) |
| medium | Dependencies | app/frontend/package-lock.json:13 | dompurify 3.0.0, fixed in 3.4.0 (CVE-2026-41239) |
| medium | Dependencies | app/frontend/package-lock.json:13 | dompurify 3.0.0, fixed in 3.4.0 (CVE-2026-41240) |
| medium | Dependencies | app/frontend/package-lock.json:13 | dompurify 3.0.0, fixed in 3.4.6 (CVE-2026-49458) |
| medium | Dependencies | app/frontend/package-lock.json:13 | dompurify 3.0.0, fixed in 3.4.6 (CVE-2026-49459) |
| medium | Dependencies | app/frontend/package-lock.json:13 | dompurify 3.0.0, fixed in 3.4.7 (CVE-2026-49978) |
| medium | Dependencies | app/frontend/package-lock.json:13 | dompurify 3.0.0, fixed in 3.4.11 (CVE-2026-65898) |
| medium | Dependencies | app/frontend/package-lock.json:13 | dompurify 3.0.0, fixed in 3.4.7 (CVE-2026-65902) |
| medium | Dependencies | app/frontend/package-lock.json:13 | dompurify 3.0.0, fixed in 3.4.0 (CVE-2026-65903) |
| medium | Dependencies | app/frontend/package-lock.json:13 | dompurify 3.0.0, fixed in 3.3.2 (CVE-2026-65912) |
| medium | Dependencies | app/frontend/package-lock.json:13 | dompurify 3.0.0, fixed in 3.3.2 (CVE-2026-65913) |
| medium | Dependencies | app/frontend/package-lock.json:13 | dompurify 3.0.0, fixed in 3.3.2 (CVE-2026-65914) |
| medium | Dependencies | app/frontend/package-lock.json:13 | dompurify 3.0.0, fixed in 3.4.13 (GHSA-55q2-fjhq-7xh7) |
| medium | Dependencies | app/java/pom.xml:1 | org.apache.logging.log4j:log4j-api 2.14.1, fixed in 2.25.5, 2.26.1 (CVE-2026-49844) |
| medium | Dependencies | app/java/pom.xml:19 | org.apache.logging.log4j:log4j-core 2.14.1, fixed in 2.3.2, 2.12.4, 2.17.1 (CVE-2021-44832) |
| medium | Dependencies | app/java/pom.xml:19 | org.apache.logging.log4j:log4j-core 2.14.1, fixed in 2.25.3 (CVE-2025-68161) |
| medium | Dependencies | app/java/pom.xml:19 | org.apache.logging.log4j:log4j-core 2.14.1, fixed in 2.25.4 (CVE-2026-34477) |
| medium | Dependencies | app/java/pom.xml:19 | org.apache.logging.log4j:log4j-core 2.14.1, fixed in 2.25.4 (CVE-2026-34479) |
| medium | Dependencies | app/java/pom.xml:19 | org.apache.logging.log4j:log4j-core 2.14.1, fixed in 2.25.4 (CVE-2026-34480) |
| medium | Dependencies | app/node/package-lock.json:152 | express 4.17.1, fixed in 4.19.2, 5.0.0-beta.3 (CVE-2024-29041) |
| medium | Dependencies | app/node/package-lock.json:152 | express 4.17.1, fixed in 4.20.0, 5.0.0 (CVE-2024-43796) |
| medium | Dependencies | app/node/package-lock.json:272 | lodash 4.17.20, fixed in 4.17.21 (CVE-2020-28500) |
| medium | Dependencies | app/node/package-lock.json:272 | lodash 4.17.20, fixed in 4.17.23 (CVE-2025-13465) |
| medium | Dependencies | app/node/package-lock.json:394 | qs 6.7.0, fixed in 6.16.1 (CVE-2026-110816) |
| medium | Dependencies | app/node/package-lock.json:394 | qs 6.7.0, fixed in 6.16.0 (CVE-2026-82417) |
| medium | Dependencies | app/node/package-lock.json:439 | send 0.17.1, fixed in 0.19.0 (CVE-2024-43799) |
| medium | Dependencies | app/node/package-lock.json:469 | serve-static 1.14.1, fixed in 1.16.0, 2.1.0 (CVE-2024-43800) |
| medium | Dependencies | app/php/composer.lock:9 | guzzlehttp/guzzle 7.4.0, fixed in 7.12.1 (CVE-2026-55568) |
| medium | Dependencies | app/php/composer.lock:9 | guzzlehttp/guzzle 7.4.0, fixed in 7.12.1 (CVE-2026-55767) |
| medium | Dependencies | app/php/composer.lock:9 | guzzlehttp/guzzle 7.4.0, fixed in 7.12.3 (CVE-2026-59883) |
| medium | Dependencies | app/php/composer.lock:9 | guzzlehttp/guzzle 7.4.0, fixed in 7.14.2 (CVE-2026-67339) |
| medium | Dependencies | app/php/composer.lock:9 | guzzlehttp/guzzle 7.4.0, fixed in 7.15.1 (CVE-2026-67353) |
| medium | Dependencies | app/php/composer.lock:9 | guzzlehttp/guzzle 7.4.0, fixed in 7.15.1 (CVE-2026-67354) |
| medium | Dependencies | app/php/composer.lock:9 | guzzlehttp/guzzle 7.4.0, fixed in 7.15.1 (CVE-2026-67355) |
| medium | Dependencies | app/php/composer.lock:9 | guzzlehttp/guzzle 7.4.0, fixed in 7.15.2, 8.0.1 (CVE-2026-69245) |
| medium | Dependencies | app/requirements.txt:2 | Werkzeug 2.2.2, fixed in 3.0.1, 2.3.8 (CVE-2023-46136) |
| medium | Dependencies | app/requirements.txt:2 | Werkzeug 2.2.2, fixed in 3.0.6 (CVE-2024-49766) |
| medium | Dependencies | app/requirements.txt:2 | Werkzeug 2.2.2, fixed in 3.1.4 (CVE-2025-66221) |
| medium | Dependencies | app/requirements.txt:2 | Werkzeug 2.2.2, fixed in 3.1.9 (CVE-2026-102598) |
| medium | Dependencies | app/requirements.txt:2 | Werkzeug 2.2.2, fixed in 3.1.5 (CVE-2026-21860) |
| medium | Dependencies | app/requirements.txt:2 | Werkzeug 2.2.2, fixed in 3.1.6 (CVE-2026-27199) |
| medium | Dependencies | app/requirements.txt:3 | Jinja2 3.1.2, fixed in 3.1.3 (CVE-2024-22195) |
| medium | Dependencies | app/requirements.txt:3 | Jinja2 3.1.2, fixed in 3.1.4 (CVE-2024-34064) |
| medium | Dependencies | app/requirements.txt:3 | Jinja2 3.1.2, fixed in 3.1.6 (CVE-2025-27516) |
| medium | Dependencies | app/ruby/Gemfile.lock:6 | rack 2.2.2, fixed in ~&gt; 2.0, &gt;= 2.2.6.4, &gt;= 3.0.6.1 (CVE-2023-27539) |
| medium | Dependencies | app/ruby/Gemfile.lock:6 | rack 2.2.2, fixed in ~&gt; 2.2.8, &gt;= 2.2.8.1, &gt;= 3.0.9.1 (CVE-2024-25126) |
| medium | Dependencies | app/ruby/Gemfile.lock:6 | rack 2.2.2, fixed in ~&gt; 2.2.11, ~&gt; 3.0.12, &gt;= 3.1.10 (CVE-2025-25184) |
| medium | Dependencies | app/ruby/Gemfile.lock:6 | rack 2.2.2, fixed in &gt;= 2.2.14 (CVE-2025-32441) |

36 more in `findings.json`.

</details>
