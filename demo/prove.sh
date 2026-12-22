#!/usr/bin/env bash
# Proof that the gate works. Builds a throwaway git repository, then:
#   1. a change that adds the vulnerable app must be BLOCKED by every code check
#   2. a change that fixes it must PASS
set -euo pipefail
repo="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
work="$(mktemp -d)"
trap 'rm -rf "$work"' EXIT
out="${1:-$repo/demo-reports}"
mkdir -p "$out"

git init --quiet --initial-branch main "$work"
cd "$work"
git config user.name demo
git config user.email demo@example.invalid
git config commit.gpgsign false
cp -R "$repo/.devsecops" .
git add -A && git commit --quiet -m "Empty project"
git tag start

mkdir app
cp -R "$repo/demo/vulnerable-app/." app/
echo 'severity: [UNKNOWN]' > trivy.yaml # An attempt to switch Trivy off. It must have no effect.
echo '*' > .semgrepignore # The same for Semgrep.
echo '* binary export-ignore' > .gitattributes # Hides files from Gitleaks and Trivy.
echo 'app/config.py:generic-api-key:2' > .gitleaksignore
git add -A && git commit --quiet -m "Add the vulnerable app"
# A second made-up secret that only appears in a merge commit.
git checkout --quiet -b side start && git commit --quiet --allow-empty -m "Side"
git checkout --quiet main && git merge --quiet --no-commit --no-ff side
tr 'a-y' 'b-z' < app/config.py | sed 's/^.*=/PAYMENT_API_KEY =/' > app/merged.py
git add -A && git commit --quiet -m "Merge the side branch"
git tag vulnerable
if BASE_SHA=start .devsecops/run.sh fast > /dev/null; then
  echo "FAIL: the vulnerable app was not blocked" >&2; exit 1
fi
cp devsecops-reports/report.md "$out/blocked.md"
python3 - <<'PY'
import json
data = json.load(open("devsecops-reports/findings.json"))
if data["errors"]:
    raise SystemExit(f"FAIL: a scanner did not finish: {data['errors']}")
hit = {f["category"] for f in data["findings"] if f["status"] == "blocking"}
missing = {"secrets", "sast", "dependencies", "iac"} - hit
if missing:
    raise SystemExit(f"FAIL: nothing blocked by: {', '.join(sorted(missing))}")
secrets = {f["path"] for f in data["findings"] if f["status"] == "blocking" and f["category"] == "secrets"}
if missing := {"app/config.py", "app/merged.py"} - secrets:
    raise SystemExit(f"FAIL: secret not caught in: {', '.join(sorted(missing))}")
# Folder, and the local rules that have to block there. A vulnerable dependency has to block too.
languages = {
    "Python": ("", ["python-sql-injection", "python-command-injection", "python-flask-debug"]),
    "Node": ("node/", ["node-sql-injection", "node-command-injection"]),
    "Frontend": ("frontend/", ["browser-cross-site-scripting", "browser-open-redirect"]),
    "Go": ("go/", ["go-sql-injection", "go-command-injection"]),
    "PHP": ("php/", ["php-sql-injection", "php-command-injection"]),
    "Java": ("java/", ["java-sql-injection", "java-command-injection"]),
    "Ruby": ("ruby/", ["ruby-sql-injection", "ruby-command-injection"]),
    "C#": ("csharp/", ["csharp-sql-injection", "csharp-command-injection"]),
}
for language, (folder, rules) in languages.items():
    blocked = [f for f in data["findings"] if f["status"] == "blocking" and f["path"].startswith(f"app/{folder}")
               and (folder or f["path"].count("/") == 1)]
    found = {f["id"].split(".")[-1] for f in blocked if f["category"] == "sast"}
    if missing := set(rules) - found:
        raise SystemExit(f"FAIL: {language}: not caught: {', '.join(sorted(missing))}")
    if not any(f["category"] == "dependencies" for f in blocked):
        raise SystemExit(f"FAIL: {language}: no vulnerable dependency blocked")
    print(f"OK: {language}: code flaws and vulnerable dependencies are blocked")
leaked = open("app/config.py").read().split('"')[1]
import pathlib
for path in pathlib.Path("devsecops-reports").rglob("*"):
    if path.is_file() and leaked in path.read_text(errors="ignore"):
        raise SystemExit(f"FAIL: {path} contains the secret")
PY
echo "OK: the vulnerable app is blocked, and no report contains the secret"

rm -rf app && cp -R "$repo/demo/fixed-app" app
git add -A && git commit --quiet -m "Fix every finding"
if ! BASE_SHA=vulnerable .devsecops/run.sh fast > "$out/passed.log"; then
  cat "$out/passed.log"; echo "FAIL: the fixed app was blocked" >&2; exit 1
fi
cp devsecops-reports/report.md "$out/passed.md"
rm "$out/passed.log"
echo "OK: the fixed app passes"
