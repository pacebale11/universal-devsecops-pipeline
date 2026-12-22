#!/usr/bin/env bash
# The whole pipeline, identical on every platform and on a laptop.
#
#   run.sh fast      changed code only. Every push.
#   run.sh full      everything, including the container image. Required before merge.
#   run.sh nightly   full, plus the complete git history for secrets.
#
# Only committed files are scanned.
#
# BASE_SHA   commit or ref to compare with. When set, only NEW code findings block.
# IMAGE_TAR  scan this `docker save` archive instead of building the image here.
# shellcheck disable=SC2317,SC2329 # The task_ functions are called by name.
set -euo pipefail
here="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
export DEVSECOPS_HOME="${DEVSECOPS_HOME:-$HOME/.devsecops}"
export PATH="$DEVSECOPS_HOME/bin:$PATH"
export SEMGREP_ENABLE_VERSION_CHECK=0 SEMGREP_SEND_METRICS=off SYFT_CHECK_FOR_APP_UPDATE=false
export TRIVY_CACHE_DIR="$DEVSECOPS_HOME/trivy" TRIVY_DISABLE_TELEMETRY=true TRIVY_SKIP_VERSION_CHECK=true
export TRIVY_CONFIG="${TRIVY_CONFIG:-$here/trivy.yaml}"
root="${SCAN_ROOT:-$(git rev-parse --show-toplevel)}"
cd "$root"
reports="${root:?}/devsecops-reports"
gate=(python3 "$here/gate.py")

policy() { "${gate[@]}" policy "$1"; }

export_tree() { # commit, directory
  # Read through an empty repository that borrows the objects. Its own attributes win over a .gitattributes
  # in the scanned code, which could otherwise leave files out or change how they are encoded.
  local git_dir="$reports/tmp/git"
  if [[ ! -d "$git_dir" ]]; then
    git init --quiet --bare --object-format="$(git rev-parse --show-object-format)" "$git_dir"
    git rev-parse --path-format=absolute --git-path objects > "$git_dir/objects/info/alternates"
    mkdir -p "$git_dir/info"
    echo '* -export-ignore -export-subst -text -ident -filter !eol !working-tree-encoding' > "$git_dir/info/attributes"
  fi
  mkdir -p "$2"
  git --git-dir="$git_dir" archive "$(git rev-parse "$1^{commit}")" | tar -x -C "$2"
}

# ---------------------------------------------------------------- scanners
# Each task installs its own tool, so no scanner waits for another one's download.
task_secrets() {
  "$here/install.sh" gitleaks
  # gitleaks:allow comments and .gitleaksignore are disabled on purpose:
  # exceptions.toml is the only way to accept a finding, and it expires.
  local common=(--config "$reports/tmp/gitleaks.toml" --redact=100 --no-banner --log-level warn --exit-code 0
    --ignore-gitleaks-allow --gitleaks-ignore-path /dev/null --report-format sarif)
  # Pointing at the .git folder keeps a .gitleaksignore in the scanned code from being read.
  local git_dir; git_dir="$(git rev-parse --absolute-git-dir)"
  # --remerge-diff shows what somebody typed into a merge commit. Git leaves that out by default.
  if [[ -n "$BASE_SHA" ]]; then
    # Every commit of the change, so a secret added and then removed is still caught.
    # --text, because a .gitattributes can declare any file binary to keep it out of the diff.
    gitleaks git "$git_dir" "${common[@]}" --log-opts="--text --remerge-diff $BASE_SHA..HEAD" --report-path "$reports/sarif/secrets.sarif"
  elif [[ "$mode" == nightly ]]; then
    gitleaks git "$git_dir" "${common[@]}" --log-opts="--remerge-diff --full-history --all" --report-path "$reports/sarif/secrets.sarif"
  else
    rm -f "$reports/tmp/tree/.gitleaksignore"
    (cd "$reports/tmp/tree" && gitleaks dir . "${common[@]}" --report-path "$reports/sarif/secrets.sarif")
  fi
}

task_sast() {
  "$here/install.sh" semgrep
  local pack path packs key=scan.semgrep_full
  local args=(scan --metrics=off --disable-nosem --quiet --sarif --output "$reports/sarif/sast.sarif"
    --config "$here/rules"
    # A .semgrepignore in the scanned code could hide findings. Semgrep reads this name instead, which nobody
    # can guess, and falls back to its own defaults. Folders to skip belong in policy.toml.
    --x-semgrepignore-filename ".semgrepignore-$RANDOM$RANDOM$RANDOM")
  if [[ "${SEMGREP_LOCAL_RULES_ONLY:-false}" != true ]]; then
    [[ "$mode" != fast ]] || key=scan.semgrep_fast
    packs="$(policy "$key")"
    while read -r pack; do [[ -z "$pack" ]] || args+=(--config "$pack"); done <<<"$packs"
  fi
  while read -r path; do [[ -z "$path" ]] || args+=(--exclude "$path"); done <<<"$excludes"
  [[ -z "$BASE_SHA" ]] || args+=(--baseline-commit "$BASE_SHA")
  semgrep "${args[@]}" .
}

trivy_fs() { # directory, output, log
  # Only the debug log tells which Java packages could not be looked up. gate.py reads it.
  local args=(fs --debug --scanners "vuln,misconfig" --skip-db-update --skip-check-update --ignorefile ""
    --format sarif --output "$2") path
  while read -r path; do [[ -z "$path" ]] || args+=(--skip-dirs "$path"); done <<<"$excludes"
  (cd "$1" && trivy "${args[@]}" .) 2> "$3" || { grep -v $'\tDEBUG\t' "$3" >&2; return 1; }
}

task_trivy() {
  # Dependencies and infrastructure code in one pass. With a base, scan it too
  # so that findings which were already there do not block the change.
  local base_tree="$reports/tmp/base" pid=""
  if [[ -n "$BASE_SHA" ]]; then
    export_tree "$BASE_SHA" "$base_tree"
    trivy_fs "$base_tree" "$reports/base/trivy.sarif" "$reports/tmp/trivy-base.log" & pid=$!
  fi
  trivy_fs "$reports/tmp/tree" "$reports/sarif/trivy.sarif" "$reports/tmp/trivy.log"
  [[ -z "$pid" ]] || wait "$pid"
}

task_image() {
  "$here/install.sh" syft
  local tar="${IMAGE_TAR:-}"
  if [[ -z "$tar" ]]; then
    tar="$reports/image.tar"
    docker build --file "$(policy image.dockerfile)" --tag devsecops-scan:local "$(policy image.context)"
    docker save --output "$tar" devsecops-scan:local
  fi
  syft scan "docker-archive:$tar" --quiet --output "spdx-json=$reports/sbom.spdx.json"
  until [[ -e "$reports/status/trivy_db" ]]; do sleep 0.2; done
  trivy image --quiet --input "$tar" --scanners vuln --skip-db-update --ignorefile "" \
    --format sarif --output "$reports/sarif/image.sarif"
}

task_trivy_db() {
  "$here/install.sh" trivy
  # The vulnerability database is fetched once, before the scans that share it.
  trivy image --quiet --download-db-only
}

# ----------------------------------------------------------------- driver
if [[ "${1:-}" == _task ]]; then
  "task_$2"
  exit
fi

mode="${1:-fast}"
case "$mode" in fast | full | nightly) ;; *) sed -n '2,13s/^# \{0,1\}//p' "$0"; exit 2 ;; esac
python3 -c 'import sys; sys.exit("Python 3.11 or newer is required" if sys.version_info < (3, 11) else 0)'
[[ "$mode" != nightly && "${BASE_SHA:-}" != \$* ]] || BASE_SHA="" # GitLab may leave an unset variable unexpanded.
if [[ -n "${BASE_SHA:-}" ]]; then
  BASE_SHA="$(git merge-base "$BASE_SHA" HEAD)" || {
    echo "Cannot find the base commit. Check out the full git history (fetch depth 0)." >&2; exit 2; }
fi
excludes="$(policy scan.exclude)"
export mode excludes BASE_SHA="${BASE_SHA:-}"

started=$SECONDS
rm -rf "${root:?}/devsecops-reports"
mkdir -p "$reports"/{sarif,base,status,logs,tmp/tree}
echo '*' > "$reports/.gitignore" # Keeps the reports out of commits and out of the scans.
export_tree HEAD "$reports/tmp/tree"
"${gate[@]}" gitleaks-config > "$reports/tmp/gitleaks.toml"
if [[ -n "$BASE_SHA" ]]; then
  git diff --name-only "$BASE_SHA" HEAD -- .devsecops .github .gitlab-ci.yml bitbucket-pipelines.yml CODEOWNERS \
    > "$reports/tmp/policy-changes.txt"
fi

expected=secrets,sast,trivy
if [[ "$mode" != fast && -n "$(policy image.dockerfile)" ]]; then
  expected+=,image
fi

# A scanner that hangs must not hold up the pull request: it is stopped and counts as failed.
if [[ "$mode" == fast ]]; then limit=180; else limit=900; fi
limit="${SCAN_TIMEOUT:-$limit}"

run_task() { # A scanner that crashes is recorded as an error, and the gate fails closed.
  local begin=$SECONDS state=ok
  timeout "$limit" bash "$here/run.sh" _task "$1" > "$reports/logs/$1.log" 2>&1 || state=error
  echo "$state $((SECONDS - begin))" > "$reports/status/$1"
  echo "$1: $state after $((SECONDS - begin)) seconds"
  [[ "$state" == ok ]] || { echo "--- $1 failed ---"; tail -n 30 "$reports/logs/$1.log"; }
}

run_task secrets &
run_task sast &
[[ "$expected" != *image* ]] || run_task image &
run_task trivy_db
run_task trivy &
wait

result=0
"${gate[@]}" evaluate --reports "$reports" --mode "$mode" --expect "$expected" --base "$BASE_SHA" \
  --seconds "$((SECONDS - started))" || result=$?
rm -rf "${root:?}/devsecops-reports/tmp"
exit "$result"
