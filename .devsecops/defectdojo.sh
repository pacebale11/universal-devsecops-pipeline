#!/usr/bin/env bash
# Optional: send the reports to DefectDojo. Does nothing unless DEFECTDOJO_URL and
# DEFECTDOJO_TOKEN are set, and never changes whether a merge passes.
set -euo pipefail
[[ -n "${DEFECTDOJO_URL:-}" && -n "${DEFECTDOJO_TOKEN:-}" ]] || { echo "DefectDojo is not configured, skipping."; exit 0; }
[[ "$DEFECTDOJO_URL" == https://* ]] || { echo "DEFECTDOJO_URL must start with https://" >&2; exit 2; }
product="${1:?usage: defectdojo.sh PRODUCT BRANCH}" branch="${2:?usage: defectdojo.sh PRODUCT BRANCH}"
for report in devsecops-reports/sarif/*.sarif; do
  name="$(basename "$report" .sarif)"
  # The token goes through stdin so that it does not show up in the process list.
  printf 'Authorization: Token %s' "$DEFECTDOJO_TOKEN" | curl --fail --silent --show-error --max-time 120 -H @- \
    --form-string "scan_type=SARIF" --form-string "auto_create_context=true" \
    --form-string "product_type_name=DevSecOps pipeline" --form-string "product_name=$product" \
    --form-string "engagement_name=$branch" --form-string "test_title=$name" \
    -F "file=@$report;type=application/json" \
    --output /dev/null "${DEFECTDOJO_URL%/}/api/v2/reimport-scan/"
  echo "Sent $name"
done
