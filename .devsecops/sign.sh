#!/usr/bin/env bash
# Sign a pushed image and attach its SBOM: sign.sh registry/name@sha256:... sbom.spdx.json
# Keyless when the platform gives a Sigstore identity token, otherwise with COSIGN_PRIVATE_KEY.
set -euo pipefail
[[ "$1" == *@sha256:* ]] || { echo "Sign a digest, not a tag: $1" >&2; exit 2; }
"$(dirname "$0")/install.sh" cosign
export PATH="${DEVSECOPS_HOME:-$HOME/.devsecops}/bin:$PATH" COSIGN_YES=true
key=()
[[ -z "${COSIGN_PRIVATE_KEY:-}" ]] || key=(--key env://COSIGN_PRIVATE_KEY)
cosign sign "${key[@]}" "$1"
cosign attest "${key[@]}" --type spdxjson --predicate "$2" "$1"
