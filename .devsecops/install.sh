#!/usr/bin/env bash
# Install pinned scanners: install.sh gitleaks trivy semgrep ...
set -euo pipefail
here="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
home="${DEVSECOPS_HOME:-$HOME/.devsecops}"
downloads="$home/cache/downloads"
mkdir -p "$home/bin" "$downloads"
echo '*' > "$home/.gitignore"

case "$(uname -m)" in
  x86_64 | amd64) arch=amd64 ;;
  aarch64 | arm64) arch=arm64 ;;
  *) echo "unsupported architecture: $(uname -m)" >&2; exit 2 ;;
esac

install_binary() {
  local name="$1" version sha url file
  read -r version sha url < <(awk -v n="$name" -v a="$arch" '$1==n && $3==a {print $2, $4, $5}' "$here/tools.lock") || true
  [[ -n "${url:-}" ]] || { echo "$name/$arch is not in tools.lock" >&2; exit 2; }
  file="$downloads/$name-$version-$arch"
  # A restored CI cache is not trusted: the checksum is verified on every run.
  if ! echo "$sha  $file" | sha256sum --check --status 2>/dev/null; then
    curl --fail --silent --show-error --location --proto '=https' --retry 4 --retry-all-errors --speed-limit 300000 --speed-time 8 -o "$file.part" "$url"
    echo "$sha  $file.part" | sha256sum --check --status || {
      rm -f "$file.part"
      echo "CHECKSUM MISMATCH for $name $version. Refusing to run it." >&2
      exit 3
    }
    mv "$file.part" "$file"
  fi
  case "$url" in
    *.tar.gz) tar -xzf "$file" -C "$home/bin" --no-same-owner "$name" ;;
    *) install -m 0755 "$file" "$home/bin/$name" ;;
  esac
}

install_semgrep() {
  # Every wheel, including transitive dependencies, is pinned by hash.
  python3 -m venv --clear "$home/venv"
  "$home/venv/bin/python" -m pip install --quiet --disable-pip-version-check --no-deps --only-binary :all: \
    --require-hashes --cache-dir "$home/cache/pip" -r "$here/requirements.txt"
  ln -sf "$home/venv/bin/semgrep" "$home/bin/semgrep"
}

pids=()
for tool in "$@"; do
  if [[ "$tool" == semgrep ]]; then install_semgrep & else install_binary "$tool" & fi
  pids+=("$!")
done
for pid in "${pids[@]}"; do wait "$pid"; done
