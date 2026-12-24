#!/usr/bin/env bash
set -euo pipefail
action="${1:?expected install or check}"
tool="${2:?expected a tool named in ci/cargo-tools.txt}"
case "$action" in install|check) ;; *) echo "unknown action: $action" >&2; exit 1 ;; esac
pins="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)/cargo-tools.txt"
count="$(awk -v tool="$tool" '$1 == tool { n++ } END { print n + 0 }' "$pins")"
if [ "$count" != 1 ]; then
  echo "$pins names $tool $count times, not once" >&2
  exit 1
fi
read -r _ version sha256 <<<"$(awk -v tool="$tool" '$1 == tool' "$pins")"
if [[ ! "$version" =~ ^[0-9]+\.[0-9]+\.[0-9]+$ || ! "$sha256" =~ ^[0-9a-f]{64}$ ]]; then
  echo "$pins has a malformed line for $tool" >&2
  exit 1
fi

check() {
  local found
  found="$(cargo "${tool#cargo-}" --version 2>/dev/null)" || found="not installed"
  if [ "$found" != "$tool $version" ]; then
    echo "ci/cargo-tools.txt pins $tool $version; found: $found" >&2
    echo "install it with: cargo install --locked $tool@$version" >&2
    exit 1
  fi
}

if [ "$action" = install ]; then
  if [ "$(uname -sm)" != "Linux x86_64" ]; then
    echo "ci/cargo-tools.txt pins x86_64 Linux archives; use: cargo install --locked $tool@$version" >&2
    exit 1
  fi
  case "$tool" in
    cargo-deny)
      member="cargo-deny-$version-x86_64-unknown-linux-musl/cargo-deny"
      url="https://github.com/EmbarkStudios/cargo-deny/releases/download/$version/cargo-deny-$version-x86_64-unknown-linux-musl.tar.gz" ;;
    cargo-llvm-cov)
      member=cargo-llvm-cov
      url="https://github.com/taiki-e/cargo-llvm-cov/releases/download/v$version/cargo-llvm-cov-x86_64-unknown-linux-musl.tar.gz" ;;
    cargo-mutants)
      member=cargo-mutants
      url="https://github.com/sourcefrog/cargo-mutants/releases/download/v$version/cargo-mutants-x86_64-unknown-linux-gnu.tar.gz" ;;
    *) echo "no download is defined for $tool" >&2; exit 1 ;;
  esac
  work="$(mktemp -d)"
  trap 'rm -rf -- "$work"' EXIT
  curl --proto '=https' --proto-redir '=https' --fail --silent --show-error --location --retry 3 --max-time 120 --output "$work/archive" "$url"
  if ! sha256sum --check --status <<<"$sha256  $work/archive"; then
    echo "$url does not match the SHA-256 in ci/cargo-tools.txt" >&2
    exit 1
  fi
  tar -xzOf "$work/archive" "$member" > "$work/$tool"
  installed="${CARGO_HOME:-$HOME/.cargo}/bin/$tool"
  install -D -m 0755 "$work/$tool" "$installed"
  if [ ! "$(command -v "$tool")" -ef "$installed" ]; then
    echo "$installed is not the $tool that PATH finds" >&2
    exit 1
  fi
fi
check
