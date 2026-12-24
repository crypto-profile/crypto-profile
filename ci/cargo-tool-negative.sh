#!/usr/bin/env bash
set -euo pipefail
root="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
work="$(mktemp -d)"
trap 'rm -rf -- "$work"' EXIT
mkdir -p "$work/ci" "$work/home/bin"
cp "$root/ci/cargo-tool.sh" "$work/ci/"
pins="$work/ci/cargo-tools.txt"
export CARGO_HOME="$work/home" PATH="$work/home/bin:$PATH"
fake() { printf '#!/bin/sh\necho "%s"\n' "$1" > "$work/home/bin/cargo-deny"; chmod +x "$work/home/bin/cargo-deny"; }
refuses() {
  local want="$1" out
  shift
  if out="$("$work/ci/cargo-tool.sh" "$@" 2>&1)"; then echo "FAIL: accepted: $*" >&2; exit 1; fi
  grep -qF -- "$want" <<<"$out" || { echo "FAIL: $* gave: $out" >&2; exit 1; }
}

read -r _ version _ < <(grep '^cargo-deny ' "$root/ci/cargo-tools.txt")
cp "$root/ci/cargo-tools.txt" "$pins"
fake "cargo-deny $version"
"$work/ci/cargo-tool.sh" check cargo-deny
fake "cargo-deny $version-dev"
refuses "found: cargo-deny $version-dev" check cargo-deny
printf '#!/bin/sh\nexit 1\n' > "$work/home/bin/cargo-deny"
refuses "found: not installed" check cargo-deny
refuses "names cargo-other 0 times" check cargo-other
refuses "unknown action: fetch" fetch cargo-deny

grep '^cargo-deny ' "$root/ci/cargo-tools.txt" >> "$pins"
refuses "names cargo-deny 2 times" check cargo-deny
echo "cargo-deny $version" > "$pins"
refuses "malformed line for cargo-deny" check cargo-deny

if [ "$(uname -sm)" != "Linux x86_64" ]; then
  cp "$root/ci/cargo-tools.txt" "$pins"
  refuses "pins x86_64 Linux archives" install cargo-deny
  echo "PASS cargo-tool-negative; the download cases need x86_64 Linux and did not run"
  exit 0
fi

rm "$work/home/bin/cargo-deny"
echo "cargo-deny $version $(printf '0%.0s' {1..64})" > "$pins"
refuses "does not match the SHA-256" install cargo-deny
if [ -e "$work/home/bin/cargo-deny" ]; then echo "FAIL: an archive with the wrong hash was installed" >&2; exit 1; fi

cp "$root/ci/cargo-tools.txt" "$pins"
"$work/ci/cargo-tool.sh" install cargo-deny
[ -x "$work/home/bin/cargo-deny" ]
mkdir "$work/first"
cp "$work/home/bin/cargo-deny" "$work/first/"
PATH="$work/first:$PATH" refuses "is not the cargo-deny that PATH finds" install cargo-deny
echo "PASS cargo-tool-negative"
