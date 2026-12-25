#!/usr/bin/env bash
# Installs only the build tools the runner image lacks (#152).
set -euo pipefail
missing=()
command -v cmake >/dev/null || missing+=(cmake)
command -v go >/dev/null || missing+=(golang)
command -v clang >/dev/null || missing+=(clang)
if ((${#missing[@]})); then
  echo "installing ${missing[*]}"
  sudo timeout 300 apt-get update
  sudo timeout 600 apt-get install -y "${missing[@]}"
fi
cmake --version
go version
clang --version
