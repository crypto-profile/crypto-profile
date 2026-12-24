#!/usr/bin/env bash
set -euo pipefail
sha="${1:?expected a commit}"
: "${GH_REPO:?}"
for backend in crypto-profile-awslc4 crypto-profile-awslc3; do
  name="test ($backend, macos-arm64-dynamic)"
  results="$(gh api --method GET --paginate "repos/$GH_REPO/commits/$sha/check-runs" -f check_name="$name" -f filter=latest \
    --jq '.check_runs[] | select(.app.slug == "github-actions") | .conclusion // .status')"
  if grep -qx failure <<<"$results" || ! grep -qx success <<<"$results"; then
    echo "$name has not passed on $sha: ${results:-it did not run}" >&2
    echo "wait for it or re-run it in that commit's macos run, then re-run this job" >&2
    exit 1
  fi
done
echo "PASS macos-tested $sha"
