#!/usr/bin/env bash
set -euo pipefail
root="$(git rev-parse --show-toplevel)"
work="$(mktemp -d)"
trap 'rm -rf -- "$work"' EXIT
cat > "$work/gh" <<'GH'
#!/usr/bin/env bash
case "$*" in
  *"check_name=test (crypto-profile-awslc4, macos-arm64-dynamic)"*) printf '%b' "$FOUR" ;;
  *"check_name=test (crypto-profile-awslc3, macos-arm64-dynamic)"*) printf '%b' "$THREE" ;;
  *) exit 1 ;;
esac
exit "${GH_RC:-0}"
GH
chmod +x "$work/gh"
run() { env PATH="$work:$PATH" GH_REPO=owner/repo FOUR="$1" THREE="$2" GH_RC="${3:-0}" "$root/ci/macos-tested.sh" 0000 >"$work/out" 2>&1; }
accept() { run "$@" || { echo "FAIL refused: $*"; cat "$work/out"; exit 1; }; }
refuse() { if run "$@"; then echo "FAIL accepted: $*"; exit 1; fi; }
accept 'success\n' 'success\n'
accept 'cancelled\nsuccess\n' 'success\n'
refuse '' 'success\n'
refuse 'success\n' ''
refuse 'success\n' 'cancelled\n'
refuse 'success\n' 'in_progress\n'
refuse 'skipped\n' 'success\n'
refuse 'success\n' 'success\nfailure\n'
refuse 'success\n' 'success\n' 1
echo "PASS macos-tested-negative"
