#!/usr/bin/env bash
# Portable unit, E2E, coverage, and fuzz test runner for SecretProtector.
# Works on Linux, macOS, WSL, and Windows Git Bash / MSYS2.
#
# Usage:
#   bash scripts/runtests.sh
#   FUZZ_TIME=10s bash scripts/runtests.sh
#   FUZZ_TIME=0 MIN_COVERAGE=85 bash scripts/runtests.sh
#   RUN_AUDIT=1 bash scripts/runtests.sh
#
# Optional environment variables:
#   FUZZ_TIME     Duration per fuzz target (default: 3s; set 0 to skip fuzzing)
#   MIN_COVERAGE  Minimum total statement coverage percent (default: 80.0)
#   RUN_AUDIT     Set to 1 to run code_audit.sh --auto --fix after tests pass
#   AUDIT_SCRIPT  Path to code_audit.sh (default: ../devops/audit/code_audit.sh)

set -euo pipefail

if [[ "${1:-}" == "-h" || "${1:-}" == "--help" ]]; then
  sed -n '2,15p' "${BASH_SOURCE[0]}" | sed 's/^# \{0,1\}//'
  exit 0
fi

if [[ $# -gt 0 ]]; then
  echo "error: unknown argument '$1' (see --help)" >&2
  exit 2
fi

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$REPO_ROOT"

FUZZ_TIME="${FUZZ_TIME:-3s}"
MIN_COVERAGE="${MIN_COVERAGE:-80.0}"
RUN_AUDIT="${RUN_AUDIT:-0}"
AUDIT_SCRIPT="${AUDIT_SCRIPT:-../devops/audit/code_audit.sh}"

if ! awk -v min="$MIN_COVERAGE" 'BEGIN { exit !(min ~ /^[0-9]+(\.[0-9]+)?$/ && min + 0 >= 0 && min + 0 <= 100) }'; then
  echo "error: invalid MIN_COVERAGE '$MIN_COVERAGE' (expected 0-100)" >&2
  exit 2
fi

if [[ "$FUZZ_TIME" != "0" ]] && ! awk -v ft="$FUZZ_TIME" 'BEGIN { exit !(ft ~ /^[0-9]+(\.[0-9]+)?(ns|us|ms|s|m|h)$/) }'; then
  echo "error: invalid FUZZ_TIME '$FUZZ_TIME' (expected 0 or a Go duration like 3s, 500ms, 1m)" >&2
  exit 2
fi

if [[ "$RUN_AUDIT" == "1" && ! -f "$AUDIT_SCRIPT" ]]; then
  echo "error: RUN_AUDIT=1 but audit script not found: $AUDIT_SCRIPT" >&2
  exit 4
fi

if ! command -v go > /dev/null 2>&1; then
  echo "error: 'go' not found in PATH" >&2
  exit 4
fi

COV_FILE="$(mktemp)"
trap 'rm -f "$COV_FILE"' EXIT INT TERM
# Convert MSYS/Git Bash /tmp path to mixed Windows form so native go.exe can write it.
COV_GO_PATH="$COV_FILE"
if command -v cygpath > /dev/null 2>&1; then
  COV_GO_PATH="$(cygpath -m "$COV_FILE")"
fi

HOST_GOOS="$(go env GOOS)"
printf '==> [INFO] host GOOS=%s, go=%s\n' "$HOST_GOOS" "$(go version | awk '{print $3}')"

printf '==> [VET ] %s\n' "$HOST_GOOS"
go vet ./...
if [[ "$HOST_GOOS" == "windows" ]]; then
  printf '==> [VET ] cross-check linux\n'
  GOOS=linux go vet ./...
else
  printf '==> [VET ] cross-check windows\n'
  GOOS=windows go vet ./...
fi

TEST_FLAGS=(-count=1 -coverprofile="$COV_GO_PATH")
if [[ "$(go env CGO_ENABLED)" == "1" ]] && (command -v gcc > /dev/null 2>&1 || command -v cc > /dev/null 2>&1 || command -v clang > /dev/null 2>&1); then
  TEST_FLAGS=(-race "${TEST_FLAGS[@]}")
else
  printf '==> [WARN] CGO_ENABLED=0 or no C compiler found; running tests without -race\n'
fi

printf '==> [TEST] go test %s ./...\n' "${TEST_FLAGS[*]}"
go test "${TEST_FLAGS[@]}" ./...

COV_OUTPUT="$(go tool cover -func="$COV_GO_PATH")"
TOTAL_PCT="$(printf '%s\n' "$COV_OUTPUT" | awk '/^total:/ {gsub("%","",$3); print $3}')"
printf '%s\n' "$COV_OUTPUT" | tail -n 1
printf '==> [COV ] total=%s%% (target>=%s%%)\n' "$TOTAL_PCT" "$MIN_COVERAGE"
if [[ -z "$TOTAL_PCT" ]] || ! awk -v got="$TOTAL_PCT" -v min="$MIN_COVERAGE" 'BEGIN { exit !(got + 0 >= min + 0) }'; then
  echo "error: total coverage '${TOTAL_PCT:-unknown}%' is below target ${MIN_COVERAGE}%" >&2
  exit 1
fi

if [[ "$FUZZ_TIME" != "0" ]]; then
  mapfile -t FUZZ_TARGETS < <(go test -list '^Fuzz' ./pkg/libsecsecrets | awk '/^Fuzz/ {gsub("\r",""); print $1}')
  if [[ ${#FUZZ_TARGETS[@]} -eq 0 ]]; then
    echo "error: no Fuzz* targets discovered in ./pkg/libsecsecrets" >&2
    exit 1
  fi
  for target in "${FUZZ_TARGETS[@]}"; do
    printf '==> [FUZZ] %s (fuzztime=%s)\n' "$target" "$FUZZ_TIME"
    go test -run=^$ -fuzz="^${target}$" -fuzztime="$FUZZ_TIME" ./pkg/libsecsecrets
  done
else
  printf '==> [SKIP] fuzzing (FUZZ_TIME=0)\n'
fi

if [[ "$RUN_AUDIT" == "1" ]]; then
  printf '==> [AUD ] bash %s --auto --fix\n' "$AUDIT_SCRIPT"
  bash "$AUDIT_SCRIPT" --auto --fix
fi

if [[ "$HOST_GOOS" == "windows" ]]; then
  printf '==> [NOTE] To verify Unix/WSL parity (-race + symlinks/FIFO), run: wsl -e bash -lc "cd <repo-wsl-path> && bash scripts/runtests.sh"\n'
fi
printf '==> [PASS] All checks completed successfully.\n'
