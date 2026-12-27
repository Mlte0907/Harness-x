#!/usr/bin/env bash
# Cross-process contract diff runner: DSH 0.4.0rc1 Node vs HarnessX Rust (`harnessx --contract-diff`).
#
# Provenance:
# - Task card: `docs/tasks/M1.5-batch3.yaml` (M1.5-005)
# - DSH baseline: `0.4.0rc1` @ `a27af8b2726eccfcbdbffc1c79b5100248bb81bc`
#
# Exits 0 if and only if both processes exit 0 AND produce byte-for-byte
# identical canonical JSONL event lines. On any mismatch, prints a line-by-line
# diff report and exits non-zero.

set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "${SCRIPT_DIR}/../.." && pwd)"

OUT_DIR="${CONTRACT_DIFF_OUT_DIR:-/tmp/harnessx-contract-diff}"
mkdir -p "${OUT_DIR}"

DSH_OUT="${OUT_DIR}/dsh-cordis.jsonl"
HX_OUT="${OUT_DIR}/harnessx-cordis.jsonl"

echo "[contract-diff] Running DSH 0.4.0rc1 Node scenario..."
node \
  --experimental-transform-types \
  --no-warnings=ExperimentalWarning \
  --import "${SCRIPT_DIR}/register.mjs" \
  "${SCRIPT_DIR}/dsh-cordis-scenario.ts" \
  > "${DSH_OUT}"

echo "[contract-diff] Building & running HarnessX CLI scenario..."
cargo run --quiet --manifest-path "${REPO_ROOT}/Cargo.toml" -p harness-cli --bin harnessx -- --contract-diff \
  > "${HX_OUT}"

DSH_LINES="$(wc -l < "${DSH_OUT}")"
HX_LINES="$(wc -l < "${HX_OUT}")"
echo "[contract-diff] DSH lines: ${DSH_LINES}, HarnessX lines: ${HX_LINES}"

if diff -u --label "dsh-0.4.0rc1" --label "harnessx" "${DSH_OUT}" "${HX_OUT}"; then
  echo "[contract-diff] PASS: ${HX_LINES} canonical event lines matched identically."
  exit 0
else
  echo "[contract-diff] FAIL: canonical event stream mismatch (see unified diff above)." >&2
  echo "[contract-diff] Outputs preserved at:" >&2
  echo "  DSH:      ${DSH_OUT}" >&2
  echo "  HarnessX: ${HX_OUT}" >&2
  exit 1
fi
