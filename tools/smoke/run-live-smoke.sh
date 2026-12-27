#!/usr/bin/env bash
# Fail-closed wrapper for HarnessX `--smoke-live` (M1.5-009).
# Never echoes secret values, never enables `set -x`, never sends requests when env/key is missing.
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
export PATH="$HOME/.cargo/bin:$PATH"

BASE_URL="${HARNESSX_LLM_BASE_URL:-${DEEPSEEK_BASE_URL:-}}"
MODEL="${HARNESSX_LLM_MODEL:-}"
KEY_ENV="${HARNESSX_LLM_API_KEY_ENV:-}"

missing=()
[[ -z "$BASE_URL" ]] && missing+=("HARNESSX_LLM_BASE_URL (or DEEPSEEK_BASE_URL)")
[[ -z "$MODEL" ]] && missing+=("HARNESSX_LLM_MODEL")
[[ -z "$KEY_ENV" ]] && missing+=("HARNESSX_LLM_API_KEY_ENV")

if (( ${#missing[@]} > 0 )); then
  echo "[smoke] fail-closed: missing required env var(s): ${missing[*]}" >&2
  echo "[smoke] owner confirmation required (endpoint, model, key env var, quota). See docs/smoke-runbook.md." >&2
  exit 2
fi

if [[ ! "$KEY_ENV" =~ ^[A-Za-z_][A-Za-z0-9_]*$ ]]; then
  echo "[smoke] fail-closed: HARNESSX_LLM_API_KEY_ENV must be a POSIX env var name, never a raw secret." >&2
  exit 2
fi

if [[ -z "${!KEY_ENV:-}" ]]; then
  echo "[smoke] fail-closed: referenced key env var '$KEY_ENV' is unset or empty." >&2
  echo "[smoke] export '$KEY_ENV' in your shell before running live smoke (see docs/smoke-runbook.md)." >&2
  exit 2
fi

exec cargo run -q --manifest-path "$ROOT_DIR/Cargo.toml" -p harness-cli --bin harnessx -- --smoke-live "$@"
