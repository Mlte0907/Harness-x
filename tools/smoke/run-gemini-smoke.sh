#!/usr/bin/env bash
# Fail-closed smoke wrapper: starts loopback Gemini Messages proxy on an ephemeral port,
# wires harnessx --smoke-live with a meaningless dummy key, stops the proxy on exit, and
# forwards harnessx's exit code (M1.5-011).
# Never echoes secret values and never enables `set -x`.
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
ROOT_DIR="$(cd "$SCRIPT_DIR/../.." && pwd)"
PROXY_SCRIPT="$SCRIPT_DIR/gemini_messages_proxy.py"
export PATH="$HOME/.cargo/bin:$PATH"

CONNECTOR_NAME=""
HARNESSX_ARGS=()

while (( $# > 0 )); do
  case "$1" in
    --credential-connector)
      if (( $# < 2 )) || [[ -z "$2" ]]; then
        echo "[gemini-smoke] fail-closed: --credential-connector requires a non-empty name" >&2
        exit 2
      fi
      CONNECTOR_NAME="$2"
      shift 2
      ;;
    --credential-connector=*)
      CONNECTOR_NAME="${1#--credential-connector=}"
      if [[ -z "$CONNECTOR_NAME" ]]; then
        echo "[gemini-smoke] fail-closed: --credential-connector requires a non-empty name" >&2
        exit 2
      fi
      shift
      ;;
    --)
      shift
      HARNESSX_ARGS+=("$@")
      break
      ;;
    *)
      HARNESSX_ARGS+=("$1")
      shift
      ;;
  esac
done

PROXY_ARGS=()
if [[ -n "$CONNECTOR_NAME" ]]; then
  PROXY_ARGS+=(--credential-connector "$CONNECTOR_NAME")
else
  if [[ -z "${GEMINI_API_KEY:-}" ]]; then
    echo "[gemini-smoke] fail-closed: pass --credential-connector <name> or export GEMINI_API_KEY." >&2
    exit 2
  fi
fi

MODEL="${HARNESSX_LLM_MODEL:-gemini-flash-lite-latest}"
TMP_DIR="$(mktemp -d)"
READY_FIFO="$TMP_DIR/ready.fifo"
mkfifo "$READY_FIFO"

PROXY_PID=""
FIFO_OPENED=0

cleanup() {
  if (( FIFO_OPENED == 1 )); then
    exec 3<&- 2>/dev/null || true
  fi
  if [[ -n "$PROXY_PID" ]] && kill -0 "$PROXY_PID" 2>/dev/null; then
    kill -TERM "$PROXY_PID" 2>/dev/null || true
    for _ in 1 2 3 4 5 6 7 8 9 10; do
      if ! kill -0 "$PROXY_PID" 2>/dev/null; then
        break
      fi
      sleep 0.1
    done
    if kill -0 "$PROXY_PID" 2>/dev/null; then
      kill -KILL "$PROXY_PID" 2>/dev/null || true
    fi
    wait "$PROXY_PID" 2>/dev/null || true
  fi
  rm -rf "$TMP_DIR"
}
trap cleanup EXIT
trap 'exit 130' INT
trap 'exit 143' TERM

python3 -u "$PROXY_SCRIPT" --port 0 ${PROXY_ARGS[@]+"${PROXY_ARGS[@]}"} >"$READY_FIFO" &
PROXY_PID=$!

exec 3<"$READY_FIFO"
FIFO_OPENED=1

ready_line=""
if ! IFS= read -r -t 10 ready_line <&3; then
  echo "[gemini-smoke] fail-closed: proxy did not emit READY line before exiting/timing out." >&2
  exit 1
fi

if [[ ! "$ready_line" =~ ^READY\ ([0-9]+)$ ]]; then
  echo "[gemini-smoke] fail-closed: unexpected proxy readiness banner." >&2
  exit 1
fi

PROXY_PORT="${BASH_REMATCH[1]}"
if (( PROXY_PORT < 1 || PROXY_PORT > 65535 )); then
  echo "[gemini-smoke] fail-closed: proxy reported invalid port." >&2
  exit 1
fi

set +e
env -u GEMINI_API_KEY \
  HARNESSX_LLM_BASE_URL="http://127.0.0.1:${PROXY_PORT}" \
  HARNESSX_LLM_MODEL="${MODEL}" \
  HARNESSX_LLM_PROVIDER_ID="gemini-free" \
  HARNESSX_LLM_API_KEY_ENV="HARNESSX_SMOKE_DUMMY_KEY" \
  HARNESSX_SMOKE_DUMMY_KEY="harnessx-smoke-dummy-placeholder-not-a-secret" \
  cargo run -q --manifest-path "$ROOT_DIR/Cargo.toml" -p harness-cli --bin harnessx -- --smoke-live ${HARNESSX_ARGS[@]+"${HARNESSX_ARGS[@]}"}
rc=$?
set -e

exit "$rc"
