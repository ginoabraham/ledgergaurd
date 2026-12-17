#!/usr/bin/env bash
# Start TigerBeetle plus the requested cloud emulator without Docker, using binaries under .tools/
# (or on PATH). Usage: scripts/start_local_emulators.sh aws|azure|gcp|obs [stop]
set -euo pipefail
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
TOOLS="$ROOT/.tools"
RUN="$ROOT/data/run"
mkdir -p "$RUN" "$ROOT/data"
TARGET="${1:-aws}"
ACTION="${2:-start}"

find_bin() {
  local name="$1"; shift
  if [ -x "$TOOLS/$name" ]; then echo "$TOOLS/$name"; return; fi
  for candidate in "$@"; do [ -x "$candidate" ] && { echo "$candidate"; return; }; done
  command -v "$name" 2>/dev/null || true
}

stop_pid() {
  local file="$RUN/$1.pid"
  if [ -f "$file" ]; then
    local pid
    pid="$(cat "$file")"
    kill "$pid" 2>/dev/null || true
    for _ in $(seq 1 40); do
      kill -0 "$pid" 2>/dev/null || break
      sleep 0.1
    done
    kill -9 "$pid" 2>/dev/null || true
    rm -f "$file"
  fi
}

wait_port_closed() {
  local port="$1"
  for _ in $(seq 1 50); do
    if ! (exec 3<>"/dev/tcp/127.0.0.1/$port") 2>/dev/null; then return 0; fi
    exec 3>&- || true
    sleep 0.1
  done
}

start_bg() {
  local name="$1"; shift
  stop_pid "$name"
  nohup "$@" > "$RUN/$name.log" 2>&1 &
  echo $! > "$RUN/$name.pid"
}

wait_port() {
  local port="$1"
  for _ in $(seq 1 60); do
    if (exec 3<>"/dev/tcp/127.0.0.1/$port") 2>/dev/null; then exec 3>&-; return 0; fi
    sleep 0.5
  done
  echo "port $port did not open" >&2
  return 1
}

start_tigerbeetle() {
  local tb; tb="$(find_bin tigerbeetle)"
  [ -n "$tb" ] || { echo "tigerbeetle binary not found (place it in .tools/)" >&2; exit 1; }
  if [ "${RESET_LEDGER:-0}" = "1" ] || [ ! -f "$ROOT/data/0_0.tigerbeetle" ]; then
    stop_pid tigerbeetle
    wait_port_closed 3000
    rm -f "$ROOT/data/0_0.tigerbeetle"
    "$tb" format --cluster=0 --replica=0 --replica-count=1 --development "$ROOT/data/0_0.tigerbeetle" >/dev/null
  fi
  if ! (exec 3<>"/dev/tcp/127.0.0.1/3000") 2>/dev/null; then
    start_bg tigerbeetle "$tb" start --addresses=3000 --development "$ROOT/data/0_0.tigerbeetle"
    wait_port 3000
  else
    exec 3>&- || true
  fi
  # The replica listens only after recovery; confirm the process stayed up.
  sleep 0.4
  if [ -f "$RUN/tigerbeetle.pid" ] && ! kill -0 "$(cat "$RUN/tigerbeetle.pid")" 2>/dev/null; then
    echo "tigerbeetle exited during startup" >&2
    tail -20 "$RUN/tigerbeetle.log" >&2 || true
    return 1
  fi
}

case "$ACTION" in
  stop)
    stop_pid tigerbeetle; stop_pid moto; stop_pid azurite; stop_pid fakegcs; stop_pid pubsub
    echo "stopped $TARGET stack"
    exit 0
    ;;
esac

start_tigerbeetle
case "$TARGET" in
  aws)
    MOTO="$ROOT/.venv/bin/moto_server"
    [ -x "$MOTO" ] || MOTO="$(command -v moto_server)"
    start_bg moto "$MOTO" -H 127.0.0.1 -p 4566
    wait_port 4566
    ;;
  azure)
    AZURITE="$TOOLS/azurite/node_modules/.bin/azurite"
    [ -x "$AZURITE" ] || AZURITE="$(command -v azurite)"
    start_bg azurite "$AZURITE" --silent --location "$RUN/azurite" --blobHost 127.0.0.1 --queueHost 127.0.0.1 --skipApiVersionCheck
    wait_port 10000; wait_port 10001
    ;;
  gcp)
    GCS="$(find_bin fake-gcs-server)"
    start_bg fakegcs "$GCS" -scheme http -port 4443 -public-host localhost:4443 -backend memory
    wait_port 4443
    PUBSUB="$TOOLS/google-cloud-sdk/platform/pubsub-emulator/bin/cloud-pubsub-emulator"
    [ -x "$PUBSUB" ] || PUBSUB="$(command -v cloud-pubsub-emulator || true)"
    start_bg pubsub "$PUBSUB" --host=0.0.0.0 --port=8085
    wait_port 8085
    sleep 2
    ;;
  *) echo "unknown target $TARGET" >&2; exit 1 ;;
esac
echo "$TARGET emulators ready (TigerBeetle on :3000)"
