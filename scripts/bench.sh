#!/usr/bin/env bash
# Cold/warm latency benchmark for every model.
# Usage: scripts/bench.sh <label> <audio.wav> [port]
# Starts build/vk-server with VK_TRACE=1 and an empty DATA_DIR (true cold start: no cached device
# registrations), then calls each model twice: "cold" (first request) and "warm" (right after).
set -u
LABEL="${1:?label}"
WAV="${2:?audio file}"
PORT="${3:-18090}"
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
OUT="$ROOT/build"
DATA="$OUT/bench_data_$LABEL"
LOG="$OUT/bench_$LABEL.log"
RES="$OUT/bench_$LABEL.tsv"

rm -rf "$DATA"; mkdir -p "$DATA"
: > "$RES"

HOST=127.0.0.1 PORT=$PORT DATA_DIR="$DATA" VOICEKEY_FAST=1 VK_TRACE=1 "$OUT/vk-server" >"$LOG" 2>&1 &
SRV=$!
trap 'kill $SRV 2>/dev/null || true' EXIT

for _ in $(seq 1 200); do
  curl -s -o /dev/null "http://127.0.0.1:$PORT/health" && break
  sleep 0.01
done
sleep 2  # let startup prewarm finish, as in production

for m in wetype qwen doubao iflytek baidu sogou; do
  for run in cold warm; do
    out=$(curl -sS --max-time 40 -o "$OUT/.bench_body" -w "%{http_code}\t%{time_total}" \
      -X POST "http://127.0.0.1:$PORT/v1/audio/transcriptions" \
      -F "file=@$WAV" -F "model=$m")
    printf "%s\t%s\t%s\t%s\n" "$m" "$run" "$out" "$(cat "$OUT/.bench_body")" | tee -a "$RES"
  done
done
echo "trace log: $LOG"
