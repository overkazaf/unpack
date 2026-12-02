#!/usr/bin/env bash

set -Eeuo pipefail

SCRIPT_DIR=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)
PROJECT_VENV_BIN="$SCRIPT_DIR/.venv/bin"
if [[ -x "$PROJECT_VENV_BIN/frida" ]]; then
  PATH="$PROJECT_VENV_BIN:$PATH"
  export PATH
fi
DEVICE_ID=${FRIDA_DEVICE_ID:-CSX0218316004475}
PACKAGE=${FRIDA_PACKAGE:-com.swhysc.scyd}
FRIDA_BIN=${FRIDA_BIN:-frida}
ADB_BIN=${ADB_BIN:-adb}
SCRIPT_BIN=${FRIDA_TRACE_SCRIPT_BIN:-script}
HOOK_FILE="$SCRIPT_DIR/src/unpack/engines/frida_hook.js"
OUT_DIR=${FRIDA_TRACE_DIR:-"$HOME/.tmp"}
POST_EXIT_SECONDS=${FRIDA_TRACE_POST_EXIT_SECONDS:-5}
MODE=spawn
TARGET_PID=
FRIDA_COMMAND=()
LOGCAT_PID=
CRASH_LOGCAT_PID=

usage() {
  cat <<EOF
Spawn $PACKAGE or attach to a running PID while capturing kernel task creation
and signal events in an isolated tracefs instance. A /proc task snapshot records
pre-existing threads, so attach runs can distinguish them from later creations.
Logs are written to $OUT_DIR.

Usage:
  $(basename "$0") [--spawn] [--script FILE]
  $(basename "$0") --attach PID [--script FILE]
  $(basename "$0") [capture options] -- COMMAND [ARG ...]

The command form captures an existing wrapper (such as ./frida.sh). When
stdin is a terminal, util-linux script preserves the interactive Frida TTY.

Environment:
  FRIDA_DEVICE_ID   adb/Frida device id (default: $DEVICE_ID)
  FRIDA_PACKAGE     package to spawn (default: $PACKAGE)
  FRIDA_BIN         Frida CLI executable (default: $FRIDA_BIN)
  ADB_BIN           adb executable (default: $ADB_BIN)
  FRIDA_TRACE_DIR   output directory (default: $OUT_DIR)
  FRIDA_TRACE_INSTANCE isolated tracefs instance (default: frida_sigkill)
  FRIDA_TRACE_POST_EXIT_SECONDS trace tail after Frida exits (default: 5)
  FRIDA_TRACE_SCRIPT_BIN PTY helper executable (default: $SCRIPT_BIN)
EOF
}

while (($#)); do
  case "$1" in
    --spawn)
      MODE=spawn
      TARGET_PID=
      shift
      ;;
    --attach)
      (($# >= 2)) || { usage >&2; exit 2; }
      MODE=attach
      TARGET_PID=$2
      [[ "$TARGET_PID" =~ ^[0-9]+$ ]] || {
        printf 'Invalid target PID: %s\n' "$TARGET_PID" >&2
        exit 2
      }
      shift 2
      ;;
    --script)
      (($# >= 2)) || { usage >&2; exit 2; }
      HOOK_FILE=$2
      shift 2
      ;;
    --)
      shift
      (($#)) || { printf 'Expected a command after --.\n' >&2; usage >&2; exit 2; }
      FRIDA_COMMAND=("$@")
      break
      ;;
    -h|--help)
      usage
      exit 0
      ;;
    *)
      printf 'Unknown option: %s\n' "$1" >&2
      usage >&2
      exit 2
      ;;
  esac
done

if [[ ! "$POST_EXIT_SECONDS" =~ ^[0-9]+$ ]]; then
  printf 'FRIDA_TRACE_POST_EXIT_SECONDS must be a non-negative integer.\n' >&2
  exit 2
fi

if ((${#FRIDA_COMMAND[@]} == 0)); then
  [[ -r "$HOOK_FILE" ]] || { printf 'Cannot read Frida script: %s\n' "$HOOK_FILE" >&2; exit 2; }
fi
command -v "$ADB_BIN" >/dev/null || { printf 'adb is required: %s\n' "$ADB_BIN" >&2; exit 2; }
if ((${#FRIDA_COMMAND[@]} == 0)); then
  command -v "$FRIDA_BIN" >/dev/null || { printf 'Frida CLI not found: %s\n' "$FRIDA_BIN" >&2; exit 2; }
fi
command -v findmnt >/dev/null || { printf 'findmnt is required to verify the log filesystem.\n' >&2; exit 2; }
command -v python3 >/dev/null || { printf 'python3 is required for TID correlation.\n' >&2; exit 2; }
if [[ -t 0 ]]; then
  command -v "$SCRIPT_BIN" >/dev/null || {
    printf 'A terminal is attached, but the PTY helper was not found: %s\n' "$SCRIPT_BIN" >&2
    exit 2
  }
fi
[[ -r "$SCRIPT_DIR/frida_trace_report.py" ]] || { printf 'Trace reporter is missing.\n' >&2; exit 2; }
[[ -r "$SCRIPT_DIR/frida_trace_tee.py" ]] || { printf 'Timestamped Frida output helper is missing.\n' >&2; exit 2; }

adb_root() {
  "$ADB_BIN" -s "$DEVICE_ID" shell "su -c '$1'"
}

mkdir -p -- "$OUT_DIR"
OUT_FS=$(findmnt -T "$OUT_DIR" -n -o FSTYPE)
if [[ "$OUT_FS" == tmpfs ]]; then
  printf 'Refusing to write capture logs to tmpfs: %s\n' "$OUT_DIR" >&2
  exit 2
fi

TRACE_FS=$(adb_root \
  'if test -d /sys/kernel/tracing/instances; then echo /sys/kernel/tracing; elif test -d /sys/kernel/debug/tracing/instances; then echo /sys/kernel/debug/tracing; else exit 1; fi' \
  | tr -d '\r')
[[ -n "$TRACE_FS" ]] || { printf 'No tracefs instances available on %s.\n' "$DEVICE_ID" >&2; exit 1; }

DEVICE_ABI=$("$ADB_BIN" -s "$DEVICE_ID" shell getprop ro.product.cpu.abi | tr -d '\r')
case "$DEVICE_ABI" in
  arm64-v8a|aarch64) SYSCALL_IDS=(93 94 129 130 131 134 138 220 240 277 424) ;;
  armeabi-v7a|armeabi|arm) SYSCALL_IDS=(1 248 37 178 238 268 363 424) ;;
  x86_64) SYSCALL_IDS=(60 231 62 129 200 234 297 424) ;;
  x86) SYSCALL_IDS=(1 252 37 129 238 270 335 424) ;;
  *) SYSCALL_IDS=() ;;
esac
SYSCALL_FILTER=
for syscall_id in "${SYSCALL_IDS[@]}"; do
  [[ -z "$SYSCALL_FILTER" ]] || SYSCALL_FILTER+=" || "
  SYSCALL_FILTER+="id == $syscall_id"
done

RUN_TAG=$(date +%Y%m%dT%H%M%S)
FRIDA_LOG="$OUT_DIR/scyd-frida-$RUN_TAG.log"
KERNEL_LOG="$OUT_DIR/scyd-kernel-$RUN_TAG.log"
TASKS_LOG="$OUT_DIR/scyd-task-snapshot-$RUN_TAG.log"
LOGCAT_LOG="$OUT_DIR/scyd-logcat-events-$RUN_TAG.log"
CRASH_LOG="$OUT_DIR/scyd-logcat-crash-$RUN_TAG.log"
META_LOG="$OUT_DIR/scyd-frida-capture-$RUN_TAG.txt"
INSTANCE_NAME=${FRIDA_TRACE_INSTANCE:-frida_sigkill}
[[ "$INSTANCE_NAME" =~ ^[A-Za-z0-9_]+$ ]] || { printf 'Invalid FRIDA_TRACE_INSTANCE: %s\n' "$INSTANCE_NAME" >&2; exit 2; }
INSTANCE_PATH="$TRACE_FS/instances/$INSTANCE_NAME"
# Some vendor kernels keep tracefs instances busy after their files are closed.
# Reuse the named instance and leave it disabled after capture instead of
# creating a new instance for every run or altering global tracefs state.
TRACE_ACTIVE=0

cleanup_trace() {
  ((TRACE_ACTIVE)) || return 0
  TRACE_ACTIVE=0
  adb_root \
    "if test -d $INSTANCE_PATH; then echo capture_end > $INSTANCE_PATH/trace_marker; echo 0 > $INSTANCE_PATH/tracing_on; echo 0 > $INSTANCE_PATH/events/enable; cat $INSTANCE_PATH/trace; fi" \
    >"$KERNEL_LOG" 2>>"$OUT_DIR/scyd-trace-cleanup-$RUN_TAG.log" || true
}

cleanup_logcat() {
  if [[ -n "$LOGCAT_PID" ]]; then
    kill "$LOGCAT_PID" 2>/dev/null || true
    wait "$LOGCAT_PID" 2>/dev/null || true
    LOGCAT_PID=
  fi
  if [[ -n "$CRASH_LOGCAT_PID" ]]; then
    kill "$CRASH_LOGCAT_PID" 2>/dev/null || true
    wait "$CRASH_LOGCAT_PID" 2>/dev/null || true
    CRASH_LOGCAT_PID=
  fi
}

cleanup_capture() {
  cleanup_trace
  cleanup_logcat
}

trap cleanup_capture EXIT
trap 'exit 130' INT
trap 'exit 143' TERM

if ! adb_root "test -d $INSTANCE_PATH"; then
  adb_root "mkdir $INSTANCE_PATH"
fi
TRACE_ACTIVE=1
TRACE_SETUP="set -e; echo 0 > $INSTANCE_PATH/tracing_on; echo 0 > $INSTANCE_PATH/events/enable; echo 0 > $INSTANCE_PATH/events/signal/signal_generate/filter; echo 0 > $INSTANCE_PATH/events/signal/signal_deliver/filter; echo > $INSTANCE_PATH/trace; echo mono > $INSTANCE_PATH/trace_clock; echo \"sig == 4 || sig == 5 || sig == 6 || sig == 7 || sig == 8 || sig == 9 || sig == 11 || sig == 15 || sig == 31\" > $INSTANCE_PATH/events/signal/signal_generate/filter; echo 1 > $INSTANCE_PATH/events/signal/signal_generate/enable; echo \"sig == 4 || sig == 5 || sig == 6 || sig == 7 || sig == 8 || sig == 9 || sig == 11 || sig == 15 || sig == 31\" > $INSTANCE_PATH/events/signal/signal_deliver/filter; echo 1 > $INSTANCE_PATH/events/signal/signal_deliver/enable; echo 1 > $INSTANCE_PATH/events/task/task_newtask/enable; echo 1 > $INSTANCE_PATH/events/sched/sched_process_exit/enable"
TRACE_SETUP+="; if test -e $INSTANCE_PATH/options/nsecs; then echo 1 > $INSTANCE_PATH/options/nsecs; fi"
if [[ -n "$SYSCALL_FILTER" ]]; then
  TRACE_SETUP+="; echo 0 > $INSTANCE_PATH/events/raw_syscalls/sys_enter/filter; echo \"$SYSCALL_FILTER\" > $INSTANCE_PATH/events/raw_syscalls/sys_enter/filter; echo 1 > $INSTANCE_PATH/events/raw_syscalls/sys_enter/enable"
  if adb_root "test -e $INSTANCE_PATH/events/raw_syscalls/sys_exit/enable"; then
    TRACE_SETUP+="; echo 0 > $INSTANCE_PATH/events/raw_syscalls/sys_exit/filter; echo \"$SYSCALL_FILTER\" > $INSTANCE_PATH/events/raw_syscalls/sys_exit/filter; echo 1 > $INSTANCE_PATH/events/raw_syscalls/sys_exit/enable"
  fi
fi
TRACE_SETUP+="; echo 1 > $INSTANCE_PATH/tracing_on"
adb_root "$TRACE_SETUP"
TRACE_CLOCK_STATE=$(adb_root "cat $INSTANCE_PATH/trace_clock" | tr -d "\r")
if [[ "$TRACE_CLOCK_STATE" != *"[mono]"* ]]; then
  printf "Failed to select mono trace clock for %s: %s\n" "$INSTANCE_PATH" "$TRACE_CLOCK_STATE" >&2
  exit 1
fi
adb_root "echo capture_start=$MODE > $INSTANCE_PATH/trace_marker"

# Keep a kernel-side baseline independent of the Frida script. In spawn mode
# this maps pre-existing creator TIDs (for example, Zygote threads) to TGIDs.
# In attach mode it records every target TID that existed before instrumentation.
# Tasks can exit between glob expansion and cat; keep the partial snapshot and
# continue the runtime capture instead of aborting under `set -e`.
adb_root 'cat /proc/[0-9]*/task/[0-9]*/status 2>/dev/null || true' >"$TASKS_LOG"

if ((${#FRIDA_COMMAND[@]})); then
  FRIDA_VERSION='external command (version not queried)'
else
  FRIDA_VERSION=$("$FRIDA_BIN" --version 2>/dev/null || printf 'unavailable')
fi
DEVICE_KERNEL=$(adb_root 'uname -r' | tr -d '\r')
{
  printf 'device=%s\nmode=%s\npackage=%s\nabi=%s\n' "$DEVICE_ID" "$MODE" "$PACKAGE" "$DEVICE_ABI"
  printf 'device_kernel=%s\nfrida_host_version=%s\ntrace_clock=%s\n' "$DEVICE_KERNEL" "$FRIDA_VERSION" "$TRACE_CLOCK_STATE"
  printf 'trace_instance=%s\n' "$INSTANCE_PATH"
  printf 'command='
  if ((${#FRIDA_COMMAND[@]})); then
    printf '%q ' "${FRIDA_COMMAND[@]}"
  else
    printf '%q ' "$FRIDA_BIN" -D "$DEVICE_ID" -l "$HOOK_FILE"
    if [[ "$MODE" == attach ]]; then printf '%q ' -p "$TARGET_PID"; else printf '%q ' -f "$PACKAGE"; fi
  fi
  printf '\n'
} >"$META_LOG"

printf 'Capturing Frida output: %s\nKernel trace: %s\nTask snapshot: %s\nLogcat events: %s\nLogcat crash buffer: %s\nMetadata: %s\n' \
  "$FRIDA_LOG" "$KERNEL_LOG" "$TASKS_LOG" "$LOGCAT_LOG" "$CRASH_LOG" "$META_LOG"
printf 'Using isolated tracefs instance: %s (trace_clock=%s)\n' "$INSTANCE_PATH" "$TRACE_CLOCK_STATE"
printf 'Capture mode: %s' "$MODE"
if [[ "$MODE" == attach ]]; then
  printf ' (target PID %s)\n' "$TARGET_PID"
else
  printf ' (%s)\n' "$PACKAGE"
fi
if [[ -n "$SYSCALL_FILTER" ]]; then
  printf 'Tracing signal syscalls and returns for device ABI: %s\n' "$DEVICE_ABI"
else
  printf 'Raw syscall tracing skipped for unsupported device ABI: %s\n' "$DEVICE_ABI"
fi

write_clock_marker() {
  local marker=$1
  local before_ns after_ns
  before_ns=$(python3 -c 'import time; print(time.monotonic_ns())')
  adb_root "echo host_sync_$marker > $INSTANCE_PATH/trace_marker"
  after_ns=$(python3 -c 'import time; print(time.monotonic_ns())')
  {
    printf 'host_sync_%s_before_ns=%s\n' "$marker" "$before_ns"
    printf 'host_sync_%s_after_ns=%s\n' "$marker" "$after_ns"
  } >>"$META_LOG"
}

"$ADB_BIN" -s "$DEVICE_ID" logcat -b events -v monotonic -s \
  am_proc_start:I am_proc_died:I am_crash:I am_kill:I \
  >"$LOGCAT_LOG" 2>&1 &
LOGCAT_PID=$!
"$ADB_BIN" -s "$DEVICE_ID" logcat -b crash -v monotonic \
  >"$CRASH_LOG" 2>&1 &
CRASH_LOGCAT_PID=$!
sleep 0.2
if ! kill -0 "$LOGCAT_PID" 2>/dev/null; then
  wait "$LOGCAT_PID" 2>/dev/null || true
  LOGCAT_PID=
  printf 'Warning: Android event logcat did not stay running; kernel capture continues.\n' >&2
fi
if ! kill -0 "$CRASH_LOGCAT_PID" 2>/dev/null; then
  wait "$CRASH_LOGCAT_PID" 2>/dev/null || true
  CRASH_LOGCAT_PID=
  printf 'Warning: Android crash-buffer logcat did not stay running; kernel capture continues.\n' >&2
fi
write_clock_marker start

set +e
if ((${#FRIDA_COMMAND[@]})); then
  RUN_ARGS=("${FRIDA_COMMAND[@]}")
else
  FRIDA_ARGS=("$FRIDA_BIN" -D "$DEVICE_ID" -l "$HOOK_FILE")
  if [[ "$MODE" == attach ]]; then
    FRIDA_ARGS+=(-p "$TARGET_PID")
  else
    FRIDA_ARGS+=(-f "$PACKAGE")
  fi
  RUN_ARGS=("${FRIDA_ARGS[@]}")
fi
export FRIDA_DEVICE_ID="$DEVICE_ID" FRIDA_PACKAGE="$PACKAGE"
if [[ -t 0 ]]; then
  printf -v RUN_COMMAND '%q ' "${RUN_ARGS[@]}"
  "$SCRIPT_BIN" -qefc "$RUN_COMMAND" /dev/null 2>&1 | python3 "$SCRIPT_DIR/frida_trace_tee.py" "$FRIDA_LOG"
  PIPE_STATUS=("${PIPESTATUS[@]}")
else
  "${RUN_ARGS[@]}" 2>&1 | python3 "$SCRIPT_DIR/frida_trace_tee.py" "$FRIDA_LOG"
  PIPE_STATUS=("${PIPESTATUS[@]}")
fi
set -e
FRIDA_STATUS=${PIPE_STATUS[0]:-1}
if ((POST_EXIT_SECONDS > 0)); then
  printf "Keeping the mono trace active for %ss after Frida exits.\n" "$POST_EXIT_SECONDS"
  sleep "$POST_EXIT_SECONDS"
fi
write_clock_marker end
cleanup_trace
cleanup_logcat

REPORT_ARGS=(
  "$SCRIPT_DIR/frida_trace_report.py"
  "$FRIDA_LOG"
  "$KERNEL_LOG"
  "$DEVICE_ABI"
  --mode "$MODE"
  --tasks "$TASKS_LOG"
  --package "$PACKAGE"
  --logcat "$LOGCAT_LOG"
  --metadata "$META_LOG"
)
if [[ "$MODE" == attach ]]; then
  REPORT_ARGS+=(--target-pid "$TARGET_PID")
fi
python3 "${REPORT_ARGS[@]}"
if ((FRIDA_STATUS != 0)); then
  printf 'Frida CLI exited with status %d after capture; see the report above.\n' "$FRIDA_STATUS" >&2
fi
exit "$FRIDA_STATUS"
