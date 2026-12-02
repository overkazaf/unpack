#!/usr/bin/env bash

set -u -o pipefail

SCRIPT_DIR=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)
DEVICE_ID=${FRIDA_DEVICE_ID:-CSX0218316004475}
PACKAGE=${FRIDA_PACKAGE:-com.swhysc.scyd}
FRIDA_BIN=${FRIDA_BIN:-frida}
ATTACH=0
SCRIPT=

usage() {
    cat <<EOF
Usage: $(basename "$0") [--attach] [-l SCRIPT]

With the Frida Python bindings installed, spawn $PACKAGE, load SCRIPT, and
install the signal guard before the app resumes. The guard controller also
gates later app child processes. Without the bindings, spawn falls back to the
Frida CLI.
--attach briefly stops existing $PACKAGE processes before injecting the
guard, then resumes them after protection is installed. If live injection
cannot establish protection, the controller force-stops and relaunches the
package suspended under Frida; the PID changes and in-memory app state resets.
It also gates later app child processes. Keep the command running while you use
the Frida session; press Ctrl-C to detach.

On arm64, seccomp returns EPERM for SIGKILL/SIGABRT sends from protected
processes, including raw SVC calls. Self-directed SIGTRAP syscalls are also
denied, and Frida's exception callback skips AArch64 BRK fallback instructions.
pidfd signal calls with fatal signals are denied because seccomp cannot resolve
the pidfd target. Exported abort() calls are suppressed.
Seccomp filters cannot be removed; restart each process to clear them.

Options:
  -a, --attach       Protect and attach to already-running app processes
  -h, --help         Show this help
  -l, --load FILE    Load a Frida JavaScript file

Examples:
  $0 --load /path/to/frida_hook.js
  adb -s "$DEVICE_ID" shell am start -n $PACKAGE/.ui.LauncherActivity
  $0 --attach --load /path/to/frida_hook.js
EOF
}

if ! PARSED=$(getopt \
    --options "ahl:" \
    --longoptions "attach,help,load:" \
    --name "$0" \
    -- "$@"); then
    usage >&2
    exit 2
fi

eval set -- "$PARSED"
while true; do
    case "$1" in
        -a|--attach)
            ATTACH=1
            shift
            ;;
        -h|--help)
            usage
            exit 0
            ;;
        -l|--load)
            SCRIPT=$2
            shift 2
            ;;
        --)
            shift
            break
            ;;
        *)
            printf 'Internal option parsing error: %s\n' "$1" >&2
            exit 2
            ;;
    esac
done

if (($# > 0)); then
    printf 'Unexpected positional argument: %s\n' "$1" >&2
    usage >&2
    exit 2
fi

if [[ -n "$SCRIPT" && ! -r "$SCRIPT" ]]; then
    printf 'Cannot read Frida script: %s\n' "$SCRIPT" >&2
    exit 2
fi

if ((ATTACH)) && [[ -z "$SCRIPT" ]]; then
    printf 'Attach protection requires a Frida script; pass -l SCRIPT.\n' >&2
    exit 2
fi

PYTHON_BIN=
if [[ -n "$SCRIPT" ]]; then
    PYTHON_BIN=${FRIDA_PYTHON_BIN:-}
    FRIDA_PATH=$(command -v "$FRIDA_BIN" 2>/dev/null || true)
    if [[ -z "$PYTHON_BIN" && -n "$FRIDA_PATH" ]]; then
        FRIDA_DIR=$(dirname -- "$FRIDA_PATH")
        if [[ -x "$FRIDA_DIR/python" ]]; then
            PYTHON_BIN=$FRIDA_DIR/python
        fi
    fi
    if [[ -z "$PYTHON_BIN" && -x "$SCRIPT_DIR/.venv/bin/python" ]]; then
        PYTHON_BIN=$SCRIPT_DIR/.venv/bin/python
    fi
    if [[ -z "$PYTHON_BIN" ]]; then
        PYTHON_BIN=python3
    fi
fi

PID=
if ((ATTACH)); then
    if ! "$PYTHON_BIN" -c 'import frida' >/dev/null 2>&1; then
        printf 'Attach protection requires the Frida Python module; set FRIDA_PYTHON_BIN to its interpreter.\n' >&2
        exit 1
    fi

    if ! APP_LIST=$("$PYTHON_BIN" - "$DEVICE_ID" <<'PY'
import frida
import sys

device = frida.get_device(sys.argv[1], timeout=10)
for app in device.enumerate_applications():
    if app.pid is not None:
        print(f"{app.pid}\t{app.name}\t{app.identifier}")
PY
    ); then
        printf 'Could not list applications on Frida device %s.\n' "$DEVICE_ID" >&2
        exit 1
    fi

    PID=$(awk -v package="$PACKAGE" '$3 == package { print $1; exit }' <<<"$APP_LIST")
    if [[ -z "$PID" ]]; then
        printf 'No running process for %s on device %s. Start the app first, then retry --attach.\n' \
            "$PACKAGE" "$DEVICE_ID" >&2
        exit 1
    fi

fi

if [[ -n "$SCRIPT" ]]; then
    if "$PYTHON_BIN" -c 'import frida' >/dev/null 2>&1; then
        GUARD_MODE=spawn
        if ((ATTACH)); then
            GUARD_MODE=attach
        fi
        GUARD_ARGS=(
            "$SCRIPT_DIR/frida_guard.py"
            --mode "$GUARD_MODE"
            --device "$DEVICE_ID"
            --package "$PACKAGE"
            --script "$SCRIPT"
            --adb "${ADB_BIN:-adb}"
        )
        if ((ATTACH)); then
            GUARD_ARGS+=(--pid "$PID")
            printf 'Attaching live to %s (PID %s) and guarding its current threads.\n' \
                "$PACKAGE" "$PID" >&2
        else
            printf 'Spawning %s suspended and guarding it before resume.\n' "$PACKAGE" >&2
        fi
        exec "$PYTHON_BIN" "${GUARD_ARGS[@]}"
    elif ((ATTACH)); then
        printf 'Python module frida is unavailable for %s. Set FRIDA_PYTHON_BIN to the interpreter used by Frida.\n' \
            "$PYTHON_BIN" >&2
        exit 1
    else
        printf 'Python module frida is unavailable for %s; falling back to the Frida CLI spawn path.\n' \
            "$PYTHON_BIN" >&2
    fi
fi

FRIDA_ARGS=(-D "$DEVICE_ID")
if [[ -n "$SCRIPT" ]]; then
    FRIDA_ARGS+=(-l "$SCRIPT")
fi

FRIDA_ARGS+=(-f "$PACKAGE")

"$FRIDA_BIN" "${FRIDA_ARGS[@]}"
status=$?

if ((status != 0)); then
    printf 'Frida exited with status %d. Check its output to distinguish a spawn error from a script error or target-process exit.\n' \
        "$status" >&2
fi

exit "$status"
