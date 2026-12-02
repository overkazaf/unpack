#!/usr/bin/env python3
"""Forward Frida output while recording host monotonic timestamps per line."""

from __future__ import annotations

import sys
import time
from pathlib import Path


def main() -> int:
    if len(sys.argv) != 2:
        print(f"usage: {Path(sys.argv[0]).name} OUTPUT_LOG", file=sys.stderr)
        return 2

    output_path = Path(sys.argv[1])
    with output_path.open("w", encoding="utf-8", errors="replace") as output:
        for raw_line in sys.stdin.buffer:
            host_mono_ns = time.monotonic_ns()
            output.write(f"[host_mono_ns={host_mono_ns}] ")
            output.write(raw_line.decode("utf-8", errors="replace"))
            output.flush()
            sys.stdout.buffer.write(raw_line)
            sys.stdout.buffer.flush()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
