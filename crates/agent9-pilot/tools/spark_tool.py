#!/usr/bin/env python3
"""Small stdlib-only payload for agent9 sandboxed tools."""

import hashlib
import json
import os
import platform
import socket
import sys
import time


def info():
    mem = {}
    try:
        with open("/proc/meminfo", encoding="utf-8") as f:
            for line in f:
                parts = line.split()
                if parts and parts[0] in ("MemTotal:", "MemAvailable:"):
                    mem[parts[0][:-1]] = int(parts[1]) // 1024
    except OSError:
        pass
    print(json.dumps({
        "host": socket.gethostname(),
        "arch": platform.machine(),
        "kernel": platform.release(),
        "cpus": os.cpu_count(),
        "loadavg_1m": round(os.getloadavg()[0], 2),
        "mem_total_mib": mem.get("MemTotal"),
        "mem_available_mib": mem.get("MemAvailable"),
        "uid": os.getuid(),
    }, indent=2))


def work(secs_arg):
    secs = float(secs_arg)
    if not (0.1 <= secs <= 120.0):
        raise SystemExit("seconds must be between 0.1 and 120")
    start = time.monotonic()
    deadline = start + secs
    count = 0
    while time.monotonic() < deadline:
        hashlib.sha256(str(count).encode()).hexdigest()
        count += 1
    elapsed = time.monotonic() - start
    print(json.dumps({"requested_secs": secs, "elapsed_secs": round(elapsed, 3), "iterations": count}))


def env():
    print(json.dumps(dict(sorted(os.environ.items())), indent=2))


def main():
    mode = sys.argv[1] if len(sys.argv) > 1 else "info"
    if mode == "info":
        info()
    elif mode == "work":
        if len(sys.argv) < 3:
            raise SystemExit("work mode requires a seconds argument")
        work(sys.argv[2])
    elif mode == "env":
        env()
    else:
        raise SystemExit(f"unknown mode: {mode}")


if __name__ == "__main__":
    main()
