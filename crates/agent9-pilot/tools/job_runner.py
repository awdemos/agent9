#!/usr/bin/env python3
"""Bounded file write and Python execution inside the agent9 sandbox workdir.

Runs under agent9-sandbox Landlock confinement: filesystem writes and reads
outside the policy root are blocked by the kernel. Callers cannot pass shell
metacharacters or paths because names are validated and no shell is spawned.
"""

import base64
import binascii
import json
from pathlib import Path
import re
import sys
import traceback

NAME_RE = re.compile(r"^[A-Za-z0-9_]{1,64}\.py$")
MAX_SOURCE_BYTES = 65536


def check_name(raw):
    if not NAME_RE.match(raw):
        raise SystemExit("filename must match ^[A-Za-z0-9_]{1,64}\\.py$")
    return Path.cwd() / raw


def write_job(name_arg, b64_arg):
    dest = check_name(name_arg)
    try:
        data = base64.b64decode(b64_arg.encode("ascii"), validate=True)
    except (binascii.Error, UnicodeEncodeError) as e:
        raise SystemExit(f"invalid base64: {e}")
    if not data or len(data) > MAX_SOURCE_BYTES:
        raise SystemExit(f"source size must be 1..{MAX_SOURCE_BYTES} bytes")
    tmp = dest.with_suffix(".py.tmp")
    tmp.write_bytes(data)
    tmp.chmod(0o644)
    tmp.replace(dest)
    print(json.dumps({"wrote": dest.name, "bytes": len(data)}))


def run_job(name_arg, params_arg):
    src = check_name(name_arg)
    if not src.is_file():
        raise SystemExit(f"script not found in workdir: {src.name}")
    params = json.loads(params_arg) if params_arg.strip() else {}
    if not isinstance(params, dict):
        raise SystemExit("params argument must be a JSON object")
    namespace = {
        "__name__": "__main__",
        "__file__": src.name,
        "PARAMS": params,
    }
    code = compile(src.read_bytes(), src.name, "exec")
    try:
        exec(code, namespace, namespace)
    except SystemExit as e:
        if e.code is None:
            sys.exit(0)
        sys.exit(e.code)
    except Exception:
        traceback.print_exc()
        sys.exit(1)


def main():
    if len(sys.argv) < 3:
        raise SystemExit("usage: job_runner.py <write|run> <args...>")
    mode = sys.argv[1]
    if mode == "write":
        if len(sys.argv) != 4:
            raise SystemExit("write requires <name.py> <base64>")
        write_job(sys.argv[2], sys.argv[3])
    elif mode == "run":
        if len(sys.argv) != 4:
            raise SystemExit("run requires <name.py> <params_json>")
        run_job(sys.argv[2], sys.argv[3])
    else:
        raise SystemExit(f"unknown mode: {mode}")


if __name__ == "__main__":
    main()
