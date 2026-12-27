#!/usr/bin/env python3
"""Read-only Spark vLLM status and GPU probe tools for agent9-host."""

import json
import os
import subprocess
import sys
import urllib.request

VLLM_BASE = os.environ.get("SPARK_VLLM_URL", "http://127.0.0.1:8320")


def get_http(path, timeout=4.0):
    try:
        with urllib.request.urlopen(VLLM_BASE + path, timeout=timeout) as r:
            return r.status, r.read().decode("utf-8", errors="replace")
    except Exception as e:
        return None, f"{type(e).__name__}: {e}"


def gpu_smi():
    cmd = [
        "nvidia-smi",
        "--query-gpu=name,utilization.gpu,memory.used,memory.total,temperature.gpu",
        "--format=csv,noheader",
    ]
    try:
        out = subprocess.run(cmd, capture_output=True, text=True, timeout=15)
        rows = [line.strip() for line in out.stdout.splitlines() if line.strip()]
        return rows if out.returncode == 0 else [f"nvidia-smi rc={out.returncode}: {out.stderr.strip()[:200]}"]
    except Exception as e:
        return [f"{type(e).__name__}: {e}"]


def vllm_status():
    h_code, _ = get_http("/health")
    m_code, m_body = get_http("/v1/models")
    models = []
    if m_code == 200:
        try:
            models = [m.get("id") for m in json.loads(m_body).get("data", [])]
        except Exception:
            pass
    metrics = {}
    c_code, c_body = get_http("/metrics")
    if c_code == 200:
        wanted = ("num_requests_running", "num_requests_waiting", "gpu_cache_usage_perc")
        for line in c_body.splitlines():
            if line.startswith("#") or not line.strip():
                continue
            key = line.split()[0].split("{")[0]
            short = key.split(":")[-1]
            if short in wanted and short not in metrics:
                try:
                    metrics[short] = float(line.rsplit(" ", 1)[1])
                except Exception:
                    pass
    print(json.dumps({
        "vllm_health_code": h_code,
        "vllm_healthy": h_code == 200,
        "models": models,
        "metrics": metrics,
        "gpu": gpu_smi(),
    }, indent=2))


def gpu_probe():
    nodes = [n for n in ("/dev/nvidia0", "/dev/nvidiactl", "/dev/nvidia-uvm") if os.path.exists(n)]
    report = {"hostname": os.uname().nodename, "device_nodes_visible": nodes, "gpu_smi": gpu_smi()}
    try:
        import torch
        report["torch_version"] = torch.__version__
        report["cuda_available"] = bool(torch.cuda.is_available())
        if torch.cuda.is_available():
            report["device_count"] = torch.cuda.device_count()
            report["device_name"] = torch.cuda.get_device_name(0)
            a = torch.ones((512, 512), dtype=torch.float32, device="cuda")
            b = a @ a
            torch.cuda.synchronize()
            report["matmul_ok"] = float(b[0, 0].item()) == 512.0
    except ModuleNotFoundError:
        report["torch"] = "not installed in host python; nvidia-smi driver query above proves GPU device access"
    except Exception as e:
        report["torch_error"] = f"{type(e).__name__}: {e}"
    print(json.dumps(report, indent=2))


def main():
    mode = sys.argv[1] if len(sys.argv) > 1 else "vllm_status"
    if mode == "vllm_status":
        vllm_status()
    elif mode == "gpu_probe":
        gpu_probe()
    else:
        raise SystemExit(f"unknown mode: {mode}")


if __name__ == "__main__":
    main()
