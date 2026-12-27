#!/usr/bin/env python3
"""Render the agent9 ASCII terminal demo from recorded real outputs.

Outputs optimized for web delivery:
- agent9_demo.mp4 (1280x720, 30 fps, H.264 +faststart)
- agent9_demo.webm (VP9, optional via --only)
- agent9_demo_preview.gif (960x540, 12 fps, 15s loop, 32-color flat palette)
- agent9_demo_poster.jpg

All scene pixels come from flat colors over a static background with no random
grain, barrel warp, or per-frame global tonemapping, so unchanged regions are
bit-identical across frames and inter-frame compression stays tiny.

Usage:
  python3 scripts/make_demo_video.py
  python3 scripts/make_demo_video.py --preview 3.2,11.0,19.0,29.0,34.5
  python3 scripts/make_demo_video.py --only mp4,gif,webm,poster
  python3 scripts/make_demo_video.py --record
  python3 scripts/make_demo_video.py --record-mcp-config /path/to/bridge.json
"""

import argparse
import json
from pathlib import Path
import re
import shutil
import subprocess
import tempfile

import numpy as np
from PIL import Image, ImageDraw, ImageFont

ROOT = Path(__file__).resolve().parents[1]
CAPTURE_PATH = ROOT / "docs" / "assets" / "demo_capture.json"

BG = (15, 11, 5)
BG_ALT = (19, 14, 7)
CHROME_BG = (21, 16, 8)
CHROME_BORDER = (58, 41, 15)
AMBER = (255, 178, 32)
HOT = (255, 216, 110)
CREAM = (255, 236, 190)
DIM = (160, 112, 30)
FAINT = (96, 68, 22)
GREEN = (104, 232, 132)
RED = (255, 98, 82)
CYAN = (104, 214, 248)

COLS = 97
ROWS = 22

VIDEO_FPS = 30
GIF_FPS = 12
GIF_COLORS = 32


def find_font(patterns, size):
    candidates = [
        "/usr/share/fonts/adwaita-mono-fonts/AdwaitaMono-Regular.ttf",
        "/usr/share/fonts/adwaita-mono-fonts/AdwaitaMono-Bold.ttf",
        "/home/a/.local/share/fonts/EnvyCodeRNerdFontMono-Regular.ttf",
        "/home/a/.local/share/fonts/EnvyCodeRNerdFontMono-Bold.ttf",
        "/usr/share/fonts/liberation-mono-fonts/LiberationMono-Regular.ttf",
    ]
    fc_match = shutil.which("fc-match")
    if fc_match:
        for pat in patterns:
            try:
                out = subprocess.run(
                    [fc_match, "-f", "%{file}", pat],
                    capture_output=True, text=True, timeout=5, check=True,
                ).stdout.strip()
                if out and Path(out).exists():
                    candidates.insert(0, out)
                    break
            except Exception:
                pass
    for path in candidates:
        if Path(path).exists():
            return ImageFont.truetype(path, size)
    raise RuntimeError("no monospace font found; pass --font and --bold-font")


class Geometry:
    def __init__(self, w, h, font_size, cw, line_h, win, title_h, pad_x, pad_y,
                 font_path, bold_path):
        self.w, self.h = w, h
        self.cw, self.line_h = cw, line_h
        self.win = win
        self.title_h = title_h
        self.pad_x = pad_x
        self.ox = win[0] + pad_x
        self.oy = win[1] + title_h + pad_y
        self.font = ImageFont.truetype(font_path, font_size)
        self.bold = ImageFont.truetype(bold_path, font_size)
        self.title_font = ImageFont.truetype(bold_path, int(font_size * 3.0))
        self.sub_font = ImageFont.truetype(font_path, int(font_size * 1.2))
        self.small_font = ImageFont.truetype(font_path, int(font_size * 0.9))

    def cell_xy(self, row, col):
        return self.ox + col * self.cw, self.oy + row * self.line_h


def video_geometry(font_path, bold_path):
    f = ImageFont.truetype(font_path, 20)
    cw = max(1, round(f.getlength("M")))
    return Geometry(1280, 720, 20, cw, 27, (24, 18, 1232, 684), 38, 32, 22,
                    font_path, bold_path)


def gif_geometry(font_path, bold_path):
    f = ImageFont.truetype(font_path, 15)
    cw = max(1, round(f.getlength("M")))
    return Geometry(960, 540, 15, cw, 20, (16, 12, 944, 516), 28, 24, 14,
                    font_path, bold_path)


def parse_demo(stdout):
    results = [l for l in stdout.splitlines() if l.startswith("child ")]
    header = next((l for l in stdout.splitlines() if "event log" in l),
                  "--- event log ---")
    events = []
    for line in stdout.splitlines():
        m = re.match(r"^\s*(\d+)\s+(\w+)\s*\{(.*)\}\s*$", line)
        if m:
            events.append((int(m.group(1)), m.group(2), m.group(3)))
    final = next((l for l in stdout.splitlines() if "event chain" in l),
                 "event chain: valid")
    if len(results) != 4 or len(events) != 19 or not final:
        raise ValueError("unexpected agent9d output format")
    return results, header, events, final


def field(body, key):
    m = re.search(rf"{re.escape(key)}:\s*([^,}}]+(?:\([^)]*\))?)", body)
    if not m:
        return "?"
    raw = m.group(1).strip()
    inner = re.search(r"\((\d+)\)$", raw)
    return inner.group(1) if inner else raw


def event_summary(kind, body):
    if kind == "ProviderRegistered":
        return f"cap {field(body, 'capability')} on target {field(body, 'target')}"
    if kind == "GrantIssued":
        return f"grant {field(body, 'grant')} to principal {field(body, 'principal')}"
    if kind == "CapabilityIssued":
        return f"token on target {field(body, 'target')} (task {field(body, 'task')})"
    if kind == "GrantDelegated":
        return f"grant {field(body, 'grant')} from parent {field(body, 'parent')}"
    if kind == "NamespaceConstructed":
        return f"task {field(body, 'task')} namespace built"
    if kind == "NamespaceDerived":
        return f"task {field(body, 'task')} derived from task {field(body, 'parent_task')}"
    if kind == "CapabilityRequested":
        digest = field(body, "request_digest").strip('"')[:8]
        return f"task {field(body, 'task')} invokes cap {field(body, 'capability')} · digest {digest}"
    if kind == "InvocationAuthorized":
        return f"inv {field(body, 'invocation')} authorized"
    if kind == "InvocationStarted":
        return f"inv {field(body, 'invocation')} running"
    if kind == "InvocationSucceeded":
        return f"inv {field(body, 'invocation')} succeeded"
    if kind == "InvocationDenied":
        reason = field(body, "reason").strip('"')
        return f"inv {field(body, 'invocation')} DENIED: {reason}"
    if kind == "GrantRevoked":
        return f"grant {field(body, 'grant')} revoked (cascades)"
    return kind


def event_color(kind):
    if kind == "InvocationDenied":
        return RED
    if kind in ("InvocationAuthorized", "InvocationSucceeded"):
        return GREEN
    if kind in ("GrantDelegated", "NamespaceDerived"):
        return CYAN
    if kind == "GrantRevoked":
        return HOT
    return AMBER


class Screen:
    def __init__(self, geo, scene_label=""):
        self.geo = geo
        self.img = Image.new("RGB", (geo.w, geo.h), BG)
        self.draw = ImageDraw.Draw(self.img)
        x0, y0, x1, y1 = geo.win
        self.draw.rounded_rectangle(
            (x0, y0, x1, y1), radius=10, fill=BG,
            outline=CHROME_BORDER, width=2,
        )
        self.draw.rectangle((x0 + 2, y0 + 2, x1 - 2, y0 + geo.title_h), fill=CHROME_BG)
        r = max(3, geo.cw // 3 + 1)
        cy = y0 + geo.title_h // 2
        for i, c in enumerate((DIM, FAINT, FAINT)):
            cx = x0 + 20 + i * (r * 2 + 6)
            self.draw.ellipse((cx - r, cy - r, cx + r, cy + r), fill=c)
        title = "agent9  ·  capability broker"
        tx = x0 + 20 + 3 * (r * 2 + 6) + 6
        self.draw.text((tx, y0 + (geo.title_h - geo.font.size) // 2 - 2),
                       title, font=self.bold_font(), fill=AMBER)
        if scene_label:
            tw = self.draw.textlength(scene_label, font=geo.font)
            self.draw.text((x1 - geo.pad_x - tw, y0 + (geo.title_h - geo.font.size) // 2 - 2),
                           scene_label, font=geo.font, fill=DIM)
        self.grid = {}

    def bold_font(self):
        return self.geo.bold

    def put(self, row, col, text, color=AMBER, bold=False):
        if row < 0 or row >= ROWS:
            return
        for i, ch in enumerate(text):
            cc = col + i
            if 0 <= cc < COLS:
                self.grid[(row, cc)] = (ch, color, bold)

    def put_center(self, row, text, color=AMBER, bold=False):
        self.put(row, max(0, (COLS - len(text)) // 2), text, color, bold)

    def rule(self, row, color=FAINT, ch="─", start=0, end=COLS):
        self.put(row, start, ch * (end - start), color)

    def flush(self):
        geo = self.geo
        rows = {}
        for (r, c), (ch, color, bold) in self.grid.items():
            rows.setdefault(r, {}).setdefault((color, bold), []).append((c, ch))
        for r, by_color in rows.items():
            for (color, bold), items in by_color.items():
                items.sort()
                run_col, chars = None, []
                font = geo.bold if bold else geo.font

                def emit(c0, txt):
                    if txt:
                        x, y = geo.cell_xy(r, c0)
                        self.draw.text((x, y - 2), txt, font=font, fill=color)

                for c, ch in items:
                    if run_col is None:
                        run_col, chars = c, [ch]
                    elif c == run_col + len(chars):
                        chars.append(ch)
                    else:
                        emit(run_col, "".join(chars))
                        run_col, chars = c, [ch]
                emit(run_col, "".join(chars))
        return self.img

    def center_text(self, y, text, font, color):
        tw = self.draw.textlength(text, font=font)
        self.draw.text(((self.geo.w - tw) / 2, y), text, font=font, fill=color)


class ResultsScene:
    duration = 10.0
    label = "local broker · agent9d"

    def __init__(self, data):
        self.results = data["results"]

    def draw(self, s, t):
        s.put(0, 0, "$ cargo run -p agent9d", CREAM, bold=True)
        s.put(0, 36, "# namespace paths name things; grants authorize them", FAINT)

        s.put(2, 0, "parent (task 1)", DIM, bold=True)
        s.put(3, 2, "├─ /task/tools/editor  [INVOKE]", AMBER)
        s.put(4, 2, "└─ /task/tools/deploy   [MOUNT]", AMBER)
        s.put(2, 47, "child (task 2, derived)", DIM, bold=True)
        derived_show = t >= 1.2
        s.put(3, 49, "├─ /task/tools/editor [INVOKE·max 1]" if derived_show else "",
              CYAN if derived_show else FAINT)
        s.put(4, 49, "└─ /task/tools/deploy [absent]" if derived_show else "",
              FAINT)
        if derived_show:
            s.put(3, 39, "──▶", CYAN)
        s.put(6, 0, "Four real invocations against the child token:", DIM)
        s.rule(7)

        meta = [
            ("[ OK ]", GREEN, 0.8, 2.4, "delegated grant allows INVOKE; first call succeeds"),
            ("[BUDGET]", RED, 2.6, 4.2, "grant limit max_calls = 1 enforced by broker"),
            ("[MOUNT]", CYAN, 4.4, 5.8, "deploy was never mounted into child namespace"),
            ("[REVOKE]", RED, 6.2, 7.8, "revoking parent cascades to delegated child grant"),
        ]
        for i, (badge, bcol, t_start, t_deny, caption) in enumerate(meta):
            row = 9 + i * 3
            if t < t_start:
                continue
            line = self.results[i]
            n = min(len(line), int(max(0.0, t - t_start) * 90))
            s.put(row, 0, badge, bcol, bold=True)
            s.put(row, 11, line[:n], bcol if i else GREEN, bold=(i != 0))
            if t >= t_deny:
                s.put(row + 1, 11, caption, DIM)


class ChainScene:
    duration = 8.0
    label = "audit · hash-chained event log"

    def __init__(self, data):
        self.events = data["events"]
        self.final = data["final"]
        self.header = data["header"].strip().strip("-").strip()

    def draw(self, s, t):
        s.put(0, 0, "$ verify event chain", CREAM, bold=True)
        s.put(0, 24, f"# {self.header}", DIM)
        shown = min(len(self.events), int(max(0.0, t - 0.4) * 3.4))
        win = 14
        start = max(0, shown - win)
        visible = self.events[start:shown]
        for i, (seq, kind, body) in enumerate(visible):
            row = 2 + i
            col = event_color(kind)
            s.put(row, 0, f"{seq:02d}", DIM)
            s.put(row, 4, kind[:22].ljust(22), col, bold=(col == RED))
            s.put(row, 28, event_summary(kind, body)[:COLS - 29], col if col != AMBER else AMBER)
        s.rule(17, FAINT)
        frac = shown / len(self.events)
        bar_w = int(frac * (COLS - 24))
        s.put(18, 0, "█" * bar_w, AMBER)
        s.put(18, bar_w, "░" * (COLS - 24 - bar_w), FAINT)
        s.put(18, COLS - 18, f"{shown:2d}/{len(self.events)}", DIM)
        if shown == len(self.events) and t >= 6.4:
            s.put(20, 0, "✓ " + self.final, GREEN, bold=True)
            s.put(20, 22, "# hash chain verified by EventLog::verify()", FAINT)


class RemoteScene:
    duration = 10.0
    label = "cross-host · Fedora → Spark over MCP"

    def __init__(self, data):
        self.pairs = data["mcp_pairs"]
        self.max_calls = data.get("mcp_grant_max_calls", 1)

        tools_resp = self.pairs[1]["response"]["result"]["tools"]
        self.tool_names = [t["name"] for t in tools_resp]
        self.r_info = self.pairs[2]["request"]["params"]["name"]
        self.r_env = self.pairs[4]["request"]["params"]["name"]

        info_sc = self.pairs[2]["response"]["result"].get("structuredContent")
        if info_sc is None:
            info_sc = json.loads(self.pairs[2]["response"]["result"]["content"][0]["text"])
        self.info = json.loads(info_sc["stdout"])

        deny_res = self.pairs[3]["response"]["result"]
        self.deny_text = deny_res["content"][0]["text"]
        self.deny_is_error = deny_res.get("isError", False)
        self.deny_short = self.deny_text.split(": ", 1)[-1]

        env_sc = self.pairs[4]["response"]["result"].get("structuredContent")
        if env_sc is None:
            env_sc = json.loads(self.pairs[4]["response"]["result"]["content"][0]["text"])
        self.env = json.loads(env_sc["stdout"])

    def draw(self, s, t):
        s.put(0, 0, "Fedora MCP client", CREAM, bold=True)
        s.put(0, 21, "──stdio──▶", CYAN)
        s.put(0, 32, "agent9-mcp-bridge", AMBER, bold=True)
        s.put(0, 51, "──RPC──▶", CYAN)
        s.put(0, 60, "agent9-host (DGX Spark)", GREEN, bold=True)
        s.put(1, 0, f"grant per remote tool: READ|INVOKE · max_calls={self.max_calls} · no delegation · pinned workdir",
              DIM)
        s.rule(2, FAINT)

        entries = [
            (4, 0.4, f"tools/list  →  {', '.join(self.tool_names)}", CYAN, False),
            (6, 2.0, f'→ tools/call {self.r_info} {{"args":[]}}', HOT, False),
            (7, 3.0, f"← ok (exit {self.info.get('code', 0)}) · host={self.info['host']} · arch={self.info['arch']} · cpus={self.info['cpus']} · mem={self.info['mem_total_mib']} MiB",
             GREEN, True),
            (9, 4.6, f'→ tools/call {self.r_info} {{"args":[]}}   # second call', HOT, False),
            (10, 5.5, f"← isError: {str(self.deny_is_error).lower()} · {self.deny_short} (budget={self.max_calls})",
             RED, True),
            (12, 7.0, f'→ tools/call {self.r_env} {{"args":[]}}', HOT, False),
            (13, 7.9, f"← ok · env keys visible: {', '.join(sorted(self.env.keys()))}", GREEN, True),
            (15, 8.4, "  API keys, tokens, and host credentials never reach the remote process",
             DIM, False),
        ]
        for row, t0, text, col, bold in entries:
            if t >= t0:
                n = min(len(text), int((t - t0) * 110))
                s.put(row, 0, text[:n][:COLS], col, bold)


class BootScene:
    duration = 4.5
    label = "boot"

    def draw(self, s, t):
        geo = s.geo
        s.put(2, 2, "$", AMBER, bold=True)
        cmd = "cargo run -p agent9d   # plus MCP bridge to DGX Spark"
        n = min(len(cmd), int(max(0.0, t - 0.2) * 40))
        s.put(2, 4, cmd[:n], AMBER)
        if t >= 0.9:
            s.center_text(int(geo.h * 0.31), "agent9", geo.title_font, CREAM)
        if t >= 1.5:
            s.center_text(int(geo.h * 0.50),
                          "capability-based RPC broker", geo.sub_font, HOT)
        if t >= 1.9:
            s.center_text(int(geo.h * 0.57),
                          "for sandboxed AI tool calls", geo.sub_font, HOT)
        if t >= 2.5:
            s.center_text(int(geo.h * 0.72),
                          "a namespace path is only a name · authority comes from a grant",
                          geo.small_font, DIM)
        if t >= 3.1:
            s.center_text(int(geo.h * 0.80),
                          "budgets   ·   cascading revocation   ·   sandboxes   ·   hash-chained audit",
                          geo.small_font, CYAN)


class OutroScene:
    duration = 3.5
    label = "get started"

    def draw(self, s, t):
        geo = s.geo
        s.center_text(int(geo.h * 0.28), "agent9", geo.title_font, CREAM)
        if t >= 0.3:
            s.center_text(int(geo.h * 0.48),
                          "capability-based RPC broker for sandboxed AI tool calls",
                          geo.small_font, AMBER)
        if t >= 0.7:
            s.center_text(int(geo.h * 0.61),
                          "github.com/awdemos/agent9", geo.sub_font, HOT)
        if t >= 1.2:
            s.center_text(int(geo.h * 0.76),
                          "cargo run -p agent9d", geo.small_font, DIM)


def make_timeline(data, kind):
    if kind == "video":
        return [BootScene(), ResultsScene(data), ChainScene(data),
                RemoteScene(data), OutroScene()]
    return [ResultsScene(data), ChainScene(data), RemoteScene(data), OutroScene()]


GIF_SLOTS = {
    "ResultsScene": 4.5,
    "ChainScene": 3.0,
    "RemoteScene": 5.0,
    "OutroScene": 2.5,
}


class Renderer:
    def __init__(self, data, geo, kind, font_path, bold_path):
        self.data = data
        self.geo = geo
        self.kind = kind
        self.scenes = make_timeline(data, kind)
        self.starts = []
        cur = 0.0
        for sc in self.scenes:
            self.starts.append(cur)
            slot = sc.duration if kind == "video" else GIF_SLOTS[type(sc).__name__]
            cur += slot
        self.total = cur
        self.ends = self.starts[1:] + [cur]

    def render(self, t):
        for i, sc in enumerate(self.scenes):
            if self.starts[i] <= t < self.ends[i] or i == len(self.scenes) - 1:
                slot = sc.duration if self.kind == "video" else GIF_SLOTS[type(sc).__name__]
                local_t = (t - self.starts[i]) * (sc.duration / slot)
                local_t = max(0.0, local_t)
                s = Screen(self.geo, sc.label)
                sc.draw(s, local_t)
                return s.flush().copy()
        raise RuntimeError("unreachable")


def load_data(path):
    raw = json.loads(Path(path).read_text())
    results, header, events, final = parse_demo(raw["agent9d_stdout"])
    return {
        "results": results,
        "header": header,
        "events": events,
        "final": final,
        "mcp_pairs": raw["mcp_pairs"],
        "mcp_grant_max_calls": raw.get("mcp_grant_max_calls", 1),
    }


def record_agent9d(capture_path):
    cargo = shutil.which("cargo") or str(Path.home() / ".cargo/bin/cargo")
    proc = subprocess.run(
        [cargo, "run", "-q", "-p", "agent9d"], cwd=ROOT,
        capture_output=True, text=True, timeout=300, check=True,
    )
    raw = json.loads(Path(capture_path).read_text()) if Path(capture_path).exists() else {}
    raw["agent9d_stdout"] = proc.stdout
    Path(capture_path).write_text(json.dumps(raw, indent=2) + "\n")
    print(f"recorded agent9d output -> {capture_path}")


def record_mcp(bridge_config_path, capture_path):
    bridge_bin = shutil.which("agent9-mcp-bridge") or str(Path.home() / ".local/bin/agent9-mcp-bridge")
    cfg = json.loads(Path(bridge_config_path).read_text())
    with tempfile.TemporaryDirectory() as d:
        cfg["db_path"] = f"{d}/bridge.sqlite3"
        cfg["state_path"] = f"{d}/state.json"
        cfg["grant"] = dict(cfg.get("grant", {}), max_calls=1, expires_secs=600)
        keep = {r["name"]: r for r in cfg["remotes"]}
        wanted = [n for n in ("spark_info", "spark_sandbox_env") if n in keep]
        cfg["remotes"] = [keep[n] for n in (wanted or list(keep)[:2])]
        cfg_path = Path(d) / "bridge.json"
        cfg_path.write_text(json.dumps(cfg))
        p = subprocess.Popen(
            [bridge_bin, "--config", str(cfg_path)],
            stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
            text=True, bufsize=1,
        )

        def rpc(obj):
            p.stdin.write(json.dumps(obj) + "\n")
            p.stdin.flush()
            while True:
                line = p.stdout.readline()
                if not line:
                    raise RuntimeError("bridge exited: " + p.stderr.read())
                msg = json.loads(line)
                if msg.get("id") == obj.get("id"):
                    return msg

        r_info = cfg["remotes"][0]["name"]
        r_env = cfg["remotes"][1]["name"] if len(cfg["remotes"]) > 1 else r_info
        reqs = [
            {"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {
                "protocolVersion": "2024-11-05", "capabilities": {},
                "clientInfo": {"name": "demo", "version": "1"}}},
            {"jsonrpc": "2.0", "id": 2, "method": "tools/list"},
            {"jsonrpc": "2.0", "id": 3, "method": "tools/call",
             "params": {"name": r_info, "arguments": {"args": []}}},
            {"jsonrpc": "2.0", "id": 4, "method": "tools/call",
             "params": {"name": r_info, "arguments": {"args": []}}},
            {"jsonrpc": "2.0", "id": 5, "method": "tools/call",
             "params": {"name": r_env, "arguments": {"args": []}}},
        ]
        pairs = []
        for req in reqs:
            resp = rpc(req)
            pairs.append({"request": req, "response": resp})
            if req["method"] == "initialize":
                p.stdin.write(json.dumps({"jsonrpc": "2.0", "method": "notifications/initialized"}) + "\n")
                p.stdin.flush()
        p.stdin.close()
        p.wait(timeout=10)

    raw = json.loads(Path(capture_path).read_text())
    raw["mcp_pairs"] = pairs
    raw["mcp_grant_max_calls"] = 1
    Path(capture_path).write_text(json.dumps(raw, indent=2) + "\n")
    print(f"recorded MCP transcript ({len(pairs)} calls) -> {capture_path}")


def render_mp4(renderer, out_path):
    cmd = [
        "ffmpeg", "-y", "-loglevel", "error",
        "-f", "rawvideo", "-pix_fmt", "rgb24",
        "-s", f"{renderer.geo.w}x{renderer.geo.h}", "-r", str(VIDEO_FPS),
        "-i", "pipe:0",
        "-c:v", "libx264", "-preset", "slow", "-tune", "animation",
        "-crf", "22", "-pix_fmt", "yuv420p",
        "-movflags", "+faststart", str(out_path),
    ]
    proc = subprocess.Popen(cmd, stdin=subprocess.PIPE)
    n_frames = round(renderer.total * VIDEO_FPS)
    for fi in range(n_frames):
        proc.stdin.write(renderer.render(fi / VIDEO_FPS).tobytes())
    proc.stdin.close()
    if proc.wait() != 0:
        raise RuntimeError("ffmpeg mp4 failed")
    print(f"wrote {out_path} ({out_path.stat().st_size:,} bytes)")


def render_webm(mp4_path, webm_path):
    cmd = [
        "ffmpeg", "-y", "-loglevel", "error", "-i", str(mp4_path),
        "-c:v", "libvpx-vp9", "-crf", "32", "-b:v", "0",
        "-row-mt", "1", "-deadline", "good", "-cpu-used", "2",
        "-pix_fmt", "yuv420p", str(webm_path),
    ]
    subprocess.run(cmd, check=True)
    print(f"wrote {webm_path} ({webm_path.stat().st_size:,} bytes)")


def render_gif(renderer, out_path):
    w, h = renderer.geo.w, renderer.geo.h
    n_frames = round(renderer.total * GIF_FPS)

    def feed(proc):
        for fi in range(n_frames):
            proc.stdin.write(renderer.render(fi / GIF_FPS).tobytes())
        proc.stdin.close()
        if proc.wait() != 0:
            raise RuntimeError("ffmpeg gif stage failed")

    with tempfile.TemporaryDirectory() as d:
        pal = Path(d) / "palette.png"
        p1 = subprocess.Popen([
            "ffmpeg", "-y", "-loglevel", "error",
            "-f", "rawvideo", "-pix_fmt", "rgb24", "-s", f"{w}x{h}", "-r", str(GIF_FPS),
            "-i", "pipe:0", "-vf", f"palettegen=max_colors={GIF_COLORS}:stats_mode=full",
            str(pal),
        ], stdin=subprocess.PIPE)
        feed(p1)
        p2 = subprocess.Popen([
            "ffmpeg", "-y", "-loglevel", "error",
            "-f", "rawvideo", "-pix_fmt", "rgb24", "-s", f"{w}x{h}", "-r", str(GIF_FPS),
            "-i", "pipe:0", "-i", str(pal),
            "-lavfi", "paletteuse=dither=none:diff_mode=rectangle",
            "-loop", "0", str(out_path),
        ], stdin=subprocess.PIPE)
        feed(p2)
    print(f"wrote {out_path} ({out_path.stat().st_size:,} bytes)")


def render_poster(renderer, out_path):
    idx = next(i for i, sc in enumerate(renderer.scenes) if isinstance(sc, RemoteScene))
    img = renderer.render(renderer.starts[idx] + 9.4)
    img.save(out_path, quality=90, optimize=True)
    print(f"wrote {out_path} ({out_path.stat().st_size:,} bytes)")


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--out-dir", type=Path, default=ROOT / "target" / "demo-web")
    ap.add_argument("--capture", type=Path, default=CAPTURE_PATH)
    ap.add_argument("--only", default="mp4,gif,webm,poster", help="comma list of mp4,gif,webm,poster")
    ap.add_argument("--preview", help="comma-separated timestamps (seconds) to save as PNG")
    ap.add_argument("--font", help="regular monospace TTF path")
    ap.add_argument("--bold-font", help="bold monospace TTF path")
    ap.add_argument("--record", action="store_true", help="re-run agent9d and update capture JSON")
    ap.add_argument("--record-mcp-config", help="bridge.json config used to record live MCP calls")
    args = ap.parse_args()

    if args.record:
        record_agent9d(args.capture)
    if args.record_mcp_config:
        record_mcp(args.record_mcp_config, args.capture)

    font_path = args.font
    bold_path = args.bold_font
    if not font_path or not bold_path:
        reg = find_font(["Adwaita Mono", "EnvyCodeR Nerd Font Mono", "Liberation Mono"], 20)
        bld = find_font(["Adwaita Mono:style=Bold", "EnvyCodeR Nerd Font Mono:style=Bold", "Liberation Mono:style=Bold"], 20)
        font_path = font_path or reg.path
        bold_path = bold_path or bld.path

    data = load_data(args.capture)
    args.out_dir.mkdir(parents=True, exist_ok=True)
    video_r = Renderer(data, video_geometry(font_path, bold_path), "video", font_path, bold_path)

    if args.preview:
        for ts in args.preview.split(","):
            t = float(ts)
            p = args.out_dir / f"preview_{t:05.1f}s.png"
            video_r.render(t).save(p)
            print(f"wrote {p}")
        return

    wanted = {x.strip() for x in args.only.split(",") if x.strip()}
    if "mp4" in wanted or "webm" in wanted:
        render_mp4(video_r, args.out_dir / "agent9_demo.mp4")
    if "webm" in wanted:
        render_webm(args.out_dir / "agent9_demo.mp4", args.out_dir / "agent9_demo.webm")
    if "poster" in wanted:
        render_poster(video_r, args.out_dir / "agent9_demo_poster.jpg")
    if "gif" in wanted:
        gif_r = Renderer(data, gif_geometry(font_path, bold_path), "gif", font_path, bold_path)
        render_gif(gif_r, args.out_dir / "agent9_demo_preview.gif")


if __name__ == "__main__":
    main()
