#!/usr/bin/env python3
"""agent9 ASCII demo video — a CRT terminal recording of the real agent9d demo.

Generative/terminal mode. The subject is the agent9 capability broker demo, so
the whole video is rendered as an amber-phosphor terminal: boot banner, typed
demo output (denials highlighted), a hash-chain event-log scroll with a pulsing
chain glyph, and a final verification. Unifying language: warm amber, monospace,
CRT barrel + scanlines + bloom, one accent per beat.
"""
import os, sys, math, random, subprocess
import numpy as np
from PIL import Image, ImageDraw, ImageFont

random.seed(9)
np.random.seed(9)

# ----------------------------------------------------------------------------
# config
# ----------------------------------------------------------------------------
W, H = 1280, 720
FPS = 24
DURATION = 62.0
N_FRAMES = int(DURATION * FPS)
OUT_DIR = os.path.dirname(os.path.abspath(__file__))
ASSETS = os.path.join(OUT_DIR, "assets")

FONT = "/home/a/.local/share/fonts/EnvyCodeRNerdFontMono-Regular.ttf"
BOLD = "/usr/share/fonts/adwaita-mono-fonts/AdwaitaMono-Bold.ttf"
if not os.path.exists(FONT):
    FONT = "/usr/share/fonts/liberation-mono-fonts/LiberationMono-Regular.ttf"
if not os.path.exists(BOLD):
    BOLD = FONT

# amber phosphor palette (discrete RGB)
AMBER      = (255, 176, 0)
AMBER_HOT  = (255, 214, 92)
AMBER_DIM  = (150, 96, 10)
AMBER_FADE = (70, 46, 6)
BG         = (10, 7, 2)
RED        = (255, 74, 60)
GREEN      = (96, 255, 130)
CYAN       = (96, 220, 255)
PROMPT     = (255, 140, 40)

# ----------------------------------------------------------------------------
# grid
# ----------------------------------------------------------------------------
_font = ImageFont.truetype(FONT, 18)
_asc, _desc = _font.getmetrics()
_bb = _font.getbbox("M")
CW = _bb[2] - _bb[0]
CH = _asc + _desc
COLS = W // CW
ROWS = H // CH
OX = (W - COLS * CW) // 2
OY = (H - ROWS * CH) // 2

_all = set()
def _add(s):
    _all.update(s)
_add(" .:-=+*#%@")
_add("ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789")
_add(".,;:!?/\\|()[]{}<>-_+=~^`'\"")
_add("┌┐└┘─│├┤┬┴┼═║╔╗╚╝╠╣╦╩╬")
_add("█▓▒░▄▀■□▪▫●○◆◇★☆→←↑↓•·⣿⠿")
_add("✓✗✔✖⚠⛓∞≠≤≥")
_add("⠁⠂⠃⠄⠅⠆⠇⠈⠉⠊⠋⠌⠍⠎⠏⠐⠑⠒⠓⠔⠕⠖⠗⠘⠙⠚")

_bm = {}
for c in _all:
    if c == " ":
        continue
    img = Image.new("L", (CW, CH), 0)
    ImageDraw.Draw(img).text((0, 0), c, fill=255, font=_font)
    _bm[c] = np.array(img, dtype=np.float32) / 255.0

def new_canvas():
    return np.zeros((H, W, 3), dtype=np.uint8)

def render_chars(chars, colors, canvas=None):
    if canvas is None:
        canvas = new_canvas()
    for r in range(ROWS):
        y = OY + r * CH
        if y + CH > H:
            break
        row = chars[r]
        for c in range(COLS):
            ch = row[c]
            if ch == " ":
                continue
            x = OX + c * CW
            if x + CW > W:
                break
            a = _bm.get(ch)
            if a is None:
                continue
            canvas[y:y+CH, x:x+CW] = np.maximum(
                canvas[y:y+CH, x:x+CW],
                (a[:, :, None] * colors[r, c]).astype(np.uint8))
    return canvas

def blank_grid():
    ch = np.full((ROWS, COLS), " ", dtype="U1")
    co = np.zeros((ROWS, COLS, 3), dtype=np.uint8)
    return ch, co

def put(ch, co, text, row, col, color):
    for i, c in enumerate(text):
        cc = col + i
        if 0 <= row < ROWS and 0 <= cc < COLS:
            ch[row, cc] = c
            co[row, cc] = color

def put_center(ch, co, text, row, color):
    put(ch, co, text, row, max(0, (COLS - len(text)) // 2), color)

# ----------------------------------------------------------------------------
# content: real demo output
# ----------------------------------------------------------------------------
def load_demo():
    p = os.path.join(ASSETS, "demo_output.txt")
    with open(p) as f:
        lines = [l.rstrip("\n") for l in f]
    return lines

DEMO = load_demo()
# split into the four result lines, the event-log header, events, and final
RESULT_LINES = [l for l in DEMO if l.startswith("child ")]
EVENT_HEADER = next((l for l in DEMO if "event log" in l), "--- event log ---")
EVENTS = [l for l in DEMO if l.strip()[:1].isdigit() and "{" in l]
FINAL = next((l for l in DEMO if "event chain" in l), "event chain: valid")

BANNER = [
    "agent9  ·  capability broker  ·  plan 9-style runtime",
    "",
    "  authority comes from a separate, unforgeable grant",
    "  a namespace path is only a name",
]

def classify(line):
    """Return (color, emphasis) for a demo line."""
    if "Denied" in line:
        return RED, "deny"
    if "absent" in line:
        return AMBER_DIM, "dim"
    if "echoed" in line or "hello" in line:
        return GREEN, "ok"
    return AMBER, "norm"

# ----------------------------------------------------------------------------
# scenes
# ----------------------------------------------------------------------------
def scene_boot(t, S):
    ch, co = blank_grid()
    # faint grid backdrop
    bg_ch, bg_co = blank_grid()
    ramp = " .·░▒"
    for r in range(ROWS):
        for c in range(COLS):
            v = 0.5 + 0.5 * math.sin(c * 0.15 + r * 0.2 + t * 0.6)
            v *= 0.12
            if v > 0.05:
                bg_ch[r, c] = ramp[min(int(v * len(ramp)), len(ramp) - 1)]
                bg_co[r, c] = AMBER_FADE
    ch, co = bg_ch, bg_co
    # type the banner
    total = sum(len(b) + 1 for b in BANNER)
    revealed = int(t * 60)
    row = ROWS // 2 - len(BANNER) // 2 - 1
    seen = 0
    for b in BANNER:
        if seen >= revealed:
            break
        n = min(len(b), revealed - seen)
        put_center(ch, co, b[:n], row, AMBER if b else AMBER_FADE)
        row += 1
        seen += len(b) + 1
    # version line
    if t > 1.2:
        put_center(ch, co, "forge run -p agent9d", ROWS // 2 + len(BANNER) // 2 + 2, AMBER_DIM)
    return render_chars(ch, co)

def scene_results(t, S):
    """Type the four demo result lines with a prompt."""
    ch, co = blank_grid()
    top = 6
    put(ch, co, "$ agent9 demo: derive child namespace, editor only", top, 4, PROMPT)
    line_start = top + 3
    # each result line types over ~2.2s, staggered
    per = 2.4
    for i, line in enumerate(RESULT_LINES):
        start = i * per
        local = t - start
        if local < 0:
            continue
        col, emph = classify(line)
        n = min(len(line), int(local * 70))
        prefix = "  > "
        put(ch, co, prefix, line_start + i, 6, AMBER_DIM)
        put(ch, co, line[:n], line_start + i, 6 + len(prefix), col)
        # cursor
        if local * 70 < len(line) and emph == "norm":
            put(ch, co, "█", line_start + i, 6 + len(prefix) + n, AMBER_HOT)
    # settle: after all typed, hold
    return render_chars(ch, co)

def scene_chain(t, S):
    """Scroll the event log; a chain glyph pulses along the left margin.
    `t` is section-local (0..26). Map it across all events so the whole log
    streams by and the last events land near the end of the section."""
    ch, co = blank_grid()
    put(ch, co, "$ verify event chain", 2, 4, PROMPT)
    put(ch, co, EVENT_HEADER, 4, 4, AMBER_DIM)
    win = ROWS - 8
    # progress 0..1 across the section -> 0..len(EVENTS)
    shown = int((t / 24.0) * len(EVENTS))
    start_idx = max(0, shown - win)
    visible = EVENTS[start_idx:start_idx + win]
    base_row = 6
    pulse = 0.5 + 0.5 * math.sin(t * 4.0)
    chain_ramp = "⠁⠂⠃⠄⠅⠆⠇⠈⠉⠊⠋⠌⠍⠎⠏"
    for i, line in enumerate(visible):
        row = base_row + i
        if row >= ROWS - 2:
            break
        # color by event kind
        if "Denied" in line:
            col = RED
        elif "Succeeded" in line or "Authorized" in line:
            col = GREEN
        elif "Revoked" in line:
            col = AMBER_HOT
        elif "Delegated" in line or "Derived" in line:
            col = CYAN
        else:
            col = AMBER
        put(ch, co, line[:COLS - 12], row, 8, col)
        # chain glyph in the margin, pulsing
        gi = int((t * 6 + i) % len(chain_ramp))
        put(ch, co, chain_ramp[gi], row, 3,
            AMBER_FADE if pulse < 0.5 else AMBER_DIM)
    # progress bar bottom
    frac = min(1.0, shown / len(EVENTS))
    bar_w = int(frac * (COLS - 12))
    put(ch, co, "─" * bar_w, ROWS - 3, 6, AMBER_DIM)
    put(ch, co, "█" if frac < 1.0 else "✓", ROWS - 3, 6 + bar_w, AMBER_HOT if frac < 1 else GREEN)
    return render_chars(ch, co)

def scene_verify(t, S):
    """Big verification stamp."""
    ch, co = blank_grid()
    # radiating chain rings behind
    bg_ch, bg_co = blank_grid()
    cy, cx = ROWS / 2, COLS / 2
    for r in range(ROWS):
        for c in range(COLS):
            d = math.sqrt(((r - cy) * 2.2) ** 2 + (c - cx) ** 2)
            v = 0.5 + 0.5 * math.sin(d * 0.5 - t * 3.0)
            v *= max(0, 1 - d / (COLS * 0.7)) * 0.35
            if v > 0.06:
                bg_ch[r, c] = "░▒▓"[min(int(v * 3), 2)]
                bg_co[r, c] = AMBER_FADE
    ch, co = bg_ch, bg_co
    pulse = 0.5 + 0.5 * math.sin(t * 3.0)
    msg = "event chain: valid"
    put_center(ch, co, msg, ROWS // 2 - 1, AMBER_HOT if pulse > 0.5 else AMBER)
    put_center(ch, co, "✓", ROWS // 2 - 4, GREEN)
    put_center(ch, co, "19 events · hash chain intact · tail anchored", ROWS // 2 + 2, AMBER_DIM)
    put_center(ch, co, "settlement clamped · MOUNT enforced · workdir pinned", ROWS // 2 + 4, AMBER_FADE)
    return render_chars(ch, co)

def scene_outro(t, S):
    ch, co = blank_grid()
    put_center(ch, co, "agent9", ROWS // 2 - 2, AMBER)
    put_center(ch, co, "github.com/awdemos/agent9", ROWS // 2, AMBER_DIM)
    return render_chars(ch, co)

# section table: (start, end, fn)
SECTIONS = [
    (0.0, 6.0, scene_boot),
    (6.0, 18.0, scene_results),
    (18.0, 44.0, scene_chain),
    (44.0, 55.0, scene_verify),
    (55.0, DURATION, scene_outro),
]

def scene_at(t):
    for start, end, fn in SECTIONS:
        if start <= t < end:
            return fn, (t - start) / (end - start)
    return SECTIONS[-1][2], 1.0

# ----------------------------------------------------------------------------
# post: tonemap + CRT + scanlines + bloom + grain + vignette
# ----------------------------------------------------------------------------
def tonemap(c, gamma=0.72):
    f = c.astype(np.float32)
    lo, hi = np.percentile(f[::4, ::4], [0.5, 99.8])
    if hi - lo < 20:
        hi = lo + 20
    f = np.clip((f - lo) / (hi - lo), 0, 1) ** gamma
    return (f * 255).astype(np.uint8)

_crt = {}
def crt(c, strength=0.06):
    k = (c.shape[0], c.shape[1], round(strength, 3))
    if k not in _crt:
        h, w = c.shape[:2]
        cy, cx = h / 2, w / 2
        Y = np.arange(h, dtype=np.float32)[:, None]
        X = np.arange(w, dtype=np.float32)[None, :]
        ny = (Y - cy) / cy
        nx = (X - cx) / cx
        r2 = nx ** 2 + ny ** 2
        factor = 1 + strength * r2
        sx = np.clip(nx * factor * cx + cx, 0, w - 1).astype(np.int32)
        sy = np.clip(ny * factor * cy + cy, 0, h - 1).astype(np.int32)
        _crt[k] = (sy, sx)
    sy, sx = _crt[k]
    return c[sy, sx]

def scanlines(c, intensity=0.10, spacing=3):
    m = np.ones(c.shape[0], dtype=np.float32)
    m[::spacing] = 1.0 - intensity
    return np.clip(c * m[:, None, None], 0, 255).astype(np.uint8)

def bloom(c, thr=120):
    sm = c[::4, ::4].astype(np.float32)
    br = np.where(sm > thr, sm, 0)
    for _ in range(3):
        p = np.pad(br, ((1, 1), (1, 1), (0, 0)), mode="edge")
        br = (p[:-2, :-2] + p[:-2, 1:-1] + p[:-2, 2:] + p[1:-1, :-2] +
              p[1:-1, 1:-1] + p[1:-1, 2:] + p[2:, :-2] + p[2:, 1:-1] +
              p[2:, 2:]) / 9.0
    bl = np.repeat(np.repeat(br, 4, axis=0), 4, axis=1)[:c.shape[0], :c.shape[1]]
    return np.clip(c.astype(np.float32) + bl * 0.55, 0, 255).astype(np.uint8)

_vig = {}
def vignette(c, s=0.30):
    k = (c.shape[0], c.shape[1], round(s, 2))
    if k not in _vig:
        h, w = c.shape[:2]
        Y = np.linspace(-1, 1, h)[:, None]
        X = np.linspace(-1, 1, w)[None, :]
        _vig[k] = np.clip(1.0 - np.sqrt(X ** 2 + Y ** 2) * s, 0.12, 1).astype(np.float32)
    return np.clip(c * _vig[k][:, :, None], 0, 255).astype(np.uint8)

def grain(c, amt=8):
    noise = np.random.randint(-amt, amt + 1, (c.shape[0] // 2, c.shape[1] // 2, 1), dtype=np.int16)
    noise = np.repeat(np.repeat(noise, 2, axis=0), 2, axis=1)[:c.shape[0], :c.shape[1]]
    return np.clip(c.astype(np.int16) + noise, 0, 255).astype(np.uint8)

def post(c, t):
    c = tonemap(c)
    # phosphor floor: keep the lit glyphs from sinking into black
    c = np.clip(c.astype(np.int16) * 1.25 + 6, 0, 255).astype(np.uint8)
    c = crt(c, 0.055)
    c = bloom(c, 100)
    c = scanlines(c, 0.11, 3)
    c = vignette(c, 0.32)
    c = grain(c, 6)
    return c

# ----------------------------------------------------------------------------
# render
# ----------------------------------------------------------------------------
def frame(fi):
    t = fi / FPS
    fn, prog = scene_at(t)
    S = {}
    canvas = fn(t, S)
    canvas = post(canvas, t)
    return canvas

def render_segment(seg_id, n_seg):
    """Render a contiguous frame range to its own mp4 segment."""
    lo = (N_FRAMES * seg_id) // n_seg
    hi = (N_FRAMES * (seg_id + 1)) // n_seg
    path = os.path.join(OUT_DIR, f"seg_{seg_id:02d}.mp4")
    cmd = ["ffmpeg", "-y", "-f", "rawvideo", "-pix_fmt", "rgb24",
           "-s", f"{W}x{H}", "-r", str(FPS), "-i", "pipe:0",
           "-c:v", "libx264", "-preset", "medium", "-crf", "19",
           "-pix_fmt", "yuv420p", path]
    errf = open(os.path.join(OUT_DIR, f"seg_{seg_id:02d}.log"), "w")
    proc = subprocess.Popen(cmd, stdin=subprocess.PIPE,
                            stdout=subprocess.DEVNULL, stderr=errf)
    for fi in range(lo, hi):
        proc.stdin.write(frame(fi).tobytes())
    proc.stdin.close()
    proc.wait()
    errf.close()
    return path, lo, hi, proc.returncode

def main():
    args = sys.argv[1:]
    if args and args[0] == "--frames":
        only = [int(x) for x in args[1].split(",")]
        for fi in only:
            c = frame(fi)
            Image.fromarray(c).save(os.path.join(OUT_DIR, f"preview_{fi:05d}.png"))
            print(f"preview_{fi:05d}.png mean={c.mean():.1f}")
        return
    if args and args[0] == "--seg":
        # --seg <id> <n_seg>
        sid, n = int(args[1]), int(args[2])
        path, lo, hi, rc = render_segment(sid, n)
        print(f"seg {sid}: frames {lo}..{hi} rc={rc} -> {path}", flush=True)
        return
    if args and args[0] == "--concat":
        n = int(args[1])
        concat = os.path.join(OUT_DIR, "concat.txt")
        with open(concat, "w") as cf:
            for sid in range(n):
                cf.write(f"file 'seg_{sid:02d}.mp4'\n")
        out = os.path.join(OUT_DIR, "agent9_demo.mp4")
        errf = open(os.path.join(OUT_DIR, "concat.log"), "w")
        rc = subprocess.run(["ffmpeg", "-y", "-f", "concat", "-safe", "0",
                             "-i", concat, "-c", "copy", out],
                            stdout=subprocess.DEVNULL, stderr=errf).returncode
        errf.close()
        print(f"concat rc={rc} -> {out}", flush=True)
        return
    # default: single-process full render
    cmd = ["ffmpeg", "-y", "-f", "rawvideo", "-pix_fmt", "rgb24",
           "-s", f"{W}x{H}", "-r", str(FPS), "-i", "pipe:0",
           "-c:v", "libx264", "-preset", "medium", "-crf", "19",
           "-pix_fmt", "yuv420p", os.path.join(OUT_DIR, "agent9_demo.mp4")]
    errf = open(os.path.join(OUT_DIR, "ffmpeg.log"), "w")
    proc = subprocess.Popen(cmd, stdin=subprocess.PIPE, stdout=subprocess.DEVNULL, stderr=errf)
    for fi in range(N_FRAMES):
        proc.stdin.write(frame(fi).tobytes())
        if fi % 120 == 0:
            print(f"frame {fi}/{N_FRAMES}", flush=True)
    proc.stdin.close()
    proc.wait()
    errf.close()
    print("done", proc.returncode)

if __name__ == "__main__":
    main()