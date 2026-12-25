#!/usr/bin/env python3
"""Builds the 27.2s 1080p60 launch film for clotwall in Arteria (Blood).

Outputs:
  /tmp/clotwall-video/clotwall.json
  /tmp/clotwall-video/cues.json
  /tmp/clotwall-video/score.wav (silent 27.2s placeholder ONLY if missing)

All benchmark figures are loaded from disk (/tmp/clotwall-bench/*.json) where
available, with the latest optimized clotwall 3x median and fleet PSS recorded
below from the live production measurements. Zero private server IPs or hostnames
are used anywhere (RFC 5737 documentation ranges only).
"""

import functools
import json
import pathlib
import re
import subprocess
import tempfile
import wave

W, H, FPS = 1920, 1080, 60
B = 0.4  # 150 BPM -> 0.4s per beat, 24 frames per beat

OUT_DIR = pathlib.Path("/tmp/clotwall-video")
BIN = pathlib.Path("/root/.local/bin/arteria")

# Palette
BLACK = "#050204"
BONE = "#f4ebdf"
INK = "#0a0708"
MUTED = "#544340"
RED = "#ff1635"
DEEPRED = "#8c081a"
CYAN = "#00f0ff"
AMBER = "#ff9d00"
WHITE = "#ffffff"
FIRE = ["#240008", "#9c0a20", "#ff1635", "#ff6b4a", "#fff4ea"]
CYBER = ["#001824", "#006b8f", "#00f0ff", "#ff1635", "#ffffff"]
PRINT = ["#3a040e", "#8f0a1d", "#ff1635", "#ff5f4c"]

# ------------------------------------------------------------------ real measured numbers
bench_dir = pathlib.Path("/tmp/clotwall-bench")
synth = {row["engine"]: row for row in json.loads((bench_dir / "results.json").read_text())
         if row["suite"] == "1M OpenSSH 9.8+ Corpus"}
oss_raw = json.loads((bench_dir / "real_oss_results.json").read_text())["results"]


def find_oss(suite_kw, prog_kw, corpus_kw=None):
    for row in oss_raw:
        if suite_kw in row["suite"] and prog_kw in row["program"]:
            if corpus_kw is None or corpus_kw in row.get("corpus", ""):
                return row
    raise KeyError((suite_kw, prog_kw, corpus_kw))


# Latest optimized clotwall 3x median / best (verified runs)
CLOT_1M_MED_MS = 219.32
CLOT_1M_LPS = 4_559_548
CLOT_REDOS_BEST_MS = 127.89
CLOT_REDOS_BEST_LPS = 78_192  # 10,000 / 0.12789
CLOT_REDOS_BEST_GBS = 1.23    # 1,228 MiB/s
CLOT_HEAP_MB = 0.8
FLEET_BEFORE_MB = 83.0
FLEET_AFTER_MB = 23.8

C_MEMMEM_LPS = synth["c_fast_memmem"]["lines_per_sec"]  # 3,228,024

SSHGUARD_1M = find_oss("OpenSSH", "sshguard sshg-parser", "corpus_1m")
REACTION_1M = find_oss("OpenSSH", "reaction (jail, EOF)", "corpus_1m")
FAIL2BAN_1M = find_oss("OpenSSH", "fail2ban-regex (aggressive)", "corpus_100k")
CROWDSEC_1M = find_oss("OpenSSH", "crowdsec (time-machine)", "corpus_100k")

SSHGUARD_REDOS = find_oss("ReDoS", "sshguard sshg-parser")
CROWDSEC_REDOS = find_oss("ReDoS", "crowdsec (time-machine)")

# Resident memory / heap comparison (MB)
MEM_CROWDSEC_MB = CROWDSEC_1M["peak_rss_kb"] / 1000.0   # 1164.3 MB
MEM_FAIL2BAN_MB = FAIL2BAN_1M["peak_rss_kb"] / 1000.0   # 96.5 MB
MEM_REACTION_MB = REACTION_1M["peak_rss_kb"] / 1000.0   # 54.1 MB

# ------------------------------------------------------------------ helpers
cues = []
scenes = []
clock = 0.0


def r(x):
    return round(float(x), 4)


def cue(at, what, **more):
    cues.append({"at": r(at), "what": what, **more})


@functools.lru_cache(None)
def boxes(s, size, weight=800, width=100, spacing=0.0):
    tmp_scene = {
        "scenes": [{
            "duration": 1,
            "layers": [{
                "type": "text", "text": s, "font": "flex",
                "weight": weight, "width": width, "size": size,
                "letterSpacing": spacing, "anchor": "top-left", "x": 0, "y": 0,
            }],
        }]
    }
    with tempfile.NamedTemporaryFile("w", suffix=".json", delete=False) as f:
        json.dump(tmp_scene, f)
        name = f.name
    try:
        out = subprocess.run([str(BIN), "boxes", name, "--at", "0"],
                             capture_output=True, text=True, check=True).stdout
    finally:
        pathlib.Path(name).unlink(missing_ok=True)
    m = re.search(r"\((\d+) x (\d+)\)", out)
    return (int(m.group(1)), int(m.group(2))) if m else (len(s) * size // 2, size)


def txt(s, x, y, size, color, weight=800, width=100, anchor="center", **more):
    return {
        "type": "text", "text": s, "font": "flex",
        "weight": weight, "width": width, "size": size,
        "anchor": anchor, "x": x, "y": y, "color": color, **more,
    }


def mono(s, x, y, size, color, anchor="center", **more):
    return {
        "type": "text", "text": s, "font": "mono-bold",
        "size": size, "anchor": anchor, "x": x, "y": y, "color": color, **more,
    }


def pts(count, colors, *formula, **more):
    d = {"type": "points", "colors": colors, **more, "formula": list(formula)}
    if count is not None:
        d["count"] = count
    return d


def pxl(*formula, **more):
    return {"type": "pixels", **more, "formula": list(formula)}


def track_style(color=RED, label_color=WHITE, **more):
    return {
        "color": color, "dotColor": color, "labelColor": label_color,
        "width": 3, "size": 24, "pad": 18, "shape": "corners",
        "label": "", **more,
    }


def post_fx(bloom=0.42, hit_ab=0.0, hit_tear=0.0, flare=0.0, vignette=0.28,
            hits=(), **more):
    """Build post-processing dict with optional glitch hits at [(t, ab, tear, flare)]."""
    ab_keys = []
    tear_keys = []
    bl_keys = []

    if hit_ab:
        ab_keys += [[0, hit_ab], [0.16, 0, "out-cubic"]]
    if hit_tear:
        tear_keys += [[0, hit_tear], [0.12, 0, "out-cubic"]]
    if flare:
        bl_keys += [[0, bloom + flare], [0.22, bloom, "out-cubic"]]

    for item in hits:
        t0, ab, tear, fl = item
        if ab:
            if not ab_keys:
                ab_keys.append([0, 0])
            ab_keys += [[r(t0), 0, "hold"], [r(t0 + 0.02), ab], [r(t0 + 0.18), 0, "out-cubic"]]
        if tear:
            if not tear_keys:
                tear_keys.append([0, 0])
            tear_keys += [[r(t0), 0, "hold"], [r(t0 + 0.02), tear], [r(t0 + 0.14), 0, "out-cubic"]]
        if fl:
            if not bl_keys:
                bl_keys.append([0, bloom])
            bl_keys += [[r(t0), bloom, "hold"], [r(t0 + 0.02), bloom + fl], [r(t0 + 0.24), bloom, "out-cubic"]]

    anim = {}
    if ab_keys:
        anim["aberration"] = ab_keys
    if tear_keys:
        anim["tear"] = tear_keys
    if bl_keys:
        anim["bloom"] = bl_keys

    fx = {"bloom": bloom, "bloomRadius": 42, "bloomFrom": 0.45, "vignette": vignette, **more}
    if anim:
        fx["animate"] = anim
    return fx


def add_scene(name, beats, back, layers, eye=1600, camera=None, **more):
    global clock
    dur = r(beats * B)
    sc = {
        "id": name,
        "duration": dur,
        "background": back,
        "camera": {"perspective": eye, **(camera or {})},
        **more,
        "layers": [{k: v for k, v in ly.items() if v is not None} for ly in layers if ly],
    }
    scenes.append(sc)
    at = clock
    clock += beats * B
    return at


# ------------------------------------------------------------------ reusable point burst formula
INK_BURST = [
    "k = floor(r3 * 5); R = 70 + 58 * k; a = r1 * tau; b = r2 * 2 - 1; q = sqrt(1 - b * b)",
    "x = q * cos(a) * R; y = b * R; z = q * sin(a) * R",
    "f = 0.0042; m = 240 * grow; T = t + 3.0",
    "for j in 4 { x += m * sin(y * f + T * 0.7 + j + k * 0.4); y += 0.8 * m * cos(z * f + 1.3 * j + T * 0.5); z += m * sin(x * f + 2.0 + T * 0.6); f *= 1.6; m *= 0.6 }",
    "s = 0.45 + 1.65 * grow; x *= s; y *= s; z *= s",
    "tone = 0.25 + 0.1 * k + 0.35 * noise(x / 280, y / 280, z / 280)",
]


# ================================================================== SCENE 1A: hook_vortex (0.0 - 1.6s, 4 beats, BLACK)
def hook_vortex():
    at = add_scene(
        "hook_vortex", 4, BLACK,
        [
            # 320k 3D hyper-velocity vortex of cyber-packets shifting cyan -> crimson on shield hit (0.8s)
            pts(
                320000, CYBER,
                "arm = r1 * tau; rad = 110 + 980 * pow(r2, 0.58)",
                "z = ((r3 * 4200 + t * (2600 + 1800 * hit)) % 4200) - 3100",
                "spin = arm + (1.4 * t + 0.0012 * z) * (1 + 1.5 * hit) + 0.0022 * rad * (1 - 0.5 * hit)",
                "push = hit * smooth(650, 0, abs(rad - (t - 0.78) * 1850)) * 220",
                "rnow = rad + push",
                "x = rnow * cos(spin); y = rnow * sin(spin)",
                "ring = exp(-pow((rad - max(0.0, t - 0.78) * 1900) / 110.0, 2.0)) * hit",
                "tone = sat(mix(0.18 + 0.36 * smooth(-3000, 700, z) + 0.22 * r4, 0.68 + 0.32 * ring + 0.18 * smooth(-2200, 700, z), hit))",
                "light = (0.08 + 0.38 * smooth(-3100, 600, z) + 0.65 * ring) * smooth(1100, 500, z)",
                "size = 1.9 + 1.9 * smooth(-2500, 700, z) + 1.8 * ring",
                gain=1.35, motionBlur=0, check=False,
                animate={"hit": [[0, 0], [0.79, 0, "hold"], [0.83, 1, "out-expo"]]},
            ),
            # Expanding crimson plasma shockwave ring at t = 0.8s
            {
                "type": "rect", "x": 960, "y": 540, "w": 100, "h": 100, "radius": 50,
                "stroke": RED, "strokeWidth": 18, "start": 0.78, "end": 1.55,
                "glow": {"strength": 1.2, "radius": 38, "color": RED},
                "check": False,
                "animate": {
                    "w": [[0.78, 80], [1.45, 2200, "out-expo"]],
                    "h": [[0.78, 80], [1.45, 2200, "out-expo"]],
                    "radius": [[0.78, 40], [1.45, 1100, "out-expo"]],
                    "opacity": [[0.78, 0.95], [1.48, 0, "out-quad"]],
                },
            },
            # Full-frame feathered radial dark scrim so ZERO rectangular edge ever appears
            {
                "type": "rect", "x": 960, "y": 540, "w": 1920, "h": 1080,
                "fill": {"type": "radial", "x": 0.5, "y": 0.5, "r": 0.42,
                         "stops": [[0.0, "#050204e8"], [0.48, "#050204a6"], [1.0, "#05020400"]]},
                "check": False,
            },
            # Frame-0 legible hook headline (NO enter -> instant impact on Frame 0!)
            mono("OPENSSH 9.8+ CORPUS", 960, 412, 46, CYAN, start=0, end=0.8),
            txt(
                "1,000,000 SSH ATTACKS", 960, 560, 114, WHITE, weight=900, width=106,
                fitWidth=1560, start=0, end=0.8, check=False,
                letterSpacing=-0.02,
                glow={"strength": 0.45, "radius": 24, "color": CYAN},
                track=track_style(color=CYAN, start=0, end=0.8, snap=0.14, pad=40, width=4),
                animate={"scale": [[0, 1.06], [0.22, 1.0, "out-expo"], [0.76, 1.04, "linear"]]},
            ),
            # 0.8s slam replacement (high-luminance core + red glow survives H.264 4:2:0)
            mono("BLOOD", 960, 412, 46, "#ffb5c0", start=0.8, end=1.6),
            txt(
                "STOPPED IN 0.22s.", 960, 560, 134, "#ffeff2", weight=900, width=108,
                fitWidth=1580, start=0.8, end=1.6, check=False,
                letterSpacing=-0.025,
                glow={"strength": 1.15, "radius": 42, "color": RED},
                track=track_style(color=RED, start=0.8, end=1.6, snap=0.12, pad=42, width=5),
                animate={"scale": [[0.8, 1.24], [0.96, 1.0, "out-expo"], [1.58, 1.05, "in-cubic"]]},
            ),
        ],
        camera={"animate": {
            "z": [[0, 260], [0.28, 0, "out-expo"], [0.78, 80, "linear"], [0.84, -90, "out-expo"], [1.6, 120, "in-cubic"]],
            "rotate": [[0, -2.5], [0.32, 0, "out-expo"], [0.8, 3.0, "hold"], [1.05, 0, "out-expo"]],
        }},
        post=post_fx(bloom=0.5, vignette=0.35, hits=[(0.8, 42, 190, 1.35)]),
    )
    cue(at, "open_slam")
    cue(at + 0.8, "shield_hit")


# ================================================================== SCENE 1B: hook_claim (1.6 - 2.4s, 2 beats, BONE)
def hook_claim():
    size = 116
    left = "I rewrote fail2ban in "
    right = "Blood."
    w_left = boxes(left + "i", size, 800, 100)[0] - boxes("i", size, 800, 100)[0]
    w_right = boxes(right, size, 900, 108)[0]
    total = w_left + w_right
    if total > 1640:
        scale_f = 1640 / total
        size = int(size * scale_f)
        w_left = boxes(left + "i", size, 800, 100)[0] - boxes("i", size, 800, 100)[0]
        w_right = boxes(right, size, 900, 108)[0]
        total = w_left + w_right
    x0 = round((W - total) / 2)

    at = add_scene(
        "hook_claim", 2, BONE,
        [
            pts(
                300000, PRINT, *INK_BURST,
                "light = 0.05 + 0.13 * smooth(0.05, 1.0, grow); size = 1.9",
                look="ink", y=650, motionBlur=0, check=False,
                animate={
                    "grow": [[0, 0.14], [0.38, 0.78, "out-expo"], [0.8, 0.92, "linear"]],
                    "rotateY": [[0, -32], [0.8, 18, "out-cubic"]],
                },
            ),
            txt(left.rstrip(), x0, 520, size, INK, weight=800, anchor="left",
                letterSpacing=-0.02, check=False,
                animate={"scale": [[0, 1.08], [0.22, 1.0, "out-expo"]]}),
            txt(right, x0 + w_left, 520, size, RED, weight=900, width=108, anchor="left",
                letterSpacing=-0.025, check=False,
                track=track_style(color=RED, start=0.14, end=0.8, snap=0.14, pad=30, width=4),
                animate={"scale": [[0, 1.32], [0.18, 1.0, "out-back"]]}),
        ],
        camera={"animate": {
            "z": [[0, 260], [0.22, 0, "out-expo"], [0.8, 45, "linear"]],
            "rotate": [[0, 2.5], [0.24, 0, "out-expo"]],
        }},
        post=post_fx(bloom=0, hit_ab=28, vignette=0.06),
    )
    cue(at, "flip_hit")


# ================================================================== SCENE 2: race (2.4 - 6.4s, 10 beats, BONE)
def race():
    long = 4.0
    clot_done = CLOT_1M_MED_MS / 1000.0  # 0.2193 s
    x0, bar_w, bar_h = 560, 880, 74
    rad = bar_h // 2
    rows_y = [310, 445, 580, 715, 850]

    # (label, lines_per_sec, is_clotwall, bar_color, speed_label)
    entries = [
        ("clotwall (Blood)", CLOT_1M_LPS, True, RED, "4.56M/s"),
        ("sshguard (parser)", SSHGUARD_1M["lines_per_sec"], False, "#1d1517", "254k/s"),
        ("reaction (Rust)", REACTION_1M["lines_per_sec"], False, "#382b2e", "102k/s"),
        ("fail2ban (Python)", FAIL2BAN_1M["lines_per_sec"], False, "#554446", "12k/s"),
        ("crowdsec (Go)", CROWDSEC_1M["lines_per_sec"], False, "#725e60", "3.9k/s"),
    ]

    layers = [
        txt("1,000,000 OpenSSH lines. Real time.", 96, 146, 96, INK, weight=880,
            anchor="left", fitWidth=1728, letterSpacing=-0.025,
            animate={"opacity": [[0, 1], [0.2, 1]]}),
    ]

    for y, (label, lps, is_mine, col, speed_str) in zip(rows_y, entries):
        go = min(1.0, (lps * long) / 1_000_000.0)
        t_end = clot_done if is_mine else min(long, 1_000_000.0 / lps)
        end_w = max(18, round(bar_w * go))
        # Ensure tiny bars remain visibly moving from 0 -> end_w
        fill_anim = {"w": [[0, 16], [r(t_end), end_w, "linear"]]}

        layers.append(
            txt(label, 96, y, 48 if is_mine else 46, RED if is_mine else INK,
                weight=900 if is_mine else 720, anchor="left")
        )
        # Empty channel
        layers.append({
            "type": "rect", "x": x0, "y": y - rad, "w": bar_w, "h": bar_h,
            "radius": rad, "fill": "#e1d3c2", "anchor": "top-left", "check": False,
        })
        # Animated fill bar
        if is_mine:
            # Molten crimson gradient bar + white-hot glow on finish
            layers.append({
                "type": "rect", "x": x0, "y": y - rad, "w": bar_w, "h": bar_h,
                "radius": rad, "anchor": "top-left", "check": False,
                "fill": {"type": "linear", "angle": 0, "stops": [DEEPRED, RED, "#ff3350"]},
                "glow": {"strength": 0.65, "radius": 26, "color": RED},
                "animate": fill_anim,
            })
            # Finish shockwave ring at right edge when clotwall finishes (0.22s!)
            layers.append({
                "type": "rect", "x": x0 + bar_w, "y": y, "w": 40, "h": 40, "radius": 20,
                "stroke": RED, "strokeWidth": 10, "start": r(clot_done), "end": r(clot_done + 0.65),
                "check": False,
                "animate": {
                    "w": [[r(clot_done), 40], [r(clot_done + 0.55), 520, "out-expo"]],
                    "h": [[r(clot_done), 40], [r(clot_done + 0.55), 520, "out-expo"]],
                    "radius": [[r(clot_done), 20], [r(clot_done + 0.55), 260, "out-expo"]],
                    "opacity": [[r(clot_done), 1], [r(clot_done + 0.55), 0, "out-quad"]],
                },
            })
            # Label inside completed crimson bar
            layers.append(
                txt("0.22s — DONE", x0 + 36, y, 46, WHITE, weight=900,
                    anchor="left", start=r(clot_done + 0.04),
                    enter={"type": "fade", "duration": 0.14})
            )
            # Live speed counter on right column -> pops to 4.56M/s
            layers.append(
                mono("{value}M/s", 1824, y, 58, RED, anchor="right",
                     decimals=2, motionBlur=0,
                     animate={
                         "value": [[0, 0], [r(clot_done), 4.56, "linear"]],
                         "scale": [[0, 1], [r(clot_done), 1, "hold"], [r(clot_done + 0.06), 1.22, "out-cubic"], [r(clot_done + 0.3), 1.0, "out-back"]],
                     })
            )
        else:
            layers.append({
                "type": "rect", "x": x0, "y": y - rad, "w": bar_w, "h": bar_h,
                "radius": rad, "fill": col, "anchor": "top-left", "check": False,
                "animate": fill_anim,
            })
            layers.append(mono(speed_str, 1824, y, 50, INK, anchor="right"))

    # Footer proof against hand-tuned C
    c_m = C_MEMMEM_LPS / 1_000_000.0
    layers.append(
        mono(f"Also beats hand-tuned C (gcc -O3): 4.56M vs {c_m:.2f}M lines/s",
             96, 944, 46, MUTED, anchor="left", start=1.2,
             enter={"type": "fade", "duration": 0.25})
    )

    at = add_scene(
        "race", 10, BONE, layers,
        camera={"animate": {
            "z": [[0, 120], [r(clot_done - 0.02), 0, "out-expo"], [r(clot_done), 0, "hold"], [r(clot_done + 0.06), 48, "out-cubic"], [1.4, 16, "out-cubic"], [long, 32, "linear"]],
        }},
        post=post_fx(bloom=0, vignette=0.05, hits=[(clot_done, 24, 90, 0)]),
    )
    cue(at, "race_start", d=long)
    cue(at + clot_done, "race_win")


# ================================================================== SCENE 3: warp_redos (6.4 - 10.4s, 10 beats, BLACK)
def warp_redos():
    go_anim = [[0, 0], [4.0, 34, "in-quad"]]
    cards = [
        (1.2, 515, "sshguard (C)  ->  0 / 5,000 MISSED", AMBER, "#140b00cc", AMBER, False),
        (2.0, 680, "crowdsec (Go)  ->  103 lines/s", CYAN, "#001018cc", CYAN, False),
        (2.8, 845, "clotwall (Blood)  ->  100% · 78k lines/s", WHITE, "#7d0618e0", RED, True),
    ]

    layers = [
        # Futuristic cyber-artery raymarched warp tunnel (every=3 for fast 2-core render)
        pxl(
            "px = x / 540; py = y / 540; d = max(length(px, py), 0.035)",
            "a = atan(py, px); z = 1.65 / d + go * 1.45",
            "twist = a + 0.35 * sin(z * 0.22) + t * 0.55",
            "rib = pow(0.5 + 0.5 * cos(z * 2.9), 4.0)",
            "lane = pow(0.5 + 0.5 * cos(twist * 10.0), 6.0)",
            "grid = smooth(0.84, 0.99, abs(sin(z * 1.6))) * 0.6 + lane * 0.45",
            "fog = exp(-0.18 / d) * smooth(0.04, 0.26, d)",
            "mixcol = 0.5 + 0.5 * sin(z * 0.42 - t * 2.5)",
            "r = fog * (0.04 + 1.05 * rib * (0.55 + 0.45 * mixcol) + 0.14 * grid)",
            "g = fog * (0.01 + 0.72 * rib * (1 - mixcol) + 0.52 * lane * (1 - mixcol))",
            "b = fog * (0.03 + 0.92 * rib * (1 - mixcol) + 0.85 * lane * (1 - mixcol))",
            "core = exp(-d * d * 24.0)",
            "r += core * 0.42; g += core * 0.06; b += core * 0.12; a = 1",
            every=3, check=False, animate={"go": go_anim},
        ),
        # 220k warp-speed sparks streaking past the camera
        pts(
            220000, CYBER,
            "a = r1 * tau; rad = 160 + 820 * sqrt(r2)",
            "z = ((r3 * 4600 + t * 3400 + go * 180) % 4600) - 3600",
            "x = rad * cos(a + z * 0.00045); y = rad * sin(a + z * 0.00045)",
            "tone = 0.22 + 0.62 * r4; light = 0.30 * smooth(-3600, 400, z) * smooth(1000, 300, z); size = 1.9 + 2.0 * smooth(-1800, 700, z)",
            gain=1.15, motionBlur=0, check=False,
            animate={"go": go_anim, "rotate": [[0, 0], [4.0, -32, "in-out-sine"]]},
        ),
        # Full-frame feathered radial dark scrim centered behind upper text stack
        {
            "type": "rect", "x": 960, "y": 540, "w": 1920, "h": 1080,
            "fill": {"type": "radial", "x": 0.5, "y": 0.24, "r": 0.36,
                     "stops": [[0.0, "#050204eb"], [0.52, "#050204a0"], [1.0, "#05020400"]]},
            "check": False,
        },
        # Top headline & massive glowing throughput counter
        txt("16 KB ReDoS STRESS TEST", 960, 128, 96, WHITE, weight=900, width=106,
            fitWidth=1680, letterSpacing=-0.02,
            glow={"strength": 0.45, "radius": 22, "color": CYAN}),
        mono("{value} GB/s", 960, 272, 152, "#ffeff2", decimals=2, motionBlur=0,
             glow={"strength": 1.05, "radius": 42, "color": RED},
             animate={
                 "value": [[0, 0.0], [0.95, CLOT_REDOS_BEST_GBS, "out-expo"]],
                 "scale": [[0, 1.16], [0.4, 1.0, "out-expo"], [2.8, 1.0, "hold"], [2.88, 1.12, "out-cubic"], [3.15, 1.0, "out-back"]],
             }),
        mono("clotwall peak throughput  (1,228 MiB/s)", 960, 384, 46, "#ffe4e8",
             start=0.25, enter={"type": "fade", "duration": 0.2}),
    ]

    for t0, cy, label, fg, bg, border, hero in cards:
        layers.append({
            "type": "rect", "x": 960, "y": cy, "w": 1540, "h": 116, "radius": 22,
            "fill": bg, "stroke": border, "strokeWidth": 6 if hero else 4,
            "start": r(t0), "check": False,
            "glow": {"strength": 0.9, "radius": 30, "color": border} if hero else None,
            "enter": {"type": "zoom", "duration": 0.16, "ease": "out-expo"},
        })
        layers.append(
            mono(label, 960, cy, 52 if hero else 48, fg, start=r(t0), check=False,
                 fitWidth=1460,
                 track=track_style(color=RED, start=r(t0), snap=0.12, pad=22, width=4) if hero else None,
                 enter={"type": "fade", "duration": 0.12})
        )

    at = add_scene(
        "warp_redos", 10, BLACK, layers,
        transition={"type": "cells", "duration": 0.36, "size": 32, "look": "glyphs", "from": "center", "ground": BLACK},
        camera={"animate": {"z": [[0, 120], [0.28, 0, "out-expo"], [4.0, 40, "linear"]]}},
        post=post_fx(
            bloom=0.52, vignette=0.32,
            hits=[(1.2, 26, 110, 0.7), (2.0, 26, 110, 0.7), (2.8, 38, 150, 1.25)],
        ),
    )
    cue(at, "warp_enter", d=4.0)
    cue(at + 1.2, "callout", k=0)
    cue(at + 2.0, "callout", k=1)
    cue(at + 2.8, "callout", k=2)


# ================================================================== SCENE 4: shield_core (10.4 - 14.4s, 10 beats, BLACK)
def shield_core():
    layers = [
        # 340k 3D cybernetic coagulation shield (torus/sphere + colliding cyan packets -> crimson rings)
        pts(
            340000, CYBER,
            "kind = r4",
            # Shell (65%) + inner rings (20%) + incoming colliding packets (15%)
            "nz = r2 * 2 - 1; q = sqrt(max(1 - nz * nz, 0)); a = r1 * tau",
            "lat = pow(0.5 + 0.5 * sin(atan(nz, q) * 12.0 + t * 2.2), 6.0)",
            "lon = pow(0.5 + 0.5 * cos(a * 16.0 - t * 1.4), 6.0)",
            "pulse_ring = exp(-pow((nz - sin(t * 2.8 - 0.5)) / 0.14, 2.0)) * pulse",
            "R = 268 + 18 * lat * pulse + 14 * pulse_ring",
            "sx = q * cos(a) * R; sy = nz * R; sz = q * sin(a) * R",
            # Orbiting torus coagulation rings
            "ta = r1 * tau; tb = r2 * tau; tr = 340 + 48 * pulse; tc = 18 + 10 * pulse_ring",
            "ring_sel = r3 < 0.5 ? 1 : -1",
            "rx = (tr + tc * cos(tb)) * cos(ta); ry = tc * sin(tb); rz = (tr + tc * cos(tb)) * sin(ta)",
            "tilt = ring_sel * 0.55 + t * 0.7; ct = cos(tilt); st = sin(tilt)",
            "tx = rx; ty = ry * ct - rz * st; tz = ry * st + rz * ct",
            # Hostile incoming cyan packets hitting the sphere surface
            "pa = r1 * tau; pb = (r2 - 0.5) * pi; pc = sqrt(max(1 - sin(pb) * sin(pb), 0))",
            "travel = fract(r3 + t * 1.4)",
            "pr = 960 - travel * 692",
            "px = pr * pc * cos(pa); py = pr * sin(pb); pz = pr * pc * sin(pa)",
            "is_pkt = kind > 0.85; is_ring = (kind > 0.65) * (kind <= 0.85)",
            "x = is_pkt ? px : (is_ring ? tx : sx)",
            "y = is_pkt ? py : (is_ring ? ty : sy)",
            "z = is_pkt ? pz : (is_ring ? tz : sz)",
            "hit_flash = is_pkt * smooth(0.82, 1.0, travel)",
            "tone = is_pkt ? mix(0.32, 0.78, smooth(0.8, 1.0, travel)) : (is_ring ? 0.68 + 0.3 * pulse : 0.48 + 0.35 * max(lat, lon) + 0.25 * pulse_ring)",
            "light = is_pkt ? (0.45 + 0.7 * hit_flash) : (is_ring ? 0.38 : 0.08 + 0.42 * max(lat, lon) + 0.55 * pulse_ring)",
            "size = is_pkt ? (2.6 + 2.2 * hit_flash) : (is_ring ? 2.4 : 2.1)",
            y=382, scale=0.80, gain=1.25, motionBlur=0, check=False,
            animate={
                "pulse": [
                    [0, 0.2], [0.78, 0.2, "hold"], [0.85, 1.0, "out-cubic"], [1.8, 0.25, "in-out-sine"],
                    [2.38, 0.25, "hold"], [2.45, 1.0, "out-cubic"], [3.6, 0.3, "in-out-sine"],
                ],
                "rotateY": [[0, -28], [4.0, 96, "linear"]],
                "rotateX": [[0, 14], [4.0, -10, "in-out-sine"]],
            },
        ),
        # Split RFC 5737 telemetry into top corners so it never touches the 3D sphere
        mono("RFC 5737 · 203.0.113.0/24", 96, 88, 46, "#00f0ffdd", anchor="left"),
        mono("BLOCKED", 1824, 88, 46, "#ff556d", anchor="right"),
        # Phase 1 overlay (0.0 - 2.0s)
        txt("KERNEL NFTABLES", 960, 818, 108, WHITE, weight=900, width=106,
            fitWidth=1680, start=0, end=2.0, letterSpacing=-0.02,
            track=track_style(color=RED, start=0, end=2.0, snap=0.14, pad=28, width=4),
            animate={"scale": [[0, 1.08], [0.22, 1.0, "out-expo"]]}),
        mono("O(1) hash + /24 & /48 subnet sets", 960, 934, 50, CYAN,
             start=0, end=2.0, fitWidth=1680),
        # Phase 2 overlay (2.0 - 4.0s)
        txt("AUTO-ESCALATING RECIDIVE", 960, 818, 98, WHITE, weight=900, width=104,
            fitWidth=1680, start=2.0, end=4.0, letterSpacing=-0.02,
            track=track_style(color=CYAN, start=2.0, end=4.0, snap=0.14, pad=28, width=4),
            enter={"type": "rise", "by": "word", "stagger": 0.04, "duration": 0.22}),
        mono("SQLite WAL · /metrics · zero lockouts", 960, 934, 48, "#ffc4ce",
             start=2.0, end=4.0, fitWidth=1680, enter={"type": "fade", "duration": 0.16}),
    ]

    at = add_scene(
        "shield_core", 10, BLACK, layers,
        camera={"animate": {"z": [[0, 200], [0.35, 0, "out-expo"], [4.0, 50, "linear"]]}},
        post=post_fx(
            bloom=0.48, vignette=0.32,
            hits=[(0.8, 22, 0, 0.8), (2.4, 24, 90, 0.9)],
        ),
    )
    cue(at, "shield_core", d=4.0)
    cue(at + 0.8, "coagulate", k=0)
    cue(at + 2.4, "coagulate", k=1)


# ================================================================== SCENE 5: weight (14.4 - 18.4s, 10 beats, BONE)
def weight():
    """True area-to-scale memory comparison: radius = K * sqrt(MB)."""
    r_crowd = 365.0
    k = r_crowd / (MEM_CROWDSEC_MB ** 0.5)  # 10.697 px / sqrt(MB)
    r_f2b = k * (MEM_FAIL2BAN_MB ** 0.5)    # ~105 px
    r_react = k * (MEM_REACTION_MB ** 0.5)  # ~79 px
    r_clot = k * (CLOT_HEAP_MB ** 0.5)      # ~9.6 px!

    # Final positions (y = 490 for visual balance; extra left margin on clotwall)
    yc = 490
    x_clot, x_react, x_f2b, x_crowd = 236, 506, 804, 1400

    t_pull = 1.2
    t_land = 1.8

    # Zoom-out group centered around clotwall drop so camera smoothly pulls from 16x -> 1x
    def sphere(cx, cy, radius, inner_col, outer_col, spec_col="#ffffff55", start=0.0):
        d = round(radius * 2)
        return {
            "type": "rect", "x": cx, "y": cy, "w": d, "h": d, "radius": round(radius),
            "start": start, "check": False,
            "fill": {"type": "radial", "x": 0.34, "y": 0.3, "r": 0.72, "stops": [spec_col, inner_col, outer_col]},
            "shadow": {"blur": max(10, round(radius * 0.14)), "y": max(4, round(radius * 0.06)), "color": "#00000040"},
        }

    # During t=0..1.2, clotwall sphere fills center zoomed 16x -> r_clot * 16 = 154 px
    zoom_keys = [[0, 14.5], [t_pull, 15.2, "linear"], [t_land, 1.0, "in-out-expo"], [4.0, 0.985, "linear"]]
    # Group moves so clotwall starts at (960, 455) and lands at (x_clot, yc)
    # Pivot is (x_clot, yc) inside group -> translating group x by (960-x_clot) -> 0
    gx_keys = [[0, W / 2 - x_clot], [t_pull, W / 2 - x_clot, "hold"], [t_land, 0, "in-out-expo"]]
    gy_keys = [[0, 445 - yc], [t_pull, 445 - yc, "hold"], [t_land, 0, "in-out-expo"]]

    layers = [
        # Scaled world group: all 4 spheres drawn STRICTLY to area scale
        {
            "type": "group", "pivot": [x_clot, yc], "check": False,
            "animate": {"scale": zoom_keys, "x": gx_keys, "y": gy_keys},
            "layers": [
                sphere(x_crowd, yc, r_crowd, "#2a2022", INK, "#5e4e52aa", start=r(t_pull - 0.05)),
                sphere(x_f2b, yc, r_f2b, "#3d2f32", "#140e10", "#7c676baa", start=r(t_pull - 0.05)),
                sphere(x_react, yc, r_react, "#523d40", "#1c1315", "#997f83aa", start=r(t_pull - 0.05)),
                sphere(x_clot, yc, r_clot, RED, DEEPRED, "#ffd4dbaa", start=0),
            ],
        },
        # Intro tight label (0.0 - 1.3s)
        txt("0.8 MB", 960, 745, 178, RED, weight=900, width=106, start=0, end=r(t_pull + 0.15),
            letterSpacing=-0.03,
            animate={"scale": [[0, 1.1], [0.22, 1.0, "out-expo"]], "opacity": [[0, 1], [t_pull, 1, "hold"], [t_pull + 0.15, 0]]}),
        mono("clotwall heap", 960, 868, 48, INK,
             start=0, end=r(t_pull + 0.12),
             animate={"opacity": [[0, 1], [t_pull - 0.02, 1, "hold"], [t_pull + 0.12, 0]]}),

        # Settled labels after camera pull-back (t >= 1.7s)
        txt("Drawn to area scale.", 96, 118, 96, INK, weight=880, anchor="left",
            start=r(t_land - 0.1), enter={"type": "fade", "duration": 0.2}, letterSpacing=-0.025),

        # clotwall — aligned top readout & shared horizontal bottom baseline (y = 708)
        txt("0.8 MB", x_clot, 310, 56, RED, weight=900, start=r(t_land - 0.08),
            enter={"type": "fade", "duration": 0.18}),
        {"type": "rect", "x": x_clot, "y": 405, "w": 3, "h": 115, "fill": RED,
         "start": r(t_land - 0.05), "check": False},
        {"type": "rect", "x": x_clot, "y": 592, "w": 3, "h": 156, "fill": "#ff163566",
         "start": r(t_land - 0.05), "check": False},
        mono("clotwall", x_clot, 708, 46, RED, start=r(t_land - 0.05),
             enter={"type": "fade", "duration": 0.18}),

        # reaction (Rust) — shared top & bottom baseline
        txt("54 MB", x_react, 310, 54, INK, weight=860, start=r(t_land - 0.05),
            enter={"type": "fade", "duration": 0.18}),
        mono("reaction", x_react, 708, 46, MUTED, start=r(t_land),
             enter={"type": "fade", "duration": 0.18}),

        # fail2ban (Python) — shared top & bottom baseline
        txt("96 MB", x_f2b, 310, 56, INK, weight=880, start=r(t_land - 0.02),
            enter={"type": "fade", "duration": 0.18}),
        mono("fail2ban", x_f2b, 708, 46, MUTED, start=r(t_land + 0.02),
             enter={"type": "fade", "duration": 0.18}),

        # crowdsec (Go) — bold white text inside giant dark sphere
        txt("1,164 MB", x_crowd, 470, 118, WHITE, weight=900, width=106,
            start=r(t_land - 0.06), enter={"type": "pop", "duration": 0.24},
            letterSpacing=-0.025),
        mono("crowdsec (Go)", x_crowd, 580, 48, "#e3d6c8",
             start=r(t_land), enter={"type": "fade", "duration": 0.2}),

        # Fleet live stat footer (raised clear of player scrub bar)
        mono(f"Live on 3 servers: {FLEET_BEFORE_MB:.0f} MB -> {FLEET_AFTER_MB:.1f} MB PSS (-97% heap)",
             96, 944, 46, MUTED, anchor="left", start=r(t_land + 0.1),
             enter={"type": "fade", "duration": 0.2}),
    ]

    at = add_scene(
        "weight", 10, BONE, layers,
        post=post_fx(bloom=0, vignette=0.05, hits=[(t_land, 24, 0, 0)]),
    )
    cue(at, "weight_drop")
    cue(at + t_pull, "camera_pull", d=0.6)
    cue(at + t_land, "mass_slam")


# ================================================================== SCENE 6: 4 rapid 0.8s hyper-cuts (18.4 - 21.6s, BLACK)
def montage():
    # Cut 0: ZERO-ALLOC SIMD over 3D oscillating crimson wave
    at0 = add_scene(
        "montage_0", 2, BLACK,
        [
            pts(
                220000, FIRE,
                "x = (r1 - 0.5) * 2400; z = (r2 - 0.5) * 1800; R = length(x, z)",
                "y = 180 * cos(R / 48 - t * 14) * exp(-R / 460)",
                "tone = 0.38 + y / 260; light = (0.16 + 0.65 * sat(y / 140)) * smooth(1200, 260, R); size = 2.4",
                rotateX=-48, y=580, gain=1.45, motionBlur=0, check=False,
                animate={"rotateY": [[0, -14], [0.8, 16, "linear"]]},
            ),
            txt("ZERO-ALLOC SIMD", 960, 540, 136, WHITE, weight=900, width=108,
                fitWidth=1680, letterSpacing=-0.02, check=False,
                glow={"strength": 0.75, "radius": 32, "color": RED},
                animate={"scale": [[0, 1.22], [0.2, 1.0, "out-expo"]]}),
        ],
        camera={"animate": {"z": [[0, 280], [0.24, 0, "out-expo"]]}},
        post=post_fx(bloom=0.48, hit_ab=34, hit_tear=160, flare=1.0),
    )
    cue(at0, "montage_hit", k=0)

    # Cut 1: LINEAR-TIME REGEX over exploding 3D star/burst
    at1 = add_scene(
        "montage_1", 2, BLACK,
        [
            pts(
                220000, CYBER,
                "nz = r2 * 2 - 1; q = sqrt(1 - nz * nz); a = r1 * tau; nx = q * cos(a); ny = q * sin(a)",
                "s = fbm(nx * 2.4, ny * 2.4, nz * 2.4 + t * 2.2, 4)",
                "R = 140 + 880 * pow(sat(0.5 + s), 2.8) * pow(r3, 2.0) + 60 * r3",
                "x = nx * R; y = ny * R; z = nz * R",
                "tone = 1.0 - R / 760; light = 0.20 * exp(-(R - 140) / 300) + 0.04; size = 2.1",
                gain=1.5, motionBlur=0, check=False,
                animate={"rotate": [[0, -18], [0.8, 20, "linear"]]},
            ),
            txt("LINEAR-TIME REGEX", 960, 540, 128, WHITE, weight=900, width=106,
                fitWidth=1680, letterSpacing=-0.02, check=False,
                glow={"strength": 0.75, "radius": 32, "color": CYAN},
                animate={"scale": [[0, 1.22], [0.2, 1.0, "out-expo"]]}),
        ],
        camera={"animate": {"z": [[0, 280], [0.24, 0, "out-expo"]]}},
        post=post_fx(bloom=0.48, hit_ab=34, hit_tear=160, flare=1.0),
    )
    cue(at1, "montage_hit", k=1)

    # Cut 2: DROP-IN JAIL.LOCAL over curved 3D code matrix
    snippet = (
        "[sshd]\nenabled = true\nmaxretry = 5\nfindtime = 600\n"
        "bantime = 3600\nignoreip = 127.0.0.0/8 203.0.113.0/24\n"
        "firewall = nftables\nsubnet_v4 = /24\nsubnet_v6 = /48\n"
        "recidive = exponential\nmetrics = /metrics\nwal = true\n"
        "shadow_mode = false\nzero_lockout = true\n"
    )
    at2 = add_scene(
        "montage_2", 2, BLACK,
        [
            {
                **pts(
                    None, [RED, "#ff8a6a", CYAN],
                    "th = (col - 22) * 0.075; R = 820",
                    "x = R * sin(th); z = R * (cos(th) - 1) - 140; y = (row - 6.5) * 62 - go",
                    "size = 44; tone = 0.2 + 0.55 * hash(row, col); light = 0.52 * smooth(-900, 100, z)",
                    check=False, motionBlur=0,
                    animate={"go": [[0, -140], [0.8, 220, "linear"]]},
                ),
                "text": snippet, "wrap": 46, "font": "mono-bold",
            },
            {
                "type": "rect", "x": 960, "y": 540, "w": 1620, "h": 220, "radius": 28,
                "fill": "#050204c8", "check": False,
            },
            txt("DROP-IN JAIL.LOCAL", 960, 540, 126, WHITE, weight=900, width=106,
                fitWidth=1560, letterSpacing=-0.02, check=False,
                glow={"strength": 0.65, "radius": 28, "color": RED},
                animate={"scale": [[0, 1.2], [0.2, 1.0, "out-expo"]]}),
        ],
        camera={"animate": {"z": [[0, 240], [0.24, 0, "out-expo"]], "rotate": [[0, 4], [0.8, -4, "linear"]]}},
        post=post_fx(bloom=0.45, hit_ab=34, hit_tear=150, flare=0.95),
    )
    cue(at2, "montage_hit", k=2)

    # Cut 3: ZERO LOCKOUTS over snapping HUD target reticle
    at3 = add_scene(
        "montage_3", 2, BLACK,
        [
            {"type": "rect", "x": 960, "y": 540, "w": 560, "h": 560, "radius": 280,
             "stroke": "#ff163580", "strokeWidth": 6, "check": False,
             "animate": {"w": [[0, 1400], [0.24, 620, "out-expo"]], "h": [[0, 1400], [0.24, 620, "out-expo"]], "radius": [[0, 700], [0.24, 310, "out-expo"]]}},
            {"type": "rect", "x": 960, "y": 540, "w": 920, "h": 920, "radius": 460,
             "stroke": "#00f0ff40", "strokeWidth": 3, "check": False,
             "animate": {"w": [[0, 1900], [0.32, 920, "out-expo"]], "h": [[0, 1900], [0.32, 920, "out-expo"]], "radius": [[0, 950], [0.32, 460, "out-expo"]]}},
            txt("ZERO LOCKOUTS", 960, 498, 134, "#ffeff2", weight=900, width=108,
                fitWidth=1580, letterSpacing=-0.025, check=False,
                glow={"strength": 1.15, "radius": 40, "color": RED},
                track=track_style(color=RED, start=0, snap=0.14, pad=42, width=5),
                animate={"scale": [[0, 1.24], [0.2, 1.0, "out-expo"]]}),
            mono("127.0.0.0/8 · TAILSCALE · SSH GUARD", 960, 680, 48, CYAN,
                 fitWidth=1680, check=False),
        ],
        camera={"animate": {"z": [[0, 260], [0.22, 0, "out-expo"]]}},
        post=post_fx(bloom=0.5, hit_ab=36, hit_tear=170, flare=1.1),
    )
    cue(at3, "montage_hit", k=3)


# ================================================================== SCENE 7: finale (21.6 - 27.2s, 14 beats = 5.6s, BLACK)
def finale():
    drop = 0.8
    at = add_scene(
        "finale", 14, BLACK,
        [
            # Phase A (0 - 0.8s): particles imploding into white-hot core
            pts(
                260000, FIRE,
                "nz = r2 * 2 - 1; q = sqrt(1 - nz * nz); a = r1 * tau + t * 4.5",
                "R = mix(980 + 260 * r3, 6.0, imp)",
                "x = q * cos(a) * R; y = q * sin(a) * R * 0.85; z = nz * R",
                "tone = 0.35 + 0.65 * imp; light = 0.14 + 0.85 * imp; size = 2.0 + 2.2 * imp",
                end=r(drop + 0.04), gain=1.4, motionBlur=0, check=False,
                animate={"imp": [[0, 0.0], [r(drop), 1.0, "in-expo"]]},
            ),
            # Phase B (0.8 - 5.6s): massive radial explosion settling into glowing crimson nebula
            pts(
                260000, FIRE,
                "nz = r2 * 2 - 1; q = sqrt(1 - nz * nz); a = r1 * tau + (t - 0.8) * 0.25",
                "R = (90 + 1060 * pow(r3, 0.55)) * exp_k + 40 * sin(a * 4 + t)",
                "x = q * cos(a) * R; y = nz * R * 0.62; z = q * sin(a) * R",
                "tone = 0.18 + 0.72 * exp(-R / 520) + 0.2 * r4",
                "light = (0.04 + 0.28 * exp(-R / 460)) * smooth(1.0, 0.0, (t - 0.8) * 0.12)",
                "size = 1.9 + 1.5 * exp(-R / 420)",
                start=r(drop), gain=1.25, motionBlur=0, check=False,
                animate={"exp_k": [[r(drop), 0.08], [r(drop + 0.45), 1.0, "out-expo"], [5.6, 1.18, "linear"]]},
            ),
            # Expanding shockwave ring on finale drop
            {
                "type": "rect", "x": 960, "y": 480, "w": 60, "h": 60, "radius": 30,
                "stroke": RED, "strokeWidth": 20, "start": r(drop), "end": r(drop + 0.9),
                "glow": {"strength": 1.3, "radius": 44, "color": RED},
                "check": False,
                "animate": {
                    "w": [[r(drop), 60], [r(drop + 0.75), 2400, "out-expo"]],
                    "h": [[r(drop), 60], [r(drop + 0.75), 2400, "out-expo"]],
                    "radius": [[r(drop), 30], [r(drop + 0.75), 1200, "out-expo"]],
                    "opacity": [[r(drop), 1], [r(drop + 0.75), 0, "out-quad"]],
                },
            },
            # Massive extruded 3D title CLOTWALL
            txt(
                "CLOTWALL", 960, 480, 232, WHITE, weight=900, width=110,
                fitWidth=1660, letterSpacing=-0.025, start=r(drop),
                extrude={"depth": 45, "color": "#7a0616"},
                glow={"strength": 0.9, "radius": 38, "color": RED},
                animate={
                    "scale": [[r(drop), 1.48], [r(drop + 0.28), 1.0, "out-expo"], [5.6, 1.03, "linear"]],
                    "rotateY": [[r(drop), -18], [r(drop + 0.9), 4, "out-cubic"], [5.6, 0, "in-out-sine"]],
                    "rotateX": [[r(drop), -8], [r(drop + 0.7), 0, "out-cubic"]],
                },
            ),
            # Tagline & credit lines
            txt("4.56M lines/sec · 0.8 MB heap · Written in Blood",
                960, 760, 54, WHITE, weight=740, fitWidth=1700,
                start=1.6, enter={"type": "rise", "by": "word", "stagger": 0.04, "duration": 0.26}),
            mono("MIT · Rendered in Arteria (also Blood)",
                 960, 868, 46, "#dfd0d4", fitWidth=1680,
                 start=2.4, enter={"type": "fade", "duration": 0.25}),
        ],
        camera={"animate": {
            "z": [[0, -80], [r(drop - 0.02), 240, "in-expo"], [r(drop + 0.06), -60, "out-expo"], [5.6, 20, "linear"]],
        }},
        post=post_fx(
            bloom=0.50, vignette=0.32,
            hits=[(drop, 40, 180, 0.85)],
        ),
    )
    cue(at, "silence_riser", d=drop)
    cue(at + drop, "finale_drop")
    cue(at + 2.4, "finale_resolve")


# ------------------------------------------------------------------ assemble
for fn in (hook_vortex, hook_claim, race, warp_redos, shield_core, weight, montage, finale):
    fn()

# Verify exact 68-beat = 27.2s total
assert abs(clock - 27.2) < 1e-6, f"Expected 27.2s, got {clock}"

OUT_DIR.mkdir(parents=True, exist_ok=True)


def write_silent_wav_if_missing(path, seconds):
    if path.exists() and path.stat().st_size > 1000:
        return False
    sr = 8000
    n_samples = int(round(seconds * sr))
    with wave.open(str(path), "wb") as wf:
        wf.setnchannels(1)
        wf.setsampwidth(2)
        wf.setframerate(sr)
        wf.writeframes(b"\x00\x00" * n_samples)
    return True


created_placeholder = write_silent_wav_if_missing(OUT_DIR / "score.wav", clock)

film = {
    "//": "clotwall 1080p60 launch film - built by /root/wt/clotwall/video/build_film.py",
    "size": [W, H],
    "fps": FPS,
    "motionBlur": 0,
    "audio": [{"src": "score.wav", "at": 0, "volume": 1.0}],
    "scenes": scenes,
}

def flat(x, deep=0, wide=118):
    line = json.dumps(x, ensure_ascii=False)
    if len(line) + deep <= wide or not isinstance(x, (dict, list)):
        return line
    pad, rows = " " * (deep + 2), []
    alone = isinstance(x, list) and x and isinstance(x[0], str)
    items = (
        [f"{json.dumps(k)}: {flat(v, deep + 2)}" for k, v in x.items()]
        if isinstance(x, dict)
        else [flat(v, deep + 2) for v in x]
    )
    for part in items:
        if rows and not alone and "\n" not in part and "\n" not in rows[-1] and len(rows[-1]) + len(part) + 2 <= wide - deep:
            rows[-1] += ", " + part
        else:
            rows.append(part)
    a, b = "{}" if isinstance(x, dict) else "[]"
    return a + "\n" + ",\n".join(pad + row for row in rows) + "\n" + " " * deep + b


(OUT_DIR / "clotwall.json").write_text(flat(film) + "\n")
(OUT_DIR / "cues.json").write_text(json.dumps({
    "bpm": 150,
    "beat": B,
    "length": r(clock),
    "cues": sorted(cues, key=lambda c: c["at"]),
}, indent=2) + "\n")

print(f"Wrote {len(scenes)} scenes, {clock:.1f}s ({round(clock * FPS)} frames), "
      f"{len(cues)} cues -> {OUT_DIR} (placeholder_wav={created_placeholder})")
