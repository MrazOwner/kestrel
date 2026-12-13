#!/usr/bin/env python3
"""kestrel-menu - interactive console for kestrel.

Live actions: service start/stop/restart/enable/disable/install, applying
config profiles through a systemd drop-in, live daemon status from the control
socket, colour schemes and graphics mode. Update and rollback are still mocked.
Custom ANSI renderer with truecolor / 256 / 16 / NO_COLOR fallbacks, framed
cards, pixel-art logo (half blocks or kitty graphics), responsive wordmark.

Run:  python3 tools/kestrel-menu.py            (interactive)
      python3 tools/kestrel-menu.py --art      (print the logo art)
      python3 tools/kestrel-menu.py --dump main|versions|update|configs|about
"""

from __future__ import annotations

import base64
import fcntl
import json
import random
import math
import os
import re
import select
import shutil
import signal
import struct
import subprocess
import sys
import termios
import time
import unicodedata

# Optional generated art from tools/art/build_art.py (PIL only at build time).
SCRIPT_DIR = os.path.dirname(os.path.realpath(__file__))
sys.path.insert(0, SCRIPT_DIR)
try:
    import kestrel_art as ART_MODULE
except Exception:  # keep the procedural fallback when the generator was not run
    ART_MODULE = None

KITTY_IMAGE = os.path.join(SCRIPT_DIR, "art", "kestrel-tight.png")


def kitty_supported():
    """True when the terminal speaks the kitty graphics protocol."""
    flag = os.environ.get("KESTREL_MENU_KITTY", "").lower()
    if flag in ("0", "false", "no"):
        return False
    if flag in ("1", "true", "yes"):
        return True
    if os.environ.get("KITTY_WINDOW_ID"):
        return True
    term = os.environ.get("TERM", "").lower()
    prog = os.environ.get("TERM_PROGRAM", "").lower()
    return "kitty" in term or prog in ("wezterm", "ghostty", "kitty")


def kitty_transmit_data(data, image_id, chunk=4096):
    payload = base64.b64encode(data).decode("ascii")
    seqs = []
    for start in range(0, len(payload), chunk):
        part = payload[start:start + chunk]
        more = 1 if start + chunk < len(payload) else 0
        seqs.append(f"\x1b_Ga=t,f=100,i={image_id},q=2,m={more};{part}\x1b\\")
    return "".join(seqs)


# ---------------------------------------------------------------------------
# Persistent menu state and runtime helpers
# ---------------------------------------------------------------------------

STATE_DIR = os.path.join(os.environ.get("XDG_CONFIG_HOME", os.path.expanduser("~/.config")),
                         "kestrel-menu")
STATE_PATH = os.path.join(STATE_DIR, "state.json")
TEST_DOMAINS_PATH = os.path.join(STATE_DIR, "domains.txt")
DEFAULT_TEST_DOMAINS = [
    "youtube.com",
    "www.youtube.com",
    "googlevideo.com",
    "soundcloud.com",
    "api-v2.soundcloud.com",
    "sndcdn.com",
    "discord.com",
    "gateway.discord.gg",
    "roblox.com",
    "www.roblox.com",
    "games.roblox.com",
    "thumbnails.roblox.com",
    "tr.rbxcdn.com",
    "github.com",
    "google.com",
    "cloudflare.com",
    "wikipedia.org",
    "reddit.com",
    "twitch.tv",
    "x.com",
    "instagram.com",
]

SCHEMES = {
    "amber":    {"accent": (232, 168, 74),  "hi": (250, 205, 120), "sel": (52, 44, 30)},
    "lavender": {"accent": (186, 156, 235), "hi": (216, 196, 255), "sel": (40, 34, 52)},
    "mint":     {"accent": (126, 200, 154), "hi": (176, 236, 196), "sel": (28, 46, 38)},
    "ice":      {"accent": (122, 186, 232), "hi": (172, 220, 250), "sel": (28, 40, 52)},
    "rose":     {"accent": (224, 142, 160), "hi": (250, 186, 200), "sel": (50, 32, 40)},
    "mono":     {"accent": (196, 196, 196), "hi": (236, 236, 236), "sel": (42, 42, 42)},
}


def load_state():
    try:
        with open(STATE_PATH, "r", encoding="utf-8") as fh:
            data = json.load(fh)
        return data if isinstance(data, dict) else {}
    except (OSError, ValueError):
        return {}


def save_state(state):
    try:
        os.makedirs(STATE_DIR, exist_ok=True)
        with open(STATE_PATH, "w", encoding="utf-8") as fh:
            json.dump(state, fh, indent=2, ensure_ascii=False)
            fh.write("\n")
    except OSError:
        pass


def find_kestrel():
    """Locate the kestrel binary: env override, PATH, then repo builds."""
    repo = os.path.dirname(os.path.realpath(__file__))
    candidates = [
        os.environ.get("KESTREL_BIN"),
        os.path.join(repo, "..", "build", "release", "kestrel"),
        os.path.join(repo, "..", "build", "debug", "kestrel"),
        shutil.which("kestrel"),
    ]
    for candidate in candidates:
        if candidate and os.path.isfile(candidate) and os.access(candidate, os.X_OK):
            return os.path.realpath(candidate)
    return None


# ---------------------------------------------------------------------------
# Theme (adapted from the Serpantinum idea: RGB palette + depth detection)
# ---------------------------------------------------------------------------

ANSI_RE = re.compile(r"\x1b\[[0-9;?]*[ -/]*[@-~]")


def strip_ansi(text: str) -> str:
    return ANSI_RE.sub("", text)


def char_width(ch: str) -> int:
    if ch == "\t":
        return 2
    if unicodedata.combining(ch):
        return 0
    cat = unicodedata.category(ch)
    if cat in ("Cc", "Cf"):
        return 0
    if unicodedata.east_asian_width(ch) in ("W", "F"):
        return 2
    return 1


def dwidth(text: str) -> int:
    return sum(char_width(c) for c in strip_ansi(text))


def truncate(text: str, limit: int) -> str:
    if limit <= 0:
        return ""
    if dwidth(text) <= limit:
        return text
    out, width = [], 0
    for ch in strip_ansi(text):
        w = char_width(ch)
        if width + w > limit - 1:
            break
        out.append(ch)
        width += w
    return "".join(out) + "…"


def pad(text: str, width: int) -> str:
    return text + " " * max(0, width - dwidth(text))


def center(text: str, width: int) -> str:
    left = max(0, (width - dwidth(text)) // 2)
    return " " * left + text


def rgb_to_256(r: int, g: int, b: int) -> int:
    if r == g == b:
        if r < 8:
            return 16
        if r > 248:
            return 231
        return round((r - 8) / 247 * 24) + 232
    return 16 + 36 * round(r / 255 * 5) + 6 * round(g / 255 * 5) + round(b / 255 * 5)


class Theme:
    RESET = "\x1b[0m"
    BOLD = "\x1b[1m"
    DIM = "\x1b[2m"
    REV = "\x1b[7m"

    def __init__(self, scheme: str = "amber") -> None:
        term = os.environ.get("TERM", "").lower()
        colorterm = os.environ.get("COLORTERM", "").lower()
        if os.environ.get("NO_COLOR") or term == "dumb":
            self.depth = 0
        elif colorterm in ("truecolor", "24bit") or any(
            k in term for k in ("kitty", "foot", "alacritty", "ghostty", "wezterm", "direct")
        ):
            self.depth = 24
        elif "256color" in term:
            self.depth = 8
        else:
            self.depth = 4

        colors = SCHEMES.get(scheme, SCHEMES["amber"])
        self.bg_page = (16, 18, 24)
        self.c_accent = colors["accent"]
        self.c_accent_hi = colors["hi"]
        self.c_text = (232, 230, 224)
        self.c_sub = (168, 164, 154)
        self.c_muted = (110, 108, 102)
        self.c_border = (74, 70, 64)
        self.c_border_hi = colors["accent"]
        self.c_success = (150, 200, 140)
        self.c_warn = (240, 190, 110)
        self.c_danger = (230, 120, 120)
        self.c_sel_bg = colors["sel"]
        self.c_pill_bg = (38, 36, 32)
        self.c_lav = (190, 160, 230)
        self.mono_shades = " .:-=+*#%@"

    def fg(self, rgb) -> str:
        if self.depth == 0:
            return ""
        if self.depth == 24:
            return f"\x1b[38;2;{rgb[0]};{rgb[1]};{rgb[2]}m"
        if self.depth == 8:
            return f"\x1b[38;5;{rgb_to_256(*rgb)}m"
        lum = (rgb[0] + rgb[1] + rgb[2]) / 3
        return f"\x1b[{31 + int(lum / 256 * 6)}m" if lum > 30 else ""

    def bg(self, rgb) -> str:
        if self.depth == 0:
            return ""
        if self.depth == 24:
            return f"\x1b[48;2;{rgb[0]};{rgb[1]};{rgb[2]}m"
        if self.depth == 8:
            return f"\x1b[48;5;{rgb_to_256(*rgb)}m"
        return ""

    def style(self, text: str, fg=None, bg=None, bold=False, dim=False) -> str:
        if self.depth == 0:
            return text
        seq = []
        if bold:
            seq.append(self.BOLD)
        if dim:
            seq.append(self.DIM)
        if fg is not None:
            seq.append(self.fg(fg))
        if bg is not None:
            seq.append(self.bg(bg))
        return "".join(seq) + text + self.RESET if seq else text

    def gradient(self, text: str, stops) -> str:
        if self.depth < 8 or len(stops) < 2:
            return self.style(text, fg=stops[0], bold=True)
        out, length = [], len(text)
        steps = len(stops) - 1
        for i, ch in enumerate(text):
            if ch == " ":
                out.append(" ")
                continue
            pos = (i / max(1, length - 1)) * steps
            seg = min(steps - 1, int(pos))
            frac = pos - seg
            c1, c2 = stops[seg], stops[seg + 1]
            rgb = tuple(int(c1[j] + (c2[j] - c1[j]) * frac) for j in range(3))
            out.append(self.fg(rgb) + ch)
        out.append(self.RESET)
        return "".join(out)


# ---------------------------------------------------------------------------
# Pixel-art kestrel on an oak branch (generated from simple shapes so it stays
# proportional; rendered with half blocks, braille-like density via downsampling)
# ---------------------------------------------------------------------------

SPRITE_W, SPRITE_H = 64, 58
TRANSPARENT = "."

PALETTE_LETTERS = {
    "O": (30, 30, 36),        # outline
    "d": (170, 106, 38),      # amber dark
    "b": (224, 152, 60),      # amber body
    "l": (248, 198, 108),     # amber light
    "w": (250, 240, 216),     # cream (head/chest)
    "g": (86, 118, 78),       # leaf dark
    "G": (140, 176, 116),     # leaf light
    "s": (58, 62, 54),        # branch shadow
}


def _blank_grid(w, h):
    return [[TRANSPARENT] * w for _ in range(h)]


def _ellipse(grid, cx, cy, rx, ry, ch):
    for y in range(len(grid)):
        for x in range(len(grid[0])):
            if ((x - cx) / rx) ** 2 + ((y - cy) / ry) ** 2 <= 1.0:
                grid[y][x] = ch


def _poly(grid, points, ch):
    xs = [p[0] for p in points]
    ys = [p[1] for p in points]
    for y in range(max(0, min(ys)), min(len(grid), max(ys) + 1)):
        for x in range(max(0, min(xs)), min(len(grid[0]), max(xs) + 1)):
            inside = False
            j = len(points) - 1
            for i in range(len(points)):
                xi, yi = points[i]
                xj, yj = points[j]
                if (yi > y) != (yj > y) and x < (xj - xi) * (y - yi) / (yj - yi) + xi:
                    inside = not inside
                j = i
            if inside:
                grid[y][x] = ch


def _line(grid, x0, y0, x1, y1, ch, thick=1):
    steps = max(abs(x1 - x0), abs(y1 - y0), 1)
    for i in range(steps + 1):
        x = round(x0 + (x1 - x0) * i / steps)
        y = round(y0 + (y1 - y0) * i / steps)
        for dy in range(thick):
            for dx in range(thick):
                if 0 <= y + dy < len(grid) and 0 <= x + dx < len(grid[0]):
                    grid[y + dy][x + dx] = ch


def _outline(src, ch="O"):
    grid = [row[:] for row in src]
    h, w = len(src), len(src[0])
    for y in range(h):
        for x in range(w):
            if src[y][x] != TRANSPARENT:
                continue
            near = False
            for dy in (-1, 0, 1):
                for dx in (-1, 0, 1):
                    ny, nx = y + dy, x + dx
                    if 0 <= ny < h and 0 <= nx < w and src[ny][nx] != TRANSPARENT:
                        near = True
            if near:
                grid[y][x] = ch
    return grid


def build_sprite():
    """Large pixel kestrel perched on an oak branch (64x58 grid).

    Detail budget goes into the silhouette, not noise: a cream head with a
    hooked beak, a folded wing with feather lines, streaked chest, long tail,
    toes gripping a bark-textured branch, oak leaves and two acorns.
    """
    grid = _blank_grid(SPRITE_W, SPRITE_H)

    def branch_y(x):
        t = x / (SPRITE_W - 1)
        return 41.0 - 9.0 * t + 2.0 * math.sin(t * math.pi)

    # --- oak branch: bark, moss, leaf clusters, acorns ----------------------
    for x in range(0, SPRITE_W):
        y = int(round(branch_y(x)))
        thick = 4 if x < 40 else 3
        _line(grid, x, y, x, y + thick - 1, "s")
        if x % 7 == 1:
            grid[min(SPRITE_H - 1, y + 1)][x] = "O"      # bark notch
        if x % 9 == 4:
            grid[min(SPRITE_H - 1, y)][x] = "g"          # moss
    for cx, up in ((5, 7), (14, 8), (24, 7), (46, 8), (54, 7), (61, 6)):
        by = int(round(branch_y(cx)))
        _line(grid, cx, by, cx - 3, by - up, "s")
        _ellipse(grid, cx - 4, by - up - 1, 3, 2, "g")
        _ellipse(grid, cx - 5, by - up - 2, 2, 2, "G")
        _ellipse(grid, cx - 2, by - up - 2, 3, 1, "G")
        _ellipse(grid, cx - 6, by - up, 2, 1, "g")
    # two oak acorns hanging under the branch (cap + amber body + stem)
    for acx in (9, 53):
        acy = int(round(branch_y(acx))) + 4
        _line(grid, acx, acy - 4, acx, acy - 3, "s")
        _ellipse(grid, acx, acy - 2, 3, 1, "O")     # cap
        _ellipse(grid, acx, acy, 2, 2, "d")         # body
        grid[acy + 1][acx] = "l"                    # highlight

    # --- kestrel (side profile, facing left) --------------------------------
    bird = _blank_grid(SPRITE_W, SPRITE_H)
    # tail with feather notches
    _poly(bird, [(32, 33), (42, 38), (51, 46), (46, 46), (37, 41), (31, 38)], "d")
    _line(bird, 33, 34, 43, 40, "l")
    # body profile
    _poly(bird, [(28, 9), (21, 12), (22, 16), (19, 23), (20, 30), (24, 36),
                 (31, 37), (36, 34), (33, 27), (34, 19), (34, 12)], "b")
    # chest + streaks (kestrel markings)
    _ellipse(bird, 25, 27, 3, 7, "l")
    for sy, sx in ((24, 23), (28, 24), (32, 25), (29, 27)):
        bird[sy][sx] = "d"
    # folded wing with feather lines
    _poly(bird, [(27, 16), (36, 20), (37, 28), (32, 34), (26, 28)], "d")
    for i in range(4):
        _line(bird, 28 + i, 19 + i, 33 + i, 30 + i, "l")
    # head, crown, hooked beak, eye with catchlight
    _ellipse(bird, 24, 12, 5, 5, "w")
    _ellipse(bird, 23, 9, 4, 2, "l")
    _poly(bird, [(21, 8), (13, 12), (21, 16)], "d")
    bird[11][22] = "O"
    bird[11][23] = "O"
    bird[10][21] = "l"
    # legs, toes and claws on the branch
    _line(bird, 26, 35, 26, 39, "d", thick=2)
    _line(bird, 31, 35, 31, 39, "d", thick=2)
    _line(bird, 23, 39, 29, 39, "d", thick=2)
    _line(bird, 29, 39, 35, 39, "d", thick=2)
    _line(bird, 25, 38, 25, 40, "O")
    _line(bird, 32, 38, 32, 40, "O")

    for y in range(SPRITE_H):
        for x in range(SPRITE_W):
            if bird[y][x] != TRANSPARENT:
                grid[y][x] = bird[y][x]
    return ["".join(row) for row in _outline(grid)]


SPRITE = build_sprite()


def downsample(grid, target_w, target_h, threshold=0.42):
    src_h, src_w = len(grid), len(grid[0])
    if target_w == src_w and target_h == src_h:
        return grid
    letters = sorted((c for c in PALETTE_LETTERS), key=lambda c: sum(PALETTE_LETTERS[c]))
    rank = {TRANSPARENT: 0}
    inv = {0: "."}
    for i, letter in enumerate(letters, 1):
        rank[letter] = i
        inv[i] = letter
    max_rank = len(letters)
    out = []
    for ty in range(target_h):
        y0, y1 = ty * src_h / target_h, (ty + 1) * src_h / target_h
        row = []
        for tx in range(target_w):
            x0, x1 = tx * src_w / target_w, (tx + 1) * src_w / target_w
            area = covered = 0.0
            vals = []
            for sy in range(int(y0), min(src_h, int(y1) + 1)):
                oy = max(0.0, min(y1, sy + 1) - max(y0, sy))
                if oy <= 0:
                    continue
                for sx in range(int(x0), min(src_w, int(x1) + 1)):
                    ox = max(0.0, min(x1, sx + 1) - max(x0, sx))
                    if ox <= 0:
                        continue
                    wt = ox * oy
                    area += wt
                    r = rank[grid[sy][sx]]
                    if r:
                        covered += wt
                        vals.append((wt, r))
            if area and covered / area >= threshold and vals:
                avg = sum(w * r for w, r in vals) / covered
                row.append(inv[max(1, min(max_rank, round(avg)))])
            else:
                row.append(".")
        out.append("".join(row))
    return out


def build_mark():
    """Compact header mark: the bird cropped out of the scene, downsampled."""
    crop = [row[14:53] for row in SPRITE[2:47]]
    return downsample(crop, 24, 24)


SPRITE_MARK = build_mark()

if ART_MODULE is not None:
    PALETTE_LETTERS = dict(ART_MODULE.PALETTE)
    VARIANTS = tuple(ART_MODULE.VARIANTS)
    SPRITE = VARIANTS[0]
else:
    VARIANTS = (SPRITE,)


def scale_grid(grid, scale):
    """Integer upscale of a pixel grid (crisp blocks, no resampling blur)."""
    out = []
    for row in grid:
        wide = "".join(ch * scale for ch in row)
        out.extend([wide] * scale)
    return out


ANIM_PATTERN = ((0, 0), (1, 0), (1, -1), (0, -1), (-1, -1), (-1, 0), (-1, 1), (0, 1))


def shift_grid(grid, dx, dy):
    """Shift a pixel grid with transparent padding (used for the float animation)."""
    width = len(grid[0])
    empty = "." * width
    shifted = []
    for y in range(len(grid)):
        source = y - dy
        if 0 <= source < len(grid):
            row = grid[source]
            if dx >= 0:
                shifted.append("." * dx + row[: width - dx])
            else:
                shifted.append(row[-dx:] + "." * (-dx))
        else:
            shifted.append(empty)
    return shifted


def animation_frames(grid):
    return [shift_grid(grid, dx, dy) for dx, dy in ANIM_PATTERN]


def grid_png_bytes(grid, scale=4):
    """Render a pixel grid to an RGBA PNG using only the standard library."""
    import struct
    import zlib

    palette = PALETTE_LETTERS
    width, height = len(grid[0]) * scale, len(grid) * scale
    rows = []
    for y in range(height):
        row = bytearray([0])
        for x in range(width):
            ch = grid[y // scale][x // scale]
            rgb = palette.get(ch)
            if rgb is None:
                row.extend((0, 0, 0, 0))
            else:
                row.extend(lift_dark(rgb) + (255,))
        rows.append(bytes(row))
    raw = b"".join(rows)

    def chunk(tag, data):
        return (struct.pack(">I", len(data)) + tag + data
                + struct.pack(">I", zlib.crc32(tag + data) & 0xFFFFFFFF))

    return (b"\x89PNG\r\n\x1a\n"
            + chunk(b"IHDR", struct.pack(">IIBBBBB", width, height, 8, 6, 0, 0, 0))
            + chunk(b"IDAT", zlib.compress(raw, 6))
            + chunk(b"IEND", b""))


LIFT_ENABLED = os.environ.get("KESTREL_MENU_LIFT", "1").lower() not in ("0", "false", "no")


def lift_dark(rgb):
    """Near-black outline colours disappear on a dark terminal; lighten them.

    Set KESTREL_MENU_LIFT=0 to keep the original sprite colours exactly.
    """
    if LIFT_ENABLED and rgb is not None and sum(rgb) < 78:
        return (64, 48, 36)
    return rgb


def render_halfblock(grid, theme, mono=False):
    palette = PALETTE_LETTERS
    lines = []
    if not mono and theme.depth in (0, 4):
        # No truecolor/256 background support: emit one coloured pixel per cell
        # (upper half block with a foreground colour); monochrome uses the ramp.
        if theme.depth == 0:
            mono = True
        else:
            for y in range(0, len(grid), 2):
                top = grid[y]
                bottom = grid[y + 1] if y + 1 < len(grid) else "." * len(grid[0])
                out = []
                for tch, bch in zip(top, bottom):
                    ch = tch if tch != "." else bch
                    if ch == ".":
                        out.append(" ")
                        continue
                    out.append(theme.style("▀", fg=lift_dark(palette[ch]), bold=True))
                lines.append("".join(out))
            return lines
    if mono:
        shades = theme.mono_shades
        letters = sorted((c for c in PALETTE_LETTERS), key=lambda c: sum(PALETTE_LETTERS[c]))
        rank = {c: i for i, c in enumerate(letters)}
        total = max(1, len(letters) - 1)
        for row in grid[::2]:
            chars = []
            for ch in row:
                if ch == ".":
                    chars.append(" ")
                else:
                    level = rank.get(ch, total // 2) / total
                    idx = max(1, min(len(shades) - 1, 1 + int(level * (len(shades) - 2))))
                    chars.append(shades[idx])
            lines.append("".join(chars))
        return lines
    width = len(grid[0])
    for y in range(0, len(grid), 2):
        top = grid[y]
        bottom = grid[y + 1] if y + 1 < len(grid) else "." * width
        out, last = [], None
        for tch, bch in zip(top, bottom):
            trgb, brgb = lift_dark(palette.get(tch)), lift_dark(palette.get(bch))
            if trgb is None and brgb is None:
                # A transparent cell must not inherit the previous cell's
                # background, otherwise the colour streaks across gaps and
                # into the wordmark on the same line.
                if last is not None:
                    out.append(theme.RESET)
                    last = None
                out.append(" ")
                continue
            if trgb is not None and brgb is None:
                ch, style = "▀", ("fg", trgb)
            elif trgb is None and brgb is not None:
                ch, style = "▄", ("fg", brgb)
            elif trgb == brgb:
                ch, style = "█", ("fg", trgb)
            else:
                ch, style = "▀", ("fgbg", trgb, brgb)
            if style != last:
                out.append(theme.RESET)
                if style[0] == "fg":
                    out.append(theme.fg(style[1]))
                else:
                    out.append(theme.fg(style[1]) + theme.bg(style[2]))
                last = style
            out.append(ch)
        out.append(theme.RESET)
        lines.append("".join(out))
    return lines


# Block wordmark (5 rows) + compact 2-row fallback.
WORDMARK = {
    "K": ("█  █", "█ █ ", "██  ", "█ █ ", "█  █"),
    "E": ("████", "█   ", "███ ", "█   ", "████"),
    "S": ("████", "█   ", "████", "   █", "████"),
    "T": ("████", " ██ ", " ██ ", " ██ ", " ██ "),
    "R": ("████", "█  █", "████", "█ █ ", "█  █"),
    "L": ("█   ", "█   ", "█   ", "█   ", "████"),
}
WORDMARK_BIG = {
    "K": ("██╗  ██╗", "██║ ██╔╝", "█████╔╝ ", "██╔═██╗ ", "██║  ██╗", "╚═╝  ╚═╝"),
    "E": ("███████╗", "██╔════╝", "█████╗  ", "██╔══╝  ", "███████╗", "╚══════╝"),
    "S": ("███████╗", "██╔════╝", "███████╗", "╚════██║", "███████║", "╚══════╝"),
    "T": ("████████╗", "╚══██╔══╝", "   ██║   ", "   ██║   ", "   ██║   ", "   ╚═╝   "),
    "R": ("██████╗ ", "██╔══██╗", "██████╔╝", "██╔══██╗", "██║  ██║", "╚═╝  ╚═╝"),
    "L": ("██╗     ", "██║     ", "██║     ", "██║     ", "███████╗", "╚══════╝"),
    "M": ("███╗   ███╗", "████╗ ████║", "██╔████╔██║", "██║╚██╔╝██║", "██║ ╚═╝ ██║", "╚═╝     ╚═╝"),
    "U": ("██╗   ██╗", "██║   ██║", "██║   ██║", "██║   ██║", "╚██████╔╝", " ╚═════╝ "),
    "N": ("███╗   ██╗", "████╗  ██║", "██╔██╗ ██║", "██║╚██╗██║", "██║ ╚████║", "╚═╝  ╚═══╝"),
    "-": ("        ", "        ", "        ", "██████  ", "╚═════╝ ", "        "),
}
WORDMARK = {
    "K": ("█  █", "█ █ ", "██  ", "█ █ ", "█  █"),
    "E": ("████", "█   ", "███ ", "█   ", "████"),
    "S": ("████", "█   ", "███ ", "   █", "████"),
    "T": ("████", " ██ ", " ██ ", " ██ ", " ██ "),
    "R": ("████", "█  █", "████", "█ █ ", "█  █"),
    "L": ("█   ", "█   ", "█   ", "█   ", "████"),
    "M": ("█   █", "██ ██", "█ █ █", "█   █", "█   █"),
    "U": ("█   █", "█   █", "█   █", "█   █", " ███ "),
    "N": ("█   █", "██  █", "█ █ █", "█  ██", "█   █"),
    "-": ("     ", "     ", "█████", "     ", "     "),
}
WORDMARK_COMPACT = {"K": "█ █", "E": "███", "S": "███", "T": " █ ", "R": "█ █", "L": "█  "}


def wordmark(theme, text="KESTREL", size="big"):
    """size: big (7 rows, wide tracking), mid (5 rows), sm (1 row)."""
    if size == "sm":
        return [" ".join(text)]
    if size == "big":
        glyphs, rows, gap = WORDMARK_BIG, 6, "  "
    else:
        glyphs, rows, gap = WORDMARK, 5, " "
    lines = []
    for r in range(rows):
        parts = []
        for ch in text:
            if ch == " ":
                parts.append("  ")
                continue
            glyph = glyphs.get(ch, ("  ",))
            parts.append(glyph[r] if r < len(glyph) else " " * len(glyph[0]))
        lines.append(gap.join(parts))
    return lines


# ---------------------------------------------------------------------------
# Small terminal toolkit
# ---------------------------------------------------------------------------

class Terminal:
    def __init__(self):
        self.in_fd = sys.stdin.fileno() if sys.stdin.isatty() else None
        self.out_fd = sys.stdout.fileno() if sys.stdout.isatty() else None
        self.cols, self.rows = shutil.get_terminal_size((100, 30))
        self.orig = None
        self.prev_winch = None
        self.buf = bytearray()

    @property
    def tty(self):
        return self.in_fd is not None and self.out_fd is not None

    def update_size(self):
        try:
            packed = fcntl.ioctl(self.out_fd, termios.TIOCGWINSZ, b"\x00" * 8)
            rows, cols, _, _ = struct.unpack("HHHH", packed)
            if cols and rows:
                self.cols, self.rows = cols, rows
        except Exception:
            self.cols, self.rows = shutil.get_terminal_size((100, 30))

    def enter(self):
        self.orig = termios.tcgetattr(self.in_fd)
        raw = termios.tcgetattr(self.in_fd)
        raw[3] &= ~(termios.ECHO | termios.ICANON | termios.IEXTEN | termios.ISIG)
        raw[6][termios.VMIN] = 0
        raw[6][termios.VTIME] = 0
        termios.tcsetattr(self.in_fd, termios.TCSADRAIN, raw)
        self.prev_winch = signal.signal(signal.SIGWINCH, self._on_winch)
        self.update_size()
        self.write("\x1b[?1049h\x1b[?25l\x1b[2J")

    def leave(self):
        self.write("\x1b[0m\x1b[?25h\x1b[?1049l")
        if self.orig is not None:
            termios.tcsetattr(self.in_fd, termios.TCSADRAIN, self.orig)
        if self.prev_winch:
            signal.signal(signal.SIGWINCH, self.prev_winch)

    def _on_winch(self, *_):
        self.update_size()

    def write(self, text):
        if not self.tty:
            sys.stdout.write(strip_ansi(text))
            return
        data = text.encode("utf-8", "replace")
        while data:
            try:
                sent = os.write(self.out_fd, data)
                data = data[sent:]
            except BlockingIOError:
                select.select([], [self.out_fd], [], 0.05)

    def kitty_place(self, image_id, cols, rows, cell_x, cell_y):
        self.write(
            "\x1b[?2026h"
            f"\x1b[{cell_y + 1};{cell_x + 1}H"
            f"\x1b_Ga=p,i={image_id},c={cols},r={rows},q=2,C=1\x1b\\"
            "\x1b[?2026l"
        )

    def kitty_clear(self):
        self.write("\x1b_Ga=d,q=2\x1b\\")

    def render(self, lines):
        out = ["\x1b[?2026h\x1b[H"]
        for i in range(self.rows):
            out.append(f"\x1b[{i + 1};1H{lines[i] if i < len(lines) else ''}\x1b[K")
        out.append("\x1b[0m\x1b[?2026l")
        self.write("".join(out))

    def read_key(self, timeout=0.08):
        if not self.buf:
            ready, _, _ = select.select([self.in_fd], [], [], timeout)
            if not ready:
                return None
            chunk = os.read(self.in_fd, 64)
            if not chunk:
                return "QUIT"
            self.buf.extend(chunk)
        if self.buf[:1] == b"\x1b":
            if len(self.buf) == 1:
                ready, _, _ = select.select([self.in_fd], [], [], 0.02)
                if ready:
                    self.buf.extend(os.read(self.in_fd, 64))
            seq = bytes(self.buf)
            for code, name in (
                (b"\x1b[A", "UP"), (b"\x1b[B", "DOWN"), (b"\x1b[C", "RIGHT"),
                (b"\x1b[D", "LEFT"), (b"\x1b[5~", "PGUP"), (b"\x1b[6~", "PGDN"),
            ):
                if seq.startswith(code):
                    del self.buf[: len(code)]
                    return name
            if len(seq) >= 2 and seq[1:2] in (b"[", b"O"):
                del self.buf[:3]
            else:
                del self.buf[:1]
            return "ESC"
        ch = self.buf[:1].decode("utf-8", "ignore")
        del self.buf[:1]
        return ch


# ---------------------------------------------------------------------------
# Framed card helpers
# ---------------------------------------------------------------------------

def frame(theme, lines, width, title=None, color=None, right_badge=None):
    color = color or theme.c_border
    inner = width - 4
    top = "╭─ " + (theme.style(title, fg=theme.c_accent, bold=True) if title else "")
    if right_badge:
        gap = max(1, width - dwidth(top) - dwidth(right_badge) - 3)
        top += " " * gap + right_badge
    top = truncate(top, width - 2)
    top += " " * max(0, width - dwidth(top) - 1) + "╮"
    out = [theme.style(top, fg=color)]
    for line in lines:
        out.append(theme.style("│ ", fg=color) + pad(truncate(line, inner), inner) + theme.style(" │", fg=color))
    out.append(theme.style("╰" + "─" * (width - 2) + "╯", fg=color))
    return out


def pill(theme, text, fg, bg=None):
    bg = bg or theme.c_pill_bg
    return theme.style(f" {text} ", fg=fg, bg=bg, bold=True)


def key_hints(theme, hints, width):
    parts = []
    for key, label in hints:
        parts.append(theme.style(key, fg=theme.c_accent_hi, bold=True) + theme.style(" " + label, fg=theme.c_muted))
    return "   ".join(parts)


# ---------------------------------------------------------------------------
# Mock data
# ---------------------------------------------------------------------------

VERSIONS = [
    ("v0.25.0", "2026-12-12", "HEAD", "current", "proven"),
    ("v0.24.0", "2026-12-12", "3747b5c", "stable", "multisplit"),
    ("v0.23.1", "2026-12-12", "f5ef104", "stable", "lab fixes"),
    ("v0.23.0", "2026-12-12", "0fd3b47", "stable", "seqovl"),
    ("v0.22.0", "2026-12-12", "489aa2b", "stable", "markers"),
    ("v0.21.2", "2026-12-12", "b914ff7", "stable", "stream fallback"),
    ("v0.21.0", "2026-12-12", "1260297", "stable", "stream tlsrec"),
    ("v0.20.0", "2026-12-12", "5359688", "beta", "dpi lab"),
    ("v0.19.0", "2026-12-11", "884d97b", "beta", "multisplit"),
    ("v0.18.0", "2026-12-11", "2cb2064", "beta", "quic crypto"),
    ("v0.17.0", "2026-12-11", "e2b9835", "beta", "quic desync"),
    ("v0.16.0", "2026-12-10", "528e190", "legacy", "base complete"),
    ("v0.15.0", "2026-12-10", "94dfb24", "oldest", "quic mvp"),
]
MIN_ROLLBACK = "v0.15.0"

CHANGELOG = [
    ("Added", "udp-fake(blob, repeats) + STUN/RTP detection for Discord RTC"),
    ("Changed", "SoundCloud uses ipfrag(abs:64) (proven faster than reordering)"),
    ("Fixed", "stream plans chunk at 1200 bytes for a 1280-byte path"),
    ("Docs", "lab scenarios for markers, seqovl, udp-fake delivery"),
]

MAIN_ITEMS = [
    ("status", "Status", "daemon, service, actions"),
    ("configs", "Configs", "proven / experimental / custom profiles"),
    ("test", "Test", "DNS / TCP / TLS check through the active profile"),
    ("versions", "Versions & rollback", "download any version from v0.15.0"),
    ("update", "Update", "check, changelog, staged update"),
    ("settings", "Settings", "colour scheme, graphics"),
    ("diagnostics", "Diagnostics", "journal viewer with scrolling"),
    ("privacy", "Privacy", "network calls, zero telemetry"),
    ("about", "About", "art, version, keys"),
]


class NeedSudo(Exception):
    pass


# ---------------------------------------------------------------------------
# Screens
# ---------------------------------------------------------------------------

class App:
    def __init__(self):
        self.state = load_state()
        self.scheme = self.state.get("scheme", "amber")
        self.theme = Theme(self.scheme)
        self.term = Terminal()
        self.kestrel = find_kestrel()
        self.screen = "main"
        self.cursor = 0
        self.ver_cursor = 0
        self.cfg_cursor = 0
        self.test_stage = "config"
        self.test_cfg_cursor = 0
        self.test_config = None
        self.test_domains = []
        self.test_results = []
        self.test_cursor = 0
        self.test_error = ""
        self.set_cursor = 0
        self.toast = ""
        self.toast_until = 0.0
        self.trial_badge = "service + configs live · update/rollback mocked"
        self._dirty = True
        self.status_cache = (0.0, None)
        self.service_cache = (0.0, ("unknown", "unknown"))
        self.version_label = self.detect_version()
        self.sudo_prompt = None
        self.pending_privileged = None
        self.install_log = ""
        self.diag_lines = []
        self.diag_scroll = 0
        self.diag_loaded = False
        self.fake_progress = None
        self.fake_progress_start = 0.0
        self.art_full = False
        self.anim_on = self.state.get("animation", "on") != "off"
        self.anim_index = 0
        self.anim_interval = 0.22
        self.last_anim = 0.0
        self.variants = VARIANTS
        self.variant = 0
        self.logo = VARIANTS[0]
        self.mark = [row[::2] for row in self.logo[::2]] if len(self.logo[0]) > 32 else self.logo
        self.kitty_image = None
        self.choose_variant(random.randrange(len(self.variants)))
        self.kitty = kitty_supported() and self.term.tty
        if self.state.get("kitty") == "on":
            self.kitty = True
        elif self.state.get("kitty") == "off":
            self.kitty = False
        self.kitty_geo = None
        self.kitty_pending = None
        self.kitty_sent = False

    def choose_variant(self, idx):
        self.variant = idx % len(self.variants)
        self.logo = self.variants[self.variant]
        self.anim_frames = animation_frames(self.logo)
        self.anim_marks = [[row[::2] for row in frame[::2]] if len(frame[0]) > 32 else frame
                           for frame in self.anim_frames]
        self.anim_index = 0
        self.mark = self.anim_marks[0]
        self.kitty_image = (os.path.join(SCRIPT_DIR, "art", f"kestrel-{self.variant:02d}-256.png")
                            if ART_MODULE is not None else None)
        self.kitty_sent = False

    def reroll_variant(self):
        if len(self.variants) > 1:
            nxt = random.randrange(len(self.variants) - 1)
            if nxt >= self.variant:
                nxt += 1
            self.choose_variant(nxt)
        self.notify(f"sprite {self.variant + 1}/{len(self.variants)}")

    # -- runtime helpers -------------------------------------------------------
    def detect_version(self):
        if not self.kestrel:
            return "v0.25.0"
        proc = self._run([self.kestrel, "--version"], timeout=4)
        if proc is not None and proc.returncode == 0 and proc.stdout.strip():
            first = proc.stdout.strip().splitlines()[0].split()
            if len(first) >= 2:
                return "v" + first[1]
        return "v0.25.0"

    def _run(self, argv, timeout=6):
        try:
            return subprocess.run(argv, capture_output=True, text=True, timeout=timeout)
        except (OSError, subprocess.TimeoutExpired):
            return None

    def kestrel_status(self):
        """Live daemon status from the control socket (cached for one second)."""
        if not self.kestrel:
            return None
        now = time.monotonic()
        if now - self.status_cache[0] < 1.0:
            return self.status_cache[1]
        proc = self._run([self.kestrel, "status", "--json"], timeout=4)
        data = None
        if proc is not None and proc.returncode == 0:
            try:
                data = json.loads(proc.stdout.strip().splitlines()[-1])
            except (ValueError, IndexError):
                data = None
        self.status_cache = (now, data)
        return data

    def service_state(self):
        now = time.monotonic()
        if now - self.service_cache[0] < 1.0:
            return self.service_cache[1]
        active = self._run(["systemctl", "is-active", "kestrel.service"], timeout=3)
        enabled = self._run(["systemctl", "is-enabled", "kestrel.service"], timeout=3)
        state = ((active.stdout.strip() if active else "unknown"),
                 (enabled.stdout.strip() if enabled else "unknown"))
        self.service_cache = (now, state)
        return state

    def status_word(self):
        """Running means the daemon answers on the control socket."""
        data = self.kestrel_status()
        active = self.service_state()[0]
        if data is not None:
            return "running", self.theme.c_success
        if active in ("active", "activating", "reloading"):
            return "starting", self.theme.c_warn
        if active == "failed":
            return "failed", self.theme.c_danger
        return "stopped", self.theme.c_muted

    def autostart_word(self, enabled):
        if enabled.startswith("enabled"):
            return "on"
        if enabled in ("disabled", "not-found", ""):
            return "off" if enabled == "disabled" else "unknown"
        return enabled

    def has_unit(self):
        for path in ("/etc/systemd/system/kestrel.service",
                     "/usr/lib/systemd/system/kestrel.service",
                     "/usr/local/lib/systemd/system/kestrel.service"):
            if os.path.isfile(path):
                return True
        return False

    # -- terminal suspend/resume for long external steps ----------------------
    def _suspend(self):
        self.term.kitty_clear()
        self.term.leave()

    def _resume(self):
        self.term.enter()
        self.kitty_sent = False
        self._dirty = True

    # -- sudo -----------------------------------------------------------------
    def sudo_ready(self):
        if os.geteuid() == 0:
            return True
        proc = self._run(["sudo", "-n", "true"], timeout=4)
        return proc is not None and proc.returncode == 0

    def sudo_run(self, argv, input_text=None):
        """Run argv with sudo using the cached timestamp; never prompts itself."""
        if os.geteuid() != 0:
            argv = ["sudo", "-n"] + list(argv)
        try:
            proc = subprocess.run(argv, capture_output=True, text=True,
                                  input=input_text, timeout=120)
        except (OSError, subprocess.TimeoutExpired) as exc:
            raise NeedSudo(str(exc)) from exc
        if proc.returncode != 0 and "password is required" in (proc.stderr or "").lower():
            raise NeedSudo("password required")
        return proc

    def start_privileged(self, action, purpose):
        """Run action() that calls sudo_run; ask for the password in-band if needed."""
        if os.geteuid() != 0 and shutil.which("sudo") is None:
            self.notify("sudo not found; run kestrel-menu as root", 4.0)
            return
        self.pending_privileged = {"action": action, "purpose": purpose}
        if self.sudo_ready():
            self.execute_pending()
        else:
            self.sudo_prompt = {"purpose": purpose, "value": "", "error": ""}

    def execute_pending(self):
        pending = self.pending_privileged
        if not pending:
            return
        self.pending_privileged = None
        try:
            pending["action"]()
        except NeedSudo:
            self.pending_privileged = pending
            self.sudo_prompt = {"purpose": pending["purpose"], "value": "", "error": ""}
        except Exception as exc:  # keep the TUI alive on any action error
            self.notify("action failed: " + str(exc)[:70], 4.0)

    def verify_sudo_password(self, password):
        try:
            proc = subprocess.run(["sudo", "-S", "-v"], input=password + "\n",
                                  capture_output=True, text=True, timeout=30)
        except (OSError, subprocess.TimeoutExpired):
            return False
        return proc.returncode == 0

    def submit_sudo_password(self):
        if not self.sudo_prompt:
            return
        password = self.sudo_prompt["value"]
        if self.verify_sudo_password(password):
            self.sudo_prompt = None
            self.execute_pending()
        else:
            self.sudo_prompt["value"] = ""
            self.sudo_prompt["error"] = "wrong password, try again"

    def cancel_sudo(self):
        self.sudo_prompt = None
        self.pending_privileged = None
        self.install_log = ""
        self.diag_lines = []
        self.diag_scroll = 0
        self.diag_loaded = False
        self.notify("cancelled", 2.0)

    def last_error(self, proc, limit=90):
        if proc is None:
            return "command failed"
        text = ((proc.stderr or "") + "\n" + (proc.stdout or "")).strip().splitlines()
        return text[-1][:limit] if text else f"exit code {proc.returncode}"

    # -- configs and service --------------------------------------------------
    def prepare_config(self, path):
        """Rewrite list/blob paths to /etc/kestrel/files and return (path, files).

        The repo configs reference ../lists and ../blobs relative to the config
        file. The daemon runs with ProtectHome=yes, so absolute paths into the
        repo would also be unreadable: everything referenced is copied into
        /etc/kestrel/files and the config points there.
        """
        try:
            with open(path, "r", encoding="utf-8") as fh:
                text = fh.read()
        except OSError as exc:
            raise RuntimeError(str(exc)) from exc
        base = os.path.dirname(os.path.abspath(path))
        files = {}

        def install_path(value):
            source = value if os.path.isabs(value) else os.path.normpath(os.path.join(base, value))
            target = os.path.join("/etc/kestrel/files", os.path.basename(source))
            files[target] = source
            return target

        text = re.sub(r'file\s*=\s*"([^"]+)"',
                      lambda m: 'file = "' + install_path(m.group(1)) + '"', text)
        text = re.sub(r'(blob\s*=\s*")([^"]+)(")',
                      lambda m: m.group(1) + install_path(m.group(2)) + m.group(3), text)
        text = re.sub(r'(blob\s*=\s*)([^",)\s]+)',
                      lambda m: m.group(1) + install_path(m.group(2)), text)

        import tempfile
        handle = tempfile.NamedTemporaryFile("w", suffix=".toml", prefix="kestrel-menu-",
                                             delete=False, encoding="utf-8")
        handle.write(text)
        handle.close()
        return handle.name, files

    def install_config_privileged(self, path, files=None):
        self.sudo_run(["mkdir", "-p", "/etc/kestrel/files"])
        for target, source in (files or {}).items():
            self.sudo_run(["install", "-D", "-m", "0644", source, target])
        self.sudo_run(["install", "-D", "-m", "0644", path, "/etc/kestrel/kestrel.toml"])
        drop_dir = "/etc/systemd/system/kestrel.service.d"
        self.sudo_run(["mkdir", "-p", drop_dir])
        drop = "[Service]\nEnvironment=KESTREL_CONFIG=/etc/kestrel/kestrel.toml\n"
        proc = self.sudo_run(["tee", os.path.join(drop_dir, "config.conf")], input_text=drop)
        if proc.returncode != 0:
            raise RuntimeError(self.last_error(proc))
        self.sudo_run(["systemctl", "daemon-reload"])

    def pick_default_config(self):
        configured = self.state.get("config")
        if configured and os.path.isfile(configured):
            return configured
        for name, path, badge in self.config_items():
            if badge == "proven":
                return path
        items = self.config_items()
        return items[0][1] if items else None

    def ensure_config_installed(self):
        """Install the chosen config if missing or broken. Returns True if it wrote."""
        drop_in = "/etc/systemd/system/kestrel.service.d/config.conf"
        installed = "/etc/kestrel/kestrel.toml"
        if os.path.isfile(installed) and os.path.isfile(drop_in):
            if self.kestrel:
                check = self._run([self.kestrel, "config", "check", "--config", installed])
                if check is not None and check.returncode == 0:
                    return False
            # broken install (old relative paths or missing lists) -> reinstall
        path = self.pick_default_config()
        if not path:
            raise RuntimeError("no config found to install")
        if not self.kestrel:
            raise RuntimeError("kestrel binary not found")
        check = self._run([self.kestrel, "config", "check", "--config", path])
        if check is None or check.returncode != 0:
            raise RuntimeError("config check failed: " + self.last_error(check))
        prepared, files = self.prepare_config(path)
        self.install_config_privileged(prepared, files)
        self.state["config"] = path
        save_state(self.state)
        return True

    def apply_config(self, path, on_done=None):
        if not os.path.isfile(path):
            self.notify("config not found: " + path, 3.0)
            return
        if not self.kestrel:
            self.notify("kestrel binary not found", 3.0)
            return
        check = self._run([self.kestrel, "config", "check", "--config", path])
        if check is None or check.returncode != 0:
            self.notify("config check failed: " + self.last_error(check), 4.0)
            return

        def action():
            prepared, files = self.prepare_config(path)
            self.install_config_privileged(prepared, files)
            installed = "/etc/kestrel/kestrel.toml"
            check = self._run([self.kestrel, "config", "check", "--config", installed])
            if check is None or check.returncode != 0:
                self.notify("config check failed after install: " + self.last_error(check), 5.0)
                return
            if self.has_unit():
                proc = self.sudo_run(["systemctl", "restart", "kestrel.service"])
                if proc.returncode != 0:
                    self.notify("config set, restart failed: " + self.last_error(proc), 5.0)
                    return
            self.state["config"] = path
            save_state(self.state)
            self.status_cache = (0.0, None)
            self.service_cache = (0.0, ("unknown", "unknown"))
            self.notify("config applied: " + os.path.basename(path), 3.5)
            if on_done is not None:
                on_done()

        self.start_privileged(action, "apply config")

    def run_install_script(self):
        script = os.path.abspath(os.path.join(SCRIPT_DIR, "..", "packaging", "install.sh"))
        if not os.path.isfile(script):
            self.notify("packaging/install.sh not found", 3.0)
            return 127
        argv = [script] if os.geteuid() == 0 else ["sudo", "-n", script]
        self._suspend()
        print("\n$ " + " ".join(argv) + "\n")
        lines = []
        rc = 127
        try:
            proc = subprocess.Popen(argv, stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
                                    text=True)
            if proc.stdout is not None:
                for line in proc.stdout:
                    print(line, end="")
                    lines.append(line)
            rc = proc.wait()
        except OSError as exc:
            print(exc)
            lines.append(str(exc))
        self.install_log = ""
        self.diag_lines = []
        self.diag_scroll = 0
        self.diag_loaded = False.join(lines[-60:])
        if rc != 0 and "password is required" in self.install_log.lower():
            need_password = True
        else:
            need_password = False
        try:
            subprocess.call(["sudo", "-n", "systemctl", "daemon-reload"])
        except OSError:
            pass
        self._resume()
        if need_password:
            raise NeedSudo("password required")
        return rc

    def install_then(self, command, argv):
        """Install the package if needed, then run the requested systemctl command."""
        def run_action():
            if not self.has_unit():
                self.notify("installing kestrel...", 2.5)
                rc = self.run_install_script()
                if rc != 0 or not self.has_unit():
                    tail = self.install_log.strip().splitlines()
                    note = tail[-1][:80] if tail else f"install failed ({rc})"
                    self.notify("install failed: " + note + " (Diagnostics)", 6.0)
                    return
            config_installed = False
            if command == "start":
                config_installed = self.ensure_config_installed()
            run_argv = argv
            if command == "start" and config_installed and self.service_state()[0] == "active":
                run_argv = ["systemctl", "restart", "kestrel.service"]
            proc = self.sudo_run(run_argv)
            self.status_cache = (0.0, None)
            self.service_cache = (0.0, ("unknown", "unknown"))
            if proc.returncode != 0:
                self.notify(f"{command} failed: " + self.last_error(proc), 5.0)
                return
            if command == "start":
                time.sleep(0.5)
                if not self.kestrel_status():
                    tail = self.journal_tail(4)
                    note = "daemon not responding"
                    if tail:
                        note += ": " + tail.splitlines()[-1][:70]
                    self.notify(note + " (Diagnostics)", 6.0)
                    return
            self.notify(f"{command}: ok", 3.0)

        self.start_privileged(run_action, command + " kestrel")

    def service_action(self, command):
        if command == "install":
            def install_action():
                rc = self.run_install_script()
                if rc == 0 and not self.has_unit():
                    rc = 1
                if rc == 0:
                    installed = self.ensure_config_installed()
                    self.sudo_run(["systemctl", "enable", "kestrel.service"])
                    proc = self.sudo_run(["systemctl", "restart" if installed else "start",
                                          "kestrel.service"])
                    if proc.returncode != 0:
                        rc = proc.returncode
                    self.status_cache = (0.0, None)
                    self.service_cache = (0.0, ("unknown", "unknown"))
                self.notify("install: " + ("ok" if rc == 0 else f"failed ({rc}), see Diagnostics"), 5.0)

            self.start_privileged(install_action, "install kestrel")
            return

        if command == "foreground":
            if not self.kestrel:
                self.notify("kestrel binary not found", 3.0)
                return

            def run_foreground():
                argv = [self.kestrel, "run"]
                if os.path.isfile("/etc/kestrel/kestrel.toml"):
                    argv = [self.kestrel, "run", "--config", "/etc/kestrel/kestrel.toml"]
                if os.geteuid() != 0:
                    argv = ["sudo"] + argv
                self._suspend()
                print("\n$ " + " ".join(argv) + "\n")
                try:
                    subprocess.call(argv)
                except OSError as exc:
                    print(exc)
                try:
                    input("\nEnter to return to kestrel-menu...")
                except EOFError:
                    pass
                self._resume()
                self.status_cache = (0.0, None)
                self.service_cache = (0.0, ("unknown", "unknown"))
                self.notify("foreground run finished", 3.0)

            self.start_privileged(run_foreground, "run kestrel in foreground")
            return

        commands = {
            "start": ["systemctl", "start", "kestrel.service"],
            "stop": ["systemctl", "stop", "kestrel.service"],
            "restart": ["systemctl", "restart", "kestrel.service"],
            "enable": ["systemctl", "enable", "kestrel.service"],
            "disable": ["systemctl", "disable", "kestrel.service"],
        }
        argv = commands.get(command)
        if argv is None:
            return
        if command in ("start", "enable", "restart"):
            self.install_then(command, argv)
            return
        if not self.has_unit():
            self.notify("unit not installed: press i to install", 4.0)
            return

        def run_action():
            proc = self.sudo_run(argv)
            self.status_cache = (0.0, None)
            self.service_cache = (0.0, ("unknown", "unknown"))
            if proc.returncode != 0:
                self.notify(f"{command} failed: " + self.last_error(proc), 5.0)
                return
            self.notify(f"{command}: ok", 3.0)

        self.start_privileged(run_action, command + " kestrel")

    # -- settings -------------------------------------------------------------
    def apply_scheme(self, name):
        self.scheme = name
        self.theme = Theme(name)
        self.state["scheme"] = name
        save_state(self.state)
        self.notify("colour scheme: " + name)

    def set_animation(self, mode):
        self.state["animation"] = mode
        save_state(self.state)
        self.anim_on = {"on": True, "off": False}.get(mode, True)
        if not self.anim_on:
            self.anim_index = 0
            self.mark = self.anim_marks[0]
        self.notify("animation: " + mode)

    def set_kitty(self, mode):
        self.state["kitty"] = mode
        save_state(self.state)
        base = kitty_supported() and self.term.tty
        self.kitty = {"on": True, "off": False}.get(mode, base)
        if self.kitty:
            self.kitty_sent = False
        self.notify("graphics: " + mode)

    def journal_tail(self, lines=8):
        proc = self._run(["journalctl", "-u", "kestrel.service", "-n", str(lines), "--no-pager"], timeout=4)
        if proc is None or proc.returncode != 0:
            return ""
        return proc.stdout.strip()

    def notify(self, text, seconds=2.2):
        self.toast = text
        self.toast_until = time.monotonic() + seconds

    # -- header ---------------------------------------------------------------
    def header(self, width, max_rows):
        """Wordmark + pixel-art mark, shrunk until it fits width AND height."""
        th = self.theme
        big = wordmark(th, "KESTREL-MENU", "big")
        mid = wordmark(th, "KESTREL-MENU", "mid")
        sm = wordmark(th, "KESTREL-MENU", "sm")
        mark = self.anim_marks[self.anim_index] if self.anim_on else self.mark
        mark_w = len(mark[0]) if mark else 0
        for art_w in (36, 32, 24, 20, 16, 0):
            if art_w and art_w > mark_w:
                continue
            art = render_halfblock(downsample(mark, art_w, art_w), th) if art_w else []
            gap = 3 if art_w else 0
            for wm in (big, mid, sm):
                if art_w + gap + dwidth(wm[0]) > width - 1:
                    continue
                lines = []
                wm_top = max(0, (len(art) - len(wm)) // 2)
                for i in range(max(len(art), len(wm) + wm_top)):
                    left = art[i] if i < len(art) else " " * art_w
                    right = wm[i - wm_top] if wm_top <= i < wm_top + len(wm) else ""
                    lines.append(left + " " * gap + th.style(right, fg=th.c_accent_hi, bold=True))
                lines.append(" " * (art_w + gap) + th.style("dpi bypass daemon · systemd", fg=th.c_muted))
                lines.append(" " * (art_w + gap) + th.style(self.trial_badge, fg=th.c_warn))
                if len(lines) <= max_rows:
                    # pad every line to the same width so the whole header block
                    # is centred as one piece (otherwise the mark shifts per row)
                    block_w = max(dwidth(line) for line in lines)
                    return [line + " " * (block_w - dwidth(line)) for line in lines]
        return [th.style(self.trial_badge, fg=th.c_warn)]

    def box_width(self, width):
        return min(width - 4, 96)

    def box_width(self, width):
        return min(width - 4, 96)

    # -- main screen ----------------------------------------------------------
    def render_main(self, width, height):
        th = self.theme
        bw = self.box_width(width)
        left_w = 27
        right_w = bw - left_w - 2
        menu_lines = []
        for idx, (key, label, desc) in enumerate(MAIN_ITEMS):
            selected = idx == self.cursor
            prefix = th.style("❯ ", fg=th.c_accent_hi, bold=True) if selected else "  "
            label_s = th.style(label, fg=th.c_text, bold=selected)
            menu_lines.append(prefix + label_s)
        detail = self.detail_lines(right_w)
        # blank + top border + rows + bottom border + blank + key hints
        max_rows = max(6, height - 6)
        card_rows = min(max(len(menu_lines), len(detail)), max_rows)
        menu_lines = menu_lines[:card_rows]
        detail = detail[:card_rows]
        header = self.header(width, max(0, height - card_rows - 6))
        out = list(header)
        out.append("")
        card = []
        for idx in range(card_rows):
            left = pad(menu_lines[idx] if idx < len(menu_lines) else "", left_w)
            card.append(left + th.style("│ ", fg=th.c_border) + (detail[idx] if idx < len(detail) else ""))
        out.extend(frame(th, card, bw, title="kestrel", color=th.c_border_hi,
                         right_badge=th.style(self.version_label, fg=th.c_muted)))
        out.append("")
        out.append(key_hints(th, [("↑↓", "move"), ("Enter", "open"), ("?", "keys"), ("q", "quit")], bw))
        return out

    def detail_lines(self, width):
        th = self.theme
        key = MAIN_ITEMS[self.cursor][0]
        if key == "status":
            state, color = self.status_word()
            data = self.kestrel_status()
            enabled = self.service_state()[1]
            config = self.state.get("config")
            config_name = os.path.basename(config) if config else "built-in default"
            lines = [
                th.style("Status", fg=th.c_sub, bold=True),
                th.style("● " + state, fg=color, bold=True) + th.style(
                    "   autostart: " + self.autostart_word(enabled), fg=th.c_muted),
                "config  " + th.style(config_name, fg=th.c_accent_hi),
            ]
            if data:
                secs = int(data.get("uptime_s", 0) or 0)
                lines.append(f"uptime  {secs // 3600}h {secs % 3600 // 60}m"
                             + th.style(f"   flows {data.get('flows', '-')}", fg=th.c_muted))
                lines.append(th.style("counters " + str(data.get("counters", "-"))[:60],
                                      fg=th.c_muted))
            lines += ["", th.style("Enter opens status and actions", fg=th.c_muted)]
            return lines
        if key == "configs":
            return [th.style("proven profiles", fg=th.c_sub, bold=True),
                    th.style("  all-best.toml", fg=th.c_text) + pill(th, "proven", th.c_success),
                    th.style("  youtube-best.toml", fg=th.c_text) + " " + pill(th, "proven", th.c_success),
                    th.style("  soundcloud-best.toml", fg=th.c_text) + " " + pill(th, "proven", th.c_success),
                    th.style("  discord-best.toml", fg=th.c_text) + " " + pill(th, "proven", th.c_success),
                    "", th.style("enter opens the list", fg=th.c_muted)]
        if key == "versions":
            return [th.style("Version picker", fg=th.c_sub, bold=True),
                    th.style("rollback to any version ", fg=th.c_text) + th.style(f">= {MIN_ROLLBACK}", fg=th.c_accent_hi),
                    th.style("current: v0.25.0 · 13 versions available", fg=th.c_muted),
                    "", th.style("Enter opens the rollback screen", fg=th.c_muted)]
        if key == "update":
            return [th.style("Update", fg=th.c_sub, bold=True),
                    "installed  " + th.style("v0.25.0", fg=th.c_text),
                    "latest     " + th.style("v0.25.0", fg=th.c_success),
                    th.style("network: GitHub only, on request", fg=th.c_muted),
                    "", th.style("trial: check/update are mocked", fg=th.c_warn)]

        if key == "settings":
            mode = self.state.get("kitty", "auto")
            return [th.style("Settings", fg=th.c_sub, bold=True),
                    "colour scheme   " + th.style(self.scheme, fg=th.c_accent_hi),
                    "graphics        " + th.style(mode, fg=th.c_text),
                    "", th.style("enter opens the settings list", fg=th.c_muted)]
        if key == "privacy":
            return [th.style("Telemetry: OFF (always)", fg=th.c_success, bold=True),
                    th.style("Sends: nothing in this trial build", fg=th.c_text),
                    th.style("Update check: GET GitHub releases (future)", fg=th.c_text),
                    th.style("Never: configs, counters, hostnames, IDs", fg=th.c_muted)]
        if key == "diagnostics":
            return [th.style("Diagnostics", fg=th.c_sub, bold=True),
                    "live journal viewer with scrolling",
                    "", th.style("Enter opens the log viewer", fg=th.c_muted)]
        if key == "about":
            return [th.style("kestrel-menu", fg=th.c_sub, bold=True),
                    "trial UI prototype · Python · no logic",
                    "modelled after Serpantinum installer TUI",
                    "", th.style("keys: ↑↓ j k · Enter · Esc · q", fg=th.c_muted)]
        return []

    # -- configs screen -------------------------------------------------------
    def config_items(self):
        repo = os.path.dirname(SCRIPT_DIR)
        items = []
        for sub, badge in (("examples/proven", "proven"), ("examples/ab", "ab")):
            directory = os.path.join(repo, sub)
            try:
                names = sorted(os.listdir(directory))
            except OSError:
                continue
            for name in names:
                if name.endswith(".toml"):
                    items.append((name, os.path.join(directory, name), badge))
        try:
            for name in sorted(os.listdir("/etc/kestrel")):
                if name.endswith(".toml"):
                    items.append((name, os.path.join("/etc/kestrel", name), "system"))
        except OSError:
            pass
        return items

    def render_configs(self, width, height):
        th = self.theme
        bw = self.box_width(width)
        items = self.config_items()
        if not items:
            return self.render_info("Configs", ["no configs found"], width, height)
        self.cfg_cursor = min(self.cfg_cursor, len(items) - 1)
        visible = max(4, height - 12)
        start = max(0, min(self.cfg_cursor - visible // 2, len(items) - visible))
        active = self.state.get("config")
        rows = []
        for idx in range(start, min(len(items), start + visible)):
            name, path, badge = items[idx]
            selected = idx == self.cfg_cursor
            mark = th.style("❯ ", fg=th.c_accent_hi, bold=True) if selected else "  "
            badge_color = th.c_success if badge == "proven" else (th.c_warn if badge == "ab" else th.c_accent)
            badge_s = pill(th, badge, badge_color)
            current = th.style(" ●", fg=th.c_success) if path == active else "  "
            rows.append(mark + pad(name, 30) + current + " " + badge_s)
        body = frame(th, rows, bw, title="configs", color=th.c_border_hi,
                     right_badge=th.style(f"{len(items)} profiles", fg=th.c_muted))
        out = [th.style("Configs", fg=th.c_text, bold=True), ""] + body + [""]
        out.append(key_hints(th, [("↑↓", "move"), ("Enter", "apply and restart"),
                                  ("Esc", "back")], bw))
        return out

    # -- test screen ----------------------------------------------------------
    def ensure_test_domains(self):
        os.makedirs(os.path.dirname(TEST_DOMAINS_PATH), exist_ok=True)
        header = "# domains checked by kestrel-menu Test"
        if not os.path.isfile(TEST_DOMAINS_PATH):
            with open(TEST_DOMAINS_PATH, "w", encoding="utf-8") as fh:
                fh.write(header + "\n")
                for domain in DEFAULT_TEST_DOMAINS:
                    fh.write(domain + "\n")
            return
        try:
            with open(TEST_DOMAINS_PATH, "r", encoding="utf-8") as fh:
                lines = fh.read().splitlines()
        except OSError:
            return
        if not lines or lines[0].strip() != header:
            return  # user-managed file: never rewrite it
        present = {line.split("#", 1)[0].strip() for line in lines}
        missing = [domain for domain in DEFAULT_TEST_DOMAINS if domain not in present]
        if not missing:
            return
        try:
            with open(TEST_DOMAINS_PATH, "a", encoding="utf-8") as fh:
                for domain in missing:
                    fh.write(domain + "\n")
        except OSError:
            pass

    def load_test_domains(self):
        self.ensure_test_domains()
        domains = []
        try:
            with open(TEST_DOMAINS_PATH, "r", encoding="utf-8") as fh:
                for line in fh:
                    line = line.split("#", 1)[0].strip()
                    if line:
                        domains.append(line)
        except OSError as exc:
            self.test_error = str(exc)
        self.test_domains = domains
        if not domains:
            self.test_error = "domain list is empty: " + TEST_DOMAINS_PATH
        return domains

    def enter_test_run(self):
        self.load_test_domains()
        self.test_results = []
        self.test_cursor = 0
        self.test_error = ""
        self.test_stage = "run"
        self._dirty = True

    def edit_test_domains(self):
        self.ensure_test_domains()
        editor = os.environ.get("EDITOR") or shutil.which("nano") or shutil.which("vi")
        if not editor:
            self.notify("no editor found; edit " + TEST_DOMAINS_PATH, 4.0)
            return
        self._suspend()
        try:
            subprocess.call([editor, TEST_DOMAINS_PATH])
        finally:
            self._resume()
        self.load_test_domains()
        self.test_results = []
        self.notify("domain list reloaded", 2.0)

    def test_binary(self):
        repo = os.path.dirname(SCRIPT_DIR)
        candidates = [self.kestrel]
        candidates += [
            os.path.join(repo, "build", "debug", "kestrel"),
            os.path.join(repo, "build", "release", "kestrel"),
            shutil.which("kestrel"),
        ]
        for candidate in candidates:
            if not candidate or not os.path.isfile(candidate):
                continue
            proc = self._run([candidate, "test", "--help"], timeout=4)
            if proc is not None and proc.returncode == 0:
                self.kestrel = candidate
                return candidate
        return self.kestrel

    def run_test_command(self, hosts):
        binary = self.test_binary()
        if not binary:
            self.notify("kestrel binary not found", 3.0)
            return
        if not self.test_config:
            self.notify("choose a config first", 3.0)
            return
        args = [binary, "test", "--config", self.test_config,
                "--json", "--timeout-ms", "2500"]
        if hosts:
            for host in hosts:
                args += ["--host", host]
        else:
            self.ensure_test_domains()
            args += ["--list", TEST_DOMAINS_PATH]
        proc = self._run(args, timeout=180)
        if proc is None:
            self.test_error = "test command timed out"
            return
        try:
            data = json.loads(proc.stdout or "{}")
            self.test_results = data.get("results", [])
            self.test_error = ""
        except (ValueError, TypeError) as exc:
            self.test_error = "cannot parse kestrel test output: " + str(exc)
            self.notify(self.test_error, 4.0)

    def render_test(self, width, height):
        th = self.theme
        bw = self.box_width(width)
        if self.test_stage == "config":
            items = self.config_items()
            if not items:
                return self.render_info("Test", ["no configs found"], width, height)
            self.test_cfg_cursor = min(self.test_cfg_cursor, len(items) - 1)
            visible = max(4, height - 12)
            start = max(0, min(self.test_cfg_cursor - visible // 2, len(items) - visible))
            rows = []
            for idx in range(start, min(len(items), start + visible)):
                name, path, badge = items[idx]
                selected = idx == self.test_cfg_cursor
                mark = th.style("❯ ", fg=th.c_accent_hi, bold=True) if selected else "  "
                badge_color = th.c_success if badge == "proven" else (th.c_warn if badge == "ab" else th.c_accent)
                rows.append(mark + pad(name, 30) + " " + pill(th, badge, badge_color))
            body = frame(th, rows, bw, title="test · choose profile", color=th.c_border_hi,
                         right_badge=th.style(f"{len(items)} profiles", fg=th.c_muted))
            out = [th.style("Test", fg=th.c_text, bold=True), ""] + body + [""]
            out.append(key_hints(th, [("↑↓", "move"), ("Enter", "apply and test"),
                                      ("Esc", "back")], bw))
            return out

        self.load_test_domains()
        if not self.test_domains:
            return self.render_info("Test", [self.test_error or "no domains"], width, height)
        results = {str(item.get("host", "")): item for item in self.test_results}
        self.test_cursor = min(self.test_cursor, len(self.test_domains) - 1)
        visible = max(3, height - 14)
        start = max(0, min(self.test_cursor - visible // 2, len(self.test_domains) - visible))
        rows = []
        for idx in range(start, min(len(self.test_domains), start + visible)):
            host = self.test_domains[idx]
            selected = idx == self.test_cursor
            mark = th.style("❯ ", fg=th.c_accent_hi, bold=True) if selected else "  "
            item = results.get(host)
            if item is None:
                status = th.style("not tested", fg=th.c_muted)
                details = ""
            else:
                result = str(item.get("result", "error"))
                color = th.c_success if result in ("ok", "ok-data") else (
                    th.c_warn if result == "alert" else th.c_danger)
                status = th.style(result, fg=color, bold=True)
                tcp = item.get("tcp_ms", "-")
                tls = item.get("tls_ms", "-")
                details = th.style(f" tcp {tcp}ms tls {tls}ms", fg=th.c_muted)
            rows.append(mark + pad(host, 30) + " " + status + details)
        config_name = os.path.basename(self.test_config) if self.test_config else "-"
        body = frame(th, rows, bw, title="test · " + config_name, color=th.c_border_hi,
                     right_badge=th.style(f"{len(self.test_results)}/{len(self.test_domains)}", fg=th.c_muted))
        out = [th.style("Test", fg=th.c_text, bold=True),
               th.style("profiles: " + config_name + " · list: " + TEST_DOMAINS_PATH, fg=th.c_muted),
               ""] + body + [""]
        if self.test_error:
            out.append(th.style(self.test_error[:bw - 4], fg=th.c_danger))
        out.append(key_hints(th, [("a", "test all"), ("Enter", "test selected"),
                                  ("e", "edit list"), ("c", "profile"), ("Esc", "back")], bw))
        return out

    # -- status screen (merged overview + service) ----------------------------
    def render_status(self, width, height):
        th = self.theme
        bw = self.box_width(width)
        state, color = self.status_word()
        active, enabled = self.service_state()
        data = self.kestrel_status()
        unit = "installed" if self.has_unit() else th.style("not installed", fg=th.c_warn)
        config = self.state.get("config")
        config_name = os.path.basename(config) if config else "built-in default"

        info = [
            th.style("● " + state, fg=color, bold=True)
            + th.style("   autostart: " + self.autostart_word(enabled), fg=th.c_muted),
            "unit       kestrel.service (" + unit + ")",
            "service    " + active + " · " + enabled,
            "config     " + th.style(config_name, fg=th.c_accent_hi),
        ]
        if data:
            secs = int(data.get("uptime_s", 0) or 0)
            info.append(f"uptime     {secs // 3600}h {secs % 3600 // 60}m")
            info.append(f"flows      {data.get('flows', '-')}")
            info.append(th.style("counters   " + str(data.get("counters", "-"))[:64],
                                 fg=th.c_muted))
        actions = [
            th.style("s", fg=th.c_accent_hi, bold=True) + "  start",
            th.style("x", fg=th.c_accent_hi, bold=True) + "  stop",
            th.style("r", fg=th.c_accent_hi, bold=True) + "  restart",
            th.style("e", fg=th.c_accent_hi, bold=True) + "  enable autostart",
            th.style("d", fg=th.c_accent_hi, bold=True) + "  disable autostart",
            th.style("i", fg=th.c_accent_hi, bold=True) + "  install",
            th.style("f", fg=th.c_accent_hi, bold=True) + "  run in foreground",
        ]
        out = [th.style("Status", fg=th.c_text, bold=True), ""]
        out.extend(frame(th, info, bw, title="kestrel", color=th.c_border_hi,
                         right_badge=th.style(self.version_label, fg=th.c_muted)))
        out.append("")
        out.extend(frame(th, actions, bw, title="actions", color=th.c_border))
        out.append("")
        out.append(key_hints(th, [("s/x/r", "start stop restart"), ("e/d", "autostart"),
                                  ("i", "install"), ("f", "foreground"), ("Esc", "back")], bw))
        return out

    # -- diagnostics: scrollable journal --------------------------------------
    def refresh_diagnostics(self):
        parts = []
        tail = self.journal_tail(400)
        parts.append(tail if tail else "journal unavailable")
        if self.install_log.strip():
            parts += ["", "--- install log ---", self.install_log.strip()]
        self.diag_lines = "\n".join(parts).splitlines()
        self.diag_loaded = True
        self.diag_scroll = len(self.diag_lines)

    def render_diagnostics(self, width, height):
        th = self.theme
        if not self.diag_loaded:
            self.refresh_diagnostics()
        bw = self.box_width(width)
        visible = max(3, height - 10)
        total = len(self.diag_lines)
        max_scroll = max(0, total - visible)
        self.diag_scroll = min(max(0, self.diag_scroll), max_scroll)
        start = min(self.diag_scroll, max_scroll)
        window = self.diag_lines[start:start + visible]
        if not window:
            window = ["no journal entries"]
        active, enabled = self.service_state()
        state, color = self.status_word()
        header = th.style("● " + state, fg=color, bold=True) + th.style(
            f"   service: {active} · {enabled}", fg=th.c_muted)
        badge = th.style(f"{start + 1}-{min(total, start + visible)}/{total}",
                         fg=th.c_muted)
        body = frame(th, window, bw, title="journal", color=th.c_border_hi,
                     right_badge=badge)
        out = [th.style("Diagnostics", fg=th.c_text, bold=True), header, ""]
        out.extend(body)
        out.append("")
        out.append(key_hints(th, [("↑↓/jk", "scroll"), ("PgUp/PgDn", "page"),
                                  ("g/G", "top/end"), ("R", "refresh"), ("Esc", "back")], bw))
        return out

    # -- settings screen ------------------------------------------------------
    def render_sudo_prompt(self, width, height):
        th = self.theme
        prompt = self.sudo_prompt
        bw = min(66, max(40, width - 8))
        masked = "•" * len(prompt["value"])
        lines = [
            th.style("action: " + prompt["purpose"], fg=th.c_muted),
            "",
            "password  " + th.style(masked if masked else " ", fg=th.c_accent_hi, bold=True),
            "",
        ]
        if prompt.get("error"):
            lines.append(th.style(prompt["error"], fg=th.c_danger))
        else:
            lines.append(th.style("Enter confirm · Esc cancel", fg=th.c_muted))
        box = frame(th, lines, bw, title="sudo", color=th.c_border_hi)
        return [""] * max(0, (height - len(box)) // 2) + box

    def render_settings(self, width, height):
        th = self.theme
        bw = self.box_width(width)
        mode = self.state.get("kitty", "auto")
        anim = "on" if self.anim_on else "off"
        values = [("colour scheme", self.scheme), ("graphics", mode), ("animation", anim)]
        rows = []
        for idx, (label, value) in enumerate(values):
            selected = idx == self.set_cursor
            mark = th.style("❯ ", fg=th.c_accent_hi, bold=True) if selected else "  "
            rows.append(mark + pad(label, 18) + th.style("‹ " + value + " ›",
                                                         fg=th.c_accent_hi, bold=True))
        body = frame(th, rows, bw, title="settings", color=th.c_border_hi,
                     right_badge=th.style("persisted", fg=th.c_muted))
        out = [th.style("Settings", fg=th.c_text, bold=True), ""] + body + [""]
        out.append(key_hints(th, [("↑↓", "move"), ("←→", "change"), ("Enter", "change"),
                                  ("Esc", "back")], bw))
        return out

    # -- versions / rollback screen ------------------------------------------
    def render_versions(self, width, height):
        th = self.theme
        bw = self.box_width(width)
        header = [
            th.style("Rollback / version picker", fg=th.c_text, bold=True),
            th.style(f"Any version from {MIN_ROLLBACK} to v0.25.0 · 13 versions · mocked download", fg=th.c_muted),
            "",
        ]
        rows = []
        rows.append(th.style("  version   date        commit   track    note", fg=th.c_muted))
        for idx, (ver, date, commit, track, note) in enumerate(VERSIONS):
            sel = idx == self.ver_cursor
            mark = th.style("❯ ", fg=th.c_accent_hi, bold=True) if sel else "  "
            cur = th.style("●", fg=th.c_success) if track == "current" else " "
            track_s = th.style(track, fg=th.c_success if track == "current" else th.c_sub)
            rows.append(mark + cur + " " + pad(th.style(ver, fg=th.c_text, bold=sel), 10) +
                        pad(date, 11) + pad(th.style(commit, fg=th.c_muted), 9) +
                        pad(track_s, 9) + th.style(note, fg=th.c_sub))
        body = frame(th, rows, bw, title="rollback", color=th.c_border_hi,
                     right_badge=th.style("TRIAL · downloads mocked", fg=th.c_warn))
        out = header + body + [""]
        hint = [("↑↓", "choose version"), ("Enter", "stage rollback (mock)"), ("Esc", "back")]
        if self.fake_progress is not None:
            elapsed = time.monotonic() - self.fake_progress_start
            ratio = min(1.0, elapsed / 1.6)
            bar_w = max(10, min(40, bw - 30))
            filled = int(ratio * bar_w)
            bar = th.style("━" * filled, fg=th.c_accent) + th.style("━" * (bar_w - filled), fg=th.c_muted)
            out.append(center(f'downloading {VERSIONS[self.ver_cursor][0]}  {bar}  {int(ratio * 100):3d}%', bw))
        else:
            out.append(key_hints(th, hint, bw))
        return out

    # -- update screen --------------------------------------------------------
    def render_update(self, width, height):
        th = self.theme
        bw = self.box_width(width)
        left = [
            th.style("installed", fg=th.c_muted) + "  " + th.style("v0.25.0", fg=th.c_text, bold=True),
            th.style("latest", fg=th.c_muted) + "     " + th.style("v0.25.0", fg=th.c_success, bold=True),
            th.style("channel", fg=th.c_muted) + "  stable",
            th.style("network", fg=th.c_muted) + "  GitHub API on request · no telemetry",
        ]
        chg = [th.style("what changed", fg=th.c_sub, bold=True)]
        for kind, text in CHANGELOG:
            chg.append(th.style(f"  {kind:<8}", fg=th.c_accent_hi) + th.style(text, fg=th.c_text))
        out = [th.style("Update", fg=th.c_text, bold=True), ""]
        out.extend(frame(th, left, bw, title="version", color=th.c_border_hi,
                         right_badge=th.style("up to date", fg=th.c_success)))
        out.append("")
        out.extend(frame(th, chg, bw, title="changelog", color=th.c_border))
        out.append("")
        out.append(key_hints(th, [("c", "check (mock)"), ("u", "update (mock)"), ("Esc", "back")], bw))
        return out

    # -- generic info screen --------------------------------------------------
    def render_info(self, title, lines, width, height):
        th = self.theme
        bw = self.box_width(width)
        out = [th.style(title, fg=th.c_text, bold=True), "",
               *frame(th, lines, bw, title=title.lower(), color=th.c_border),
               "", key_hints(th, [("Esc", "back")], bw)]
        return out

    def render_about(self, width):
        th = self.theme
        rows = self.term.rows
        use_png = self.kitty

        if self.art_full and use_png:
            max_rows = max(4, rows - 3)
            cells_w = min(width - 2, 2 * max_rows)
            cells_w -= cells_w % 2
            cells_h = cells_w // 2
            lines = ["" for _ in range(cells_h + 2)]
            lines.append(th.style("v back to info · r reroll · Esc back · q quit", fg=th.c_muted))
            self.kitty_pending = (cells_w, cells_h)
            return lines[:rows]
        if self.art_full:
            frame = self.anim_frames[self.anim_index]
            scale = 1
            for cand in (4, 3, 2, 1):
                if len(frame[0]) * cand <= width - 2 and (len(frame) // 2) * cand + 2 <= rows:
                    scale = cand
                    break
            art = render_halfblock(scale_grid(frame, scale), th)
            lines = list(art)
            lines.append(th.style("v back to info · r reroll · Esc back · q quit", fg=th.c_muted))
            return lines[:rows]

        # largest square frame that still leaves room for the title/captions
        frame = self.anim_frames[self.anim_index]
        art_grid = frame
        for size in (len(frame[0]), 56, 48, 40, 32):
            if size > width - 2:
                continue
            grid = frame if size == len(frame[0]) else downsample(frame, size, size)
            if len(grid) // 2 + 3 <= rows:
                art_grid = grid
                break
        art = render_halfblock(art_grid, th)
        art_rows = len(art)
        room = rows - art_rows - 2
        big_w = dwidth(wordmark(th, "KESTREL-MENU", "big")[0])
        mid_w = dwidth(wordmark(th, "KESTREL-MENU", "mid")[0])
        wm = []
        if room >= 7 and big_w <= width - 2:
            wm = wordmark(th, "KESTREL-MENU", "big")
        elif room >= 6 and mid_w <= width - 2:
            wm = wordmark(th, "KESTREL-MENU", "mid")
        lines = [""] * art_rows
        if use_png:
            self.kitty_pending = (len(art_grid[0]), art_rows)
        else:
            lines = list(art)
        if wm:
            lines.append("")
            lines += [th.style(line, fg=th.c_accent_hi, bold=True) for line in wm]
        if len(lines) + 4 <= rows:
            lines.append("")
            lines.append(th.style("kestrel-menu · service, configs, journal, settings", fg=th.c_sub))
            lines.append(th.style("no telemetry · offline by default", fg=th.c_muted))
        if len(lines) + 2 <= rows:
            lines += ["", th.style("↑↓ move · r reroll · v full art · Esc back · q quit", fg=th.c_muted)]
        return lines[:rows]

    def draw_kitty(self):
        """Show the current animation frame through the kitty protocol."""
        if not self.kitty or not self.kitty_geo:
            return
        cols, rows, x, y = self.kitty_geo
        frame = self.anim_frames[self.anim_index]
        self.term.write(kitty_transmit_data(grid_png_bytes(frame), 1))
        self.term.kitty_place(1, cols, rows, x, y)

    # -- dispatch -------------------------------------------------------------
    def render_body(self):
        width, height = self.term.cols, self.term.rows
        self.kitty_geo = None
        if self.sudo_prompt:
            return self.render_sudo_prompt(width, height)
        if self.screen == "main":
            return self.render_main(width, height)
        if self.screen == "configs":
            return self.render_configs(width, height)
        if self.screen == "test":
            return self.render_test(width, height)
        if self.screen == "versions":
            return self.render_versions(width, height)
        if self.screen == "update":
            return self.render_update(width, height)
        if self.screen == "status":
            return self.render_status(width, height)
        if self.screen == "diagnostics":
            return self.render_diagnostics(width, height)
        if self.screen == "settings":
            return self.render_settings(width, height)
        if self.screen == "about":
            return self.render_about(width)
        key = self.screen
        label, desc = next(((i[1], i[2]) for i in MAIN_ITEMS if i[0] == key), (key, ""))
        return self.render_info(label, self.detail_lines(self.box_width(width) - 4), width, height)

    def render(self):
        self.kitty_pending = None
        lines = self.render_body()
        rows, cols = self.term.rows, self.term.cols
        if 0 < len(lines) < rows:
            pad = (rows - len(lines)) // 2
            lines = [""] * pad + lines
        centred = []
        for line in lines:
            gap = max(0, (cols - dwidth(line)) // 2)
            centred.append(" " * gap + line)
        if self.kitty_pending and self.kitty:
            cells_w, cells_h = self.kitty_pending
            pad = (rows - len(lines)) // 2 if 0 < len(lines) < rows else 0
            self.kitty_geo = (cells_w, cells_h, max(0, (cols - cells_w) // 2), pad)
        return centred

    # -- input ----------------------------------------------------------------
    def handle_key(self, key):
        th = self.theme
        if self.sudo_prompt:
            if key in ("ESC",):
                self.cancel_sudo()
            elif key in ("ENTER", "\r", "\n"):
                self.submit_sudo_password()
            elif key in ("BACKSPACE", "\x7f", "\x08"):
                self.sudo_prompt["value"] = self.sudo_prompt["value"][:-1]
            elif len(key) == 1 and key.isprintable():
                if len(self.sudo_prompt["value"]) < 128:
                    self.sudo_prompt["value"] += key
            return True
        if self.screen == "main":
            if key in ("DOWN", "j"):
                self.cursor = (self.cursor + 1) % len(MAIN_ITEMS)
            elif key in ("UP", "k"):
                self.cursor = (self.cursor - 1) % len(MAIN_ITEMS)
            elif key in ("ENTER", "\r", "\n"):
                section = MAIN_ITEMS[self.cursor][0]
                if section in ("status", "configs", "test", "versions", "update", "settings",
                               "diagnostics", "about"):
                    self.screen = section
                    if section == "diagnostics":
                        self.refresh_diagnostics()
                    elif section == "test":
                        self.test_stage = "config"
                        self.test_cfg_cursor = self.cfg_cursor
                        self.ensure_test_domains()
                else:
                    self.notify("use the menu below; service actions live in Service")
            elif key == "q":
                return False
        elif self.screen == "configs":
            items = self.config_items()
            if key == "ESC":
                self.screen = "main"
            elif key in ("DOWN", "j") and items:
                self.cfg_cursor = (self.cfg_cursor + 1) % len(items)
            elif key in ("UP", "k") and items:
                self.cfg_cursor = (self.cfg_cursor - 1) % len(items)
            elif key in ("ENTER", "\r", "\n") and items:
                self.apply_config(items[self.cfg_cursor][1])
        elif self.screen == "test":
            if self.test_stage == "config":
                items = self.config_items()
                if key == "ESC":
                    self.screen = "main"
                elif key in ("DOWN", "j") and items:
                    self.test_cfg_cursor = (self.test_cfg_cursor + 1) % len(items)
                elif key in ("UP", "k") and items:
                    self.test_cfg_cursor = (self.test_cfg_cursor - 1) % len(items)
                elif key in ("ENTER", "\r", "\n") and items:
                    self.test_config = items[self.test_cfg_cursor][1]
                    self.apply_config(self.test_config, on_done=self.enter_test_run)
            else:
                if key == "ESC":
                    self.test_stage = "config"
                elif key in ("c",):
                    self.test_stage = "config"
                elif key in ("DOWN", "j") and self.test_domains:
                    self.test_cursor = (self.test_cursor + 1) % len(self.test_domains)
                elif key in ("UP", "k") and self.test_domains:
                    self.test_cursor = (self.test_cursor - 1) % len(self.test_domains)
                elif key == "a":
                    self.run_test_command(None)
                elif key in ("ENTER", "\r", "\n") and self.test_domains:
                    self.run_test_command([self.test_domains[self.test_cursor]])
                elif key == "e":
                    self.edit_test_domains()
        elif self.screen == "versions":
            if key == "ESC":
                self.screen = "main"
            elif key in ("DOWN", "j"):
                self.ver_cursor = (self.ver_cursor + 1) % len(VERSIONS)
            elif key in ("UP", "k"):
                self.ver_cursor = (self.ver_cursor - 1) % len(VERSIONS)
            elif key in ("ENTER", "\r", "\n"):
                if self.fake_progress is None:
                    self.fake_progress = VERSIONS[self.ver_cursor][0]
                    self.fake_progress_start = time.monotonic()
        elif self.screen == "update":
            if key == "ESC":
                self.screen = "main"
            elif key in ("c", "u"):
                self.notify("trial UI: update actions are mocked")
        elif self.screen == "status":
            if key == "ESC":
                self.screen = "main"
            elif key in ("s", "x", "r", "e", "d", "i", "f"):
                self.service_action({"s": "start", "x": "stop", "r": "restart",
                                     "e": "enable", "d": "disable", "i": "install",
                                     "f": "foreground"}[key])
        elif self.screen == "diagnostics":
            visible = max(3, self.term.rows - 10)
            if key == "ESC":
                self.screen = "main"
            elif key in ("DOWN", "j"):
                self.diag_scroll += 1
            elif key in ("UP", "k"):
                self.diag_scroll -= 1
            elif key == "PGDN":
                self.diag_scroll += visible
            elif key == "PGUP":
                self.diag_scroll -= visible
            elif key == "g":
                self.diag_scroll = 0
            elif key == "G":
                self.diag_scroll = len(self.diag_lines)
            elif key in ("R", "r"):
                self.refresh_diagnostics()
        elif self.screen == "settings":
            if key == "ESC":
                self.screen = "main"
            elif key in ("DOWN", "j"):
                self.set_cursor = (self.set_cursor + 1) % 3
            elif key in ("UP", "k"):
                self.set_cursor = (self.set_cursor - 1) % 3
            elif key in ("LEFT", "RIGHT", "ENTER", "\r", "\n"):
                if self.set_cursor == 2:
                    modes = ["on", "off"]
                    cur = "on" if self.anim_on else "off"
                    step = -1 if key == "LEFT" else 1
                    self.set_animation(modes[(modes.index(cur) + step) % len(modes)])
                elif self.set_cursor == 0:
                    names = list(SCHEMES)
                    step = -1 if key == "LEFT" else 1
                    idx = names.index(self.scheme) if self.scheme in names else 0
                    self.apply_scheme(names[(idx + step) % len(names)])
                else:
                    modes = ["auto", "on", "off"]
                    cur = self.state.get("kitty", "auto")
                    step = -1 if key == "LEFT" else 1
                    idx = modes.index(cur) if cur in modes else 0
                    self.set_kitty(modes[(idx + step) % len(modes)])
        elif self.screen == "about":
            if key == "ESC":
                self.screen = "main"
            elif key in ("v", "V"):
                self.art_full = not self.art_full
                self.notify("full-art mode" if self.art_full else "info mode")
            elif key in ("r", "R"):
                self.reroll_variant()
        else:
            if key == "ESC":
                self.screen = "main"
        if key == "?" and self.screen == "main":
            self.notify("keys: ↑↓/jk move · Enter open · Esc back · q quit", 3.0)
        return True

    def tick(self):
        if self.fake_progress is not None:
            if time.monotonic() - self.fake_progress_start >= 1.8:
                ver = self.fake_progress
                self.fake_progress = None
                self.notify(f"trial UI: rollback to {ver} disabled (no download logic)", 3.0)
        return True

    def run(self):
        if not self.term.tty:
            self.term.write("kestrel-menu is an interactive TUI; use --dump/--art here\n")
            return 0
        self.term.enter()
        last = None
        try:
            running = True
            while running:
                if self._dirty:
                    last = None
                    self._dirty = False
                lines = self.render()
                if self.toast and time.monotonic() < self.toast_until:
                    toast = self.theme.style("◆ " + self.toast, fg=self.theme.c_warn, bold=True)
                    lines = lines[: self.term.rows - 2] + [center(toast, self.term.cols)]
                sig = (tuple(lines), self.kitty_geo)
                if sig != last:
                    self.term.kitty_clear()
                    self.term.render(lines)
                    self.draw_kitty()
                    last = sig
                key = self.term.read_key(0.08)
                if key == "QUIT":
                    break
                if key:
                    running = self.handle_key(key)
                self.tick()
                now = time.monotonic()
                if (self.anim_on and self.term.tty and not self.sudo_prompt
                        and self.screen in ("main", "about")
                        and now - self.last_anim >= self.anim_interval):
                    self.anim_index = (self.anim_index + 1) % len(self.anim_frames)
                    self.last_anim = now
                    self._dirty = True
        finally:
            self.term.kitty_clear()
            self.term.leave()
        return 0


# ---------------------------------------------------------------------------
# CLI (art/dump for previewing without a tty)
# ---------------------------------------------------------------------------

def cli():
    args = sys.argv[1:]
    theme = Theme()
    if "--art" in args:
        art = render_halfblock(VARIANTS[0], theme)
        for line in art:
            print(line)
        print()
        for line in wordmark(theme, "KESTREL"):
            print(theme.style(line, fg=theme.c_accent_hi, bold=True))
        return 0
    if "--plain-art" in args:
        art = render_halfblock(VARIANTS[0], theme, mono=True)
        for line in art:
            print(line)
        for line in wordmark(theme):
            print(line)
        return 0
    if "--dump" in args:
        idx = args.index("--dump")
        screen = args[idx + 1] if idx + 1 < len(args) else "main"
        app = App()
        app.screen = screen
        app.term.cols = 100
        app.term.rows = 40
        for line in app.render():
            print(strip_ansi(line))
        return 0
    app = App()
    return app.run()


if __name__ == "__main__":
    raise SystemExit(cli())
