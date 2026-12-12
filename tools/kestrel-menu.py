#!/usr/bin/env python3
"""kestrel-menu — TRIAL UI prototype (no real logic).

This is a visual/navigation prototype only: it never touches the network,
systemd, files or the kestrel daemon. All actions are mocked with toasts.
Modelled after Serpantinum's installer TUI: custom ANSI renderer, truecolor /
256 / 16 / NO_COLOR fallbacks, framed cards, pixel-art logo (half blocks),
responsive wordmark, key hints and a rollback/version picker screen.

Run:  python3 tools/kestrel-menu.py            (interactive)
      python3 tools/kestrel-menu.py --art      (print the logo art)
      python3 tools/kestrel-menu.py --dump main|versions|update|configs|about
"""

from __future__ import annotations

import base64
import fcntl
import math
import os
import re
import select
import shutil
import signal
import struct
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


def kitty_transmit(path, image_id, chunk=4096):
    """Return the escape sequence that transmits a PNG (single or chunked)."""
    with open(path, "rb") as fh:
        data = fh.read()
    payload = base64.b64encode(data).decode("ascii")
    seqs = []
    for start in range(0, len(payload), chunk):
        part = payload[start:start + chunk]
        more = 1 if start + chunk < len(payload) else 0
        seqs.append(f"\x1b_Ga=t,f=100,i={image_id},q=2,m={more};{part}\x1b\\")
    return "".join(seqs)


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

    def __init__(self) -> None:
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

        self.bg_page = (16, 18, 24)
        self.c_accent = (232, 168, 74)      # amber (kestrel)
        self.c_accent_hi = (250, 205, 120)
        self.c_text = (232, 230, 224)
        self.c_sub = (168, 164, 154)
        self.c_muted = (110, 108, 102)
        self.c_border = (74, 70, 64)
        self.c_border_hi = (232, 168, 74)
        self.c_success = (150, 200, 140)
        self.c_warn = (240, 190, 110)
        self.c_danger = (230, 120, 120)
        self.c_sel_bg = (48, 42, 32)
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
    SPRITE = ART_MODULE.LOGO_64
    SPRITE_56 = ART_MODULE.LOGO_56
    SPRITE_40 = ART_MODULE.LOGO_40
    SPRITE_MARK = ART_MODULE.MARK_40
else:
    SPRITE_56 = None
    SPRITE_40 = None


def scale_grid(grid, scale):
    """Integer upscale of a pixel grid (crisp blocks, no resampling blur)."""
    out = []
    for row in grid:
        wide = "".join(ch * scale for ch in row)
        out.extend([wide] * scale)
    return out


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
                    out.append(theme.style("▀", fg=palette[ch], bold=True))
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
            trgb, brgb = palette.get(tch), palette.get(bch)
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

CONFIGS = [
    ("all-best.toml", "proven", "YouTube + SoundCloud + Discord"),
    ("youtube-best.toml", "proven", "midsld + disorder"),
    ("soundcloud-best.toml", "proven", "ipfrag(abs:64)"),
    ("discord-best.toml", "proven", "multisplit 3 + udp-fake"),
    ("11-yt-midsld-disorder.toml", "ab", "YouTube A/B"),
    ("03-split-fake.toml", "ab", "old split+fake baseline"),
]

CHANGELOG = [
    ("Added", "udp-fake(blob, repeats) + STUN/RTP detection for Discord RTC"),
    ("Changed", "SoundCloud uses ipfrag(abs:64) (proven faster than reordering)"),
    ("Fixed", "stream plans chunk at 1200 bytes for a 1280-byte path"),
    ("Docs", "lab scenarios for markers, seqovl, udp-fake delivery"),
]

MAIN_ITEMS = [
    ("overview", "Overview", "status, active config, counters"),
    ("configs", "Configs", "proven / experimental / custom profiles"),
    ("versions", "Versions & rollback", "download any version from v0.15.0"),
    ("update", "Update", "check, changelog, staged update"),
    ("service", "Service", "systemd enable/disable, logs"),
    ("privacy", "Privacy", "network calls, zero telemetry"),
    ("diagnostics", "Diagnostics", "doctor, status, dump"),
    ("about", "About", "art, version, keys"),
]


# ---------------------------------------------------------------------------
# Screens
# ---------------------------------------------------------------------------

class App:
    def __init__(self):
        self.theme = Theme()
        self.term = Terminal()
        self.screen = "main"
        self.cursor = 0
        self.ver_cursor = 0
        self.cfg_cursor = 0
        self.toast = ""
        self.toast_until = 0.0
        self.trial_badge = "TRIAL UI · no real logic"
        self.fake_progress = None
        self.fake_progress_start = 0.0
        self.art_full = False
        self.kitty = kitty_supported() and self.term.tty
        self.kitty_geo = None
        self.kitty_pending = None
        self.kitty_sent = False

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
        mark_w = len(SPRITE_MARK[0]) if SPRITE_MARK else 0
        for art_w in (36, 32, 24, 20, 16, 0):
            if art_w and art_w > mark_w:
                continue
            art = render_halfblock(downsample(SPRITE_MARK, art_w, art_w), th) if art_w else []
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
                         right_badge=th.style("v0.25.0", fg=th.c_muted)))
        out.append("")
        out.append(key_hints(th, [("↑↓", "move"), ("Enter", "open"), ("?", "keys"), ("q", "quit")], bw))
        return out

    def detail_lines(self, width):
        th = self.theme
        key = MAIN_ITEMS[self.cursor][0]
        if key == "overview":
            return [
                th.style("Status", fg=th.c_sub, bold=True),
                th.style("● running", fg=th.c_success, bold=True) + th.style("  systemd: enabled", fg=th.c_muted),
                "config  " + th.style("all-best.toml", fg=th.c_accent_hi) + th.style("  proven", fg=th.c_success),
                "uptime  3h 12m" + th.style("   packets 1.2M · fakes 9", fg=th.c_muted),
                "",
                th.style("last events", fg=th.c_sub, bold=True),
                th.style("  youtube.com   split midsld+disorder", fg=th.c_text),
                th.style("  discord.com   multisplit(3)  · RTC 41 ms", fg=th.c_text),
                th.style("  soundcloud    ipfrag(abs:64)", fg=th.c_text),
            ]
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
        if key == "service":
            return [th.style("Service", fg=th.c_sub, bold=True),
                    "unit     kestrel.service",
                    "state    " + th.style("active", fg=th.c_success) + " · enabled",
                    "", th.style("trial: start/stop/enable are mocked", fg=th.c_warn)]
        if key == "privacy":
            return [th.style("Telemetry: OFF (always)", fg=th.c_success, bold=True),
                    th.style("Sends: nothing in this trial build", fg=th.c_text),
                    th.style("Update check: GET GitHub releases (future)", fg=th.c_text),
                    th.style("Never: configs, counters, hostnames, IDs", fg=th.c_muted)]
        if key == "diagnostics":
            return [th.style("Diagnostics", fg=th.c_sub, bold=True),
                    "doctor    caps ok · nft ok · nfqueue ok",
                    "dump      last 40 decisions (mock)",
                    "capture   /tmp/kestrel.pcapng (mock)"]
        if key == "about":
            return [th.style("kestrel-menu", fg=th.c_sub, bold=True),
                    "trial UI prototype · Python · no logic",
                    "modelled after Serpantinum installer TUI",
                    "", th.style("keys: ↑↓ j k · Enter · Esc · q", fg=th.c_muted)]
        return []

    # -- configs screen -------------------------------------------------------
    def render_configs(self, width, height):
        th = self.theme
        bw = self.box_width(width)
        title = th.style("Configs", fg=th.c_accent, bold=True)
        rows = []
        for idx, (name, badge, desc) in enumerate(CONFIGS):
            sel = idx == self.cfg_cursor
            mark = th.style("❯ ", fg=th.c_accent_hi, bold=True) if sel else "  "
            badge_s = pill(th, badge, th.c_success if badge == "proven" else th.c_warn)
            rows.append(mark + pad(name, 26) + " " + pad(badge_s, 10) + " " + th.style(desc, fg=th.c_muted))
        body = frame(th, rows, bw, title="configs", color=th.c_border_hi,
                     right_badge=th.style("4 proven · 2 ab", fg=th.c_muted))
        out = [th.style("Configs", fg=th.c_text, bold=True), ""] + body + [""]
        out.append(key_hints(th, [("↑↓", "move"), ("Enter", "apply (mock)"), ("Esc", "back")], bw))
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
        if self.art_full and self.kitty and os.path.isfile(KITTY_IMAGE):
            max_rows = max(4, rows - 3)
            cols = min(width - 2, 2 * max_rows)
            cols -= cols % 2
            place_rows = cols // 2
            self.kitty_geo = (cols, place_rows, max(0, (width - cols) // 2), 0)
            lines = ["" for _ in range(place_rows + 2)]
            lines.append(th.style("v back to info · Esc back · q quit", fg=th.c_muted))
            return lines[:rows]
        if self.art_full:
            scale = 1
            for cand in (4, 3, 2, 1):
                if len(SPRITE[0]) * cand <= width - 2 and (len(SPRITE) // 2) * cand + 2 <= rows:
                    scale = cand
                    break
            art = render_halfblock(scale_grid(SPRITE, scale), th)
            lines = list(art)
            lines.append(th.style("v back to info · Esc back · q quit", fg=th.c_muted))
            return lines[:rows]

        if self.kitty and os.path.isfile(KITTY_IMAGE):
            cells_w = 0
            for cand in (72, 64, 56, 48, 40, 32):
                if cand <= width - 2 and cand // 2 + 11 <= rows:
                    cells_w = cand
                    break
            if cells_w:
                art_rows = cells_w // 2
                lines = [""] * art_rows
                room = rows - art_rows - 2
                big_w = dwidth(wordmark(th, "KESTREL-MENU", "big")[0])
                mid_w = dwidth(wordmark(th, "KESTREL-MENU", "mid")[0])
                if room >= 7 and big_w <= width - 2:
                    wm = wordmark(th, "KESTREL-MENU", "big")
                elif room >= 6 and mid_w <= width - 2:
                    wm = wordmark(th, "KESTREL-MENU", "mid")
                else:
                    wm = []
                if wm:
                    lines.append("")
                    lines += [th.style(line, fg=th.c_accent_hi, bold=True) for line in wm]
                if len(lines) + 4 <= rows:
                    lines.append("")
                    lines.append(th.style("kestrel-menu · trial UI prototype", fg=th.c_sub))
                    lines.append(th.style("no logic · no network · no telemetry", fg=th.c_muted))
                if len(lines) + 2 <= rows:
                    lines += ["", th.style("↑↓ move · v full art · Esc back · q quit", fg=th.c_muted)]
                self.kitty_pending = (cells_w, art_rows)
                return lines[:rows]

        art = render_halfblock(SPRITE_40 if SPRITE_40 else SPRITE, th)
        for grid in (SPRITE, SPRITE_56, SPRITE_40):
            if grid is None:
                continue
            cand = render_halfblock(grid, th)
            if (len(cand[0]) + 2 <= width and len(cand) + 1 + 6 + 2 <= rows):
                art = cand
                break
        wm = []
        room = rows - len(art) - 2
        big_w = dwidth(wordmark(th, "KESTREL-MENU", "big")[0])
        mid_w = dwidth(wordmark(th, "KESTREL-MENU", "mid")[0])
        if room >= 7 and big_w <= width - 2:
            wm = wordmark(th, "KESTREL-MENU", "big")
        elif room >= 6 and mid_w <= width - 2:
            wm = wordmark(th, "KESTREL-MENU", "mid")
        lines = list(art)
        if wm:
            lines.append("")
            lines += [th.style(line, fg=th.c_accent_hi, bold=True) for line in wm]
        lines.append("")
        lines.append(th.style("kestrel-menu · trial UI prototype", fg=th.c_sub))
        lines.append(th.style("no logic · no network · no telemetry", fg=th.c_muted))
        if len(lines) + 2 <= rows:
            lines += ["", th.style("↑↓ move · v full art · Esc back · q quit", fg=th.c_muted)]
        return lines[:rows]

        if self.kitty and os.path.isfile(KITTY_IMAGE):
            cells_w = 0
            for cand in (72, 64, 56, 48, 40, 32):
                if cand <= width - 2 and cand // 2 + 11 <= rows:
                    cells_w = cand
                    break
            if cells_w:
                art_rows = cells_w // 2
                lines = [""] * art_rows
                room = rows - art_rows - 2
                big_w = dwidth(wordmark(th, "KESTREL-MENU", "big")[0])
                mid_w = dwidth(wordmark(th, "KESTREL-MENU", "mid")[0])
                if room >= 7 and big_w <= width - 2:
                    wm = wordmark(th, "KESTREL-MENU", "big")
                elif room >= 6 and mid_w <= width - 2:
                    wm = wordmark(th, "KESTREL-MENU", "mid")
                else:
                    wm = []
                if wm:
                    lines.append("")
                    lines += [th.style(line, fg=th.c_accent_hi, bold=True) for line in wm]
                if len(lines) + 4 <= rows:
                    lines.append("")
                    lines.append(th.style("kestrel-menu · trial UI prototype", fg=th.c_sub))
                    lines.append(th.style("no logic · no network · no telemetry", fg=th.c_muted))
                if len(lines) + 2 <= rows:
                    lines += ["", th.style("↑↓ move · v full art · Esc back · q quit", fg=th.c_muted)]
                self.kitty_pending = (cells_w, art_rows)
                return lines[:rows]

        art = render_halfblock(SPRITE_40 if SPRITE_40 else SPRITE, th)
        for grid in (SPRITE, SPRITE_56, SPRITE_40):
            if grid is None:
                continue
            cand = render_halfblock(grid, th)
            if (len(cand[0]) + 2 <= width and len(cand) + 1 + 6 + 2 <= rows):
                art = cand
                break
        wm = []
        room = rows - len(art) - 2
        big_w = dwidth(wordmark(th, "KESTREL-MENU", "big")[0])
        mid_w = dwidth(wordmark(th, "KESTREL-MENU", "mid")[0])
        if room >= 7 and big_w <= width - 2:
            wm = wordmark(th, "KESTREL-MENU", "big")
        elif room >= 6 and mid_w <= width - 2:
            wm = wordmark(th, "KESTREL-MENU", "mid")
        lines = list(art)
        if wm:
            lines.append("")
            lines += [th.style(line, fg=th.c_accent_hi, bold=True) for line in wm]
        lines.append("")
        lines.append(th.style("kestrel-menu · trial UI prototype", fg=th.c_sub))
        lines.append(th.style("no logic · no network · no telemetry", fg=th.c_muted))
        lines = art + ([""] + wm if wm else [])
        if captions:
            lines += [""]
            lines.append(center(th.style("kestrel-menu · trial UI prototype", fg=th.c_sub), width))
            lines.append(center(th.style("no logic · no network · no telemetry", fg=th.c_muted), width))
        if len(lines) + 2 <= rows:
            lines += ["", th.style("↑↓ move · v full art · Esc back · q quit", fg=th.c_muted)]
        return lines[:rows]

    def draw_kitty(self):
        """Show the real 256px PNG through the kitty protocol when supported."""
        if not self.kitty or not self.kitty_geo or not os.path.isfile(KITTY_IMAGE):
            return
        cols, rows, x, y = self.kitty_geo
        if not self.kitty_sent:
            self.term.write(kitty_transmit(KITTY_IMAGE, 1))
            self.kitty_sent = True
        self.term.kitty_place(1, cols, rows, x, y)

    # -- dispatch -------------------------------------------------------------
    def render_body(self):
        width, height = self.term.cols, self.term.rows
        self.kitty_geo = None
        if self.screen == "main":
            return self.render_main(width, height)
        if self.screen == "configs":
            return self.render_configs(width, height)
        if self.screen == "versions":
            return self.render_versions(width, height)
        if self.screen == "update":
            return self.render_update(width, height)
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
        if self.screen == "main":
            if key in ("DOWN", "j"):
                self.cursor = (self.cursor + 1) % len(MAIN_ITEMS)
            elif key in ("UP", "k"):
                self.cursor = (self.cursor - 1) % len(MAIN_ITEMS)
            elif key in ("ENTER", "\r", "\n"):
                section = MAIN_ITEMS[self.cursor][0]
                if section == "configs":
                    self.screen = "configs"
                elif section == "versions":
                    self.screen = "versions"
                elif section == "update":
                    self.screen = "update"
                elif section == "about":
                    self.screen = "about"
                else:
                    self.notify(f"trial UI: '{section}' is mocked (no logic)")
            elif key == "q":
                return False
        elif self.screen == "configs":
            if key == "ESC":
                self.screen = "main"
            elif key in ("DOWN", "j"):
                self.cfg_cursor = (self.cfg_cursor + 1) % len(CONFIGS)
            elif key in ("UP", "k"):
                self.cfg_cursor = (self.cfg_cursor - 1) % len(CONFIGS)
            elif key in ("ENTER", "\r", "\n"):
                self.notify(f"trial UI: apply '{CONFIGS[self.cfg_cursor][0]}' disabled")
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
        elif self.screen == "about":
            if key == "ESC":
                self.screen = "main"
            elif key in ("v", "V"):
                self.art_full = not self.art_full
                self.notify("full-art mode" if self.art_full else "info mode")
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
        art = render_halfblock(SPRITE, theme)
        for line in art:
            print(line)
        print()
        for line in wordmark(theme, "KESTREL"):
            print(theme.style(line, fg=theme.c_accent_hi, bold=True))
        return 0
    if "--plain-art" in args:
        art = render_halfblock(SPRITE, theme, mono=True)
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
