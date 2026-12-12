#!/usr/bin/env python3
"""Turn the source pixel art into a Serpantinum-style terminal logo.

Dev-time tool (needs Pillow). It keeps the exact source palette and builds ONE
clean pixel grid (40x44, like Serpantinum's LOGO_PIXEL_GRID), plus a small
header mark. `kestrel_art.py` is written with:

    PALETTE   letter -> (r,g,b)
    LOGO_40   the logo, 40 wide x 44 tall, '.' transparent
    MARK_24   24x24 bird crop for the header
    MARK_32   32x32 bird crop for the header

Half blocks give 40x22 terminal cells at native size; full-art mode scales the
grid by whole numbers (crisp, no resampling blur). `kestrel-menu-art.png` is
rendered with the same half-block cells as the TUI.

Usage: python3 tools/art/build_art.py [source.png]
"""

from __future__ import annotations

import pathlib
import sys
from collections import Counter

from PIL import Image

HERE = pathlib.Path(__file__).resolve().parent
OUT_MODULE = HERE.parent / "kestrel_art.py"
OUT_PREVIEW = HERE.parent / "kestrel-menu-art.png"
OUT_TIGHT = HERE / "kestrel-tight.png"
BG = (16, 18, 24)
LETTERS = "0123456789abcdefghijklmnopqrstuvwxyz"


def exact_palette(img, max_colors=12):
    counts = Counter(p for p in img.convert("RGBA").getdata() if p[3] > 128)
    colors = [c[:3] for c, _ in counts.most_common(max_colors)]
    return sorted(set(colors), key=lambda c: c[0] * 0.3 + c[1] * 0.6 + c[2] * 0.1)


def nearest(palette, rgb):
    return min(range(len(palette)),
               key=lambda i: sum((a - b) ** 2 for a, b in zip(rgb, palette[i])))


def pixel_grid(img, palette, w, h, alpha_threshold=96, denoise=False):
    """Majority-vote downscale to a w x h letter grid (crisp, no averaging)."""
    src = img.convert("RGBA")
    sw, sh = src.size
    classes = [-1 if a < alpha_threshold else nearest(palette, (r, g, b))
               for r, g, b, a in src.getdata()]
    rows = []
    for ty in range(h):
        y0, y1 = ty * sh / h, (ty + 1) * sh / h
        row = []
        for tx in range(w):
            x0, x1 = tx * sw / w, (tx + 1) * sw / w
            counts = {}
            total = 0
            for sy in range(int(y0), min(sh, int(y1) + 1)):
                for sx in range(int(x0), min(sw, int(x1) + 1)):
                    idx = classes[sy * sw + sx]
                    total += 1
                    if idx >= 0:
                        counts[idx] = counts.get(idx, 0) + 1
            if not counts or sum(counts.values()) / max(1, total) < 0.3:
                row.append(-1)
                continue
            best = max(counts.items(), key=lambda kv: kv[1])[0]
            if denoise:
                dark = {i for i, c in enumerate(palette) if sum(c) < 190}
                total_ink = sum(counts.values())
                best_n = counts[best]
                if best in dark and best_n / total_ink < 0.55:
                    colored = [(i, n) for i, n in counts.items() if i not in dark]
                    if colored:
                        best = max(colored, key=lambda kv: kv[1])[0]
            row.append(best)
        rows.append(row)
    return rows


def grid_strings(classes):
    return tuple("".join("." if idx < 0 else LETTERS[idx] for idx in row) for row in classes)


def trim_square(img, pad_ratio=0.05):
    """Trim transparent margins, then pad to a centred square (subject fills it)."""
    rgba = img.convert("RGBA")
    bbox = rgba.getbbox()
    if bbox:
        rgba = rgba.crop(bbox)
    w, h = rgba.size
    side = max(w, h)
    pad = int(side * pad_ratio)
    side += 2 * pad
    out = Image.new("RGBA", (side, side), (0, 0, 0, 0))
    out.paste(rgba, ((side - w) // 2, (side - h) // 2))
    return out.resize((256, 256), Image.NEAREST)


def pad(classes, n):
    w = len(classes[0]) + 2 * n
    empty = [-1] * w
    out = [empty[:] for _ in range(n)]
    for row in classes:
        out.append([-1] * n + row + [-1] * n)
    out += [empty[:] for _ in range(n)]
    return out


def halfblock_preview(grid, palette, path, scale=8):
    h, w = len(grid), len(grid[0])
    img = Image.new("RGB", (w * scale, (h // 2) * 2 * scale), BG)
    px = img.load()
    for cy in range(0, h - 1, 2):
        for cx in range(w):
            for dx in range(scale):
                for dy in range(scale):
                    x = cx * scale + dx
                    top = grid[cy][cx]
                    if top != ".":
                        px[x, cy // 2 * 2 * scale + dy] = palette[LETTERS.index(top)]
                    bot = grid[cy + 1][cx]
                    if bot != ".":
                        px[x, cy // 2 * 2 * scale + scale + dy] = palette[LETTERS.index(bot)]
    img.save(path)


def main():
    src = pathlib.Path(sys.argv[1]) if len(sys.argv) > 1 else HERE / "kestrel-256.png"
    img = Image.open(src).convert("RGBA")
    palette = exact_palette(img)
    print("palette:", palette)

    tight = trim_square(img)
    tight.save(OUT_TIGHT)
    logo64 = pixel_grid(tight, palette, 64, 64)     # exact 4:1 from 256: no blur
    logo = pixel_grid(img, palette, 40, 44)
    logo56 = pixel_grid(img, palette, 56, 62)
    mark_src = img.crop((62, 3, 242, 183))
    mark24 = pixel_grid(mark_src, palette, 24, 24)
    mark32 = pixel_grid(mark_src, palette, 32, 32)
    mark40 = pixel_grid(mark_src, palette, 40, 40)

    lines = [
        '"""Generated by tools/art/build_art.py from tools/art/kestrel-256.png.',
        "",
        "Serpantinum-style logo grid: one crisp 40x44 sprite, exact source palette.",
        "Do not edit by hand; rerun the generator after changing the source art.",
        '"""',
        "",
        "PALETTE = {",
    ]
    for i, (r, g, b) in enumerate(palette):
        lines.append(f'    "{LETTERS[i]}": ({r}, {g}, {b}),')
    lines.append("}")
    lines.append("")
    for name, grid in (("LOGO_64", grid_strings(logo64)),
                       ("LOGO_40", grid_strings(logo)),
                       ("LOGO_56", grid_strings(logo56)),
                       ("MARK_24", grid_strings(mark24)),
                       ("MARK_32", grid_strings(mark32)),
                       ("MARK_40", grid_strings(mark40))):
        lines.append(f"{name} = (")
        for row in grid:
            lines.append(f'    "{row}",')
        lines.append(")")
        lines.append("")
    OUT_MODULE.write_text("\n".join(lines))
    halfblock_preview(grid_strings(logo64), palette, OUT_PREVIEW)
    print("wrote", OUT_MODULE, "and", OUT_PREVIEW)


if __name__ == "__main__":
    main()
