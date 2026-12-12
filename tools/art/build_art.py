#!/usr/bin/env python3
"""Build kestrel-menu art from the 4x4 sprite sheet (256x256).

Each sheet cell is 64x64 - exactly the terminal logo grid we render with half
blocks (64x32 cells), so NOTHING is resampled: every sprite pixel becomes one
logo pixel. The sheet is transparent; per sprite we trim margins, pad to a
centred 64x64 square, map to the exact source palette and also save a 4x
nearest-neighbour PNG (256x256) for the kitty graphics path.

Outputs:
  tools/kestrel_art.py           PALETTE + VARIANTS (16 grids of 64x64)
  tools/art/kestrel-XX-256.png   16 sprites, 256x256, for kitty
  tools/kestrel-menu-art.png     half-block preview of variant 0

Usage: python3 tools/art/build_art.py
"""

from __future__ import annotations

import pathlib
import sys
from collections import Counter

from PIL import Image

HERE = pathlib.Path(__file__).resolve().parent
OUT_MODULE = HERE.parent / "kestrel_art.py"
OUT_PREVIEW = HERE.parent / "kestrel-menu-art.png"
OUT_ANIM = HERE.parent / "kestrel-menu-anim.gif"
SHEET = HERE / "kestrel-sheet-256.png"
BG = (16, 18, 24)
LETTERS = "0123456789abcdefghijklmnopqrstuvwxyz"
CELL = 64
COLS = ROWS = 4


def exact_palette(img, max_colors=32, merge=20, min_count=25):
    """Cluster the flat colours of the sheet; keep the dominant exact colour of
    each cluster so downscaling does not invent/shift colours."""
    counts = Counter(c[:3] for c in img.convert("RGBA").getdata() if c[3] > 200)
    reps = []                       # [color, count]
    for color, n in counts.most_common():
        for rep in reps:
            if sum((a - b) ** 2 for a, b in zip(color, rep[0])) < merge ** 2:
                rep[1] += n
                break
        else:
            reps.append([color, n])
    reps = [r for r in reps if r[1] >= min_count]
    reps.sort(key=lambda r: -r[1])
    colors = [r[0] for r in reps[:max_colors]]
    return sorted(colors, key=lambda c: c[0] * 0.3 + c[1] * 0.6 + c[2] * 0.1)


def nearest(palette, rgb):
    return min(range(len(palette)),
               key=lambda i: sum((a - b) ** 2 for a, b in zip(rgb, palette[i])))


def trim_pad_square(img, size=CELL, pad=2):
    """Trim transparent margins, pad to a centred square of `size` (no scaling)."""
    rgba = img.convert("RGBA")
    bbox = rgba.getbbox()
    if bbox:
        rgba = rgba.crop(bbox)
    w, h = rgba.size
    side = min(size, max(w, h) + 2 * pad)
    out = Image.new("RGBA", (side, side), (0, 0, 0, 0))
    out.paste(rgba, ((side - w) // 2, (side - h) // 2))
    canvas = Image.new("RGBA", (size, size), (0, 0, 0, 0))
    canvas.paste(out, ((size - side) // 2, (size - side) // 2))
    return canvas


def grid_from_image(img, palette):
    rows = []
    for y in range(img.height):
        row = []
        for x in range(img.width):
            r, g, b, a = img.getpixel((x, y))
            row.append("." if a == 0 else LETTERS[nearest(palette, (r, g, b))])
        rows.append("".join(row))
    return tuple(rows)


def upscale_grid(grid, palette, scale=4):
    img = Image.new("RGBA", (len(grid[0]) * scale, len(grid) * scale), (0, 0, 0, 0))
    for y, row in enumerate(grid):
        for x, ch in enumerate(row):
            if ch == ".":
                continue
            color = lift(palette[LETTERS.index(ch)]) + (255,)
            for dy in range(scale):
                for dx in range(scale):
                    img.putpixel((x * scale + dx, y * scale + dy), color)
    return img


def lift(color):
    return (64, 48, 36) if sum(color) < 78 else color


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
                        px[x, cy // 2 * 2 * scale + dy] = lift(palette[LETTERS.index(top)])
                    bot = grid[cy + 1][cx]
                    if bot != ".":
                        px[x, cy // 2 * 2 * scale + scale + dy] = lift(palette[LETTERS.index(bot)])
    img.save(path)


ANIM_PATTERN = ((0, 0), (1, 0), (1, -1), (0, -1), (-1, -1), (-1, 0), (-1, 1), (0, 1))


def shift(grid, dx, dy):
    width = len(grid[0])
    empty = "." * width
    out = []
    for y in range(len(grid)):
        source = y - dy
        if 0 <= source < len(grid):
            row = grid[source]
            out.append("." * dx + row[: width - dx] if dx >= 0 else row[-dx:] + "." * (-dx))
        else:
            out.append(empty)
    return out


def animated_preview(grid, palette, path, scale=8):
    frames = []
    for dx, dy in ANIM_PATTERN:
        frame = shift(grid, dx, dy)
        img = Image.new("RGBA", (len(frame[0]) * scale, (len(frame) // 2) * 2 * scale),
                        BG + (255,))
        px = img.load()
        for cy in range(0, len(frame) - 1, 2):
            for cx in range(len(frame[0])):
                for ddx in range(scale):
                    for ddy in range(scale):
                        x = cx * scale + ddx
                        for ch, off in ((frame[cy][cx], 0), (frame[cy + 1][cx], scale)):
                            if ch != ".":
                                px[x, cy // 2 * 2 * scale + off + ddy] = (
                                    lift(palette[LETTERS.index(ch)]) + (255,))
        frames.append(img.convert("P", palette=Image.ADAPTIVE, colors=64))
    frames[0].save(path, save_all=True, append_images=frames[1:], duration=220, loop=0)


def main():
    sheet = Image.open(SHEET).convert("RGBA")
    palette = exact_palette(sheet)
    print("palette:", palette)
    if len(palette) > len(LETTERS):
        palette = palette[: len(LETTERS)]

    variants = []
    for idx in range(COLS * ROWS):
        col, row = idx % COLS, idx // COLS
        cell = sheet.crop((col * CELL, row * CELL, (col + 1) * CELL, (row + 1) * CELL))
        proc = trim_pad_square(cell)
        grid = grid_from_image(proc, palette)
        variants.append(grid)
        upscale_grid(grid, palette).save(HERE / f"kestrel-{idx:02d}-256.png")

    lines = [
        '"""Generated by tools/art/build_art.py from tools/art/kestrel-sheet-256.png.',
        "",
        "16 kestrel sprites, each a 64x64 terminal grid (half blocks -> 64x32 cells).",
        "Do not edit by hand; rerun the generator after changing the sheet.",
        '"""',
        "",
        "PALETTE = {",
    ]
    for i, (r, g, b) in enumerate(palette):
        lines.append(f'    "{LETTERS[i]}": ({r}, {g}, {b}),')
    lines.append("}")
    lines.append("")
    lines.append("VARIANTS = (")
    for grid in variants:
        lines.append("    (")
        for row in grid:
            lines.append(f'        "{row}",')
        lines.append("    ),")
    lines.append(")")
    lines.append("")
    OUT_MODULE.write_text("\n".join(lines))
    halfblock_preview(variants[0], palette, OUT_PREVIEW)
    animated_preview(variants[0], palette, OUT_ANIM)
    print("wrote", OUT_MODULE, "+", len(variants), "sprites and", OUT_PREVIEW)


if __name__ == "__main__":
    main()
