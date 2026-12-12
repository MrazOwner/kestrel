#!/usr/bin/env python3
"""Convert a pixel-art PNG into terminal palette grids for kestrel-menu.

Dev-time tool (needs Pillow). Produces ../kestrel_art.py with:
  PALETTE        letter -> (r,g,b)
  GRID_96/64/48  full scene grids ('.' = transparent)
  MARK_24        compact header mark (bird crop)
and ../kestrel-menu-art.png, a preview rendered exactly like the terminal
(half blocks on an 8x16 pixel cell grid).

Usage: python3 tools/art/build_art.py [source.png]
"""

from __future__ import annotations

import pathlib
import sys

from PIL import Image

HERE = pathlib.Path(__file__).resolve().parent
OUT_MODULE = HERE.parent / "kestrel_art.py"
OUT_PREVIEW = HERE.parent / "kestrel-menu-art.png"
BG = (16, 18, 24)
LETTERS = "0123456789abcdefghijklmnopqrstuvwxyz"


def premultiplied(img):
    px = list(img.convert("RGBA").getdata())
    return [(r * a / 255.0, g * a / 255.0, b * a / 255.0, a / 255.0) for r, g, b, a in px]


def area_resize(img, w, h):
    src_w, src_h = img.size
    data = premultiplied(img)
    out = []
    for ty in range(h):
        y0, y1 = ty * src_h / h, (ty + 1) * src_h / h
        row = []
        for tx in range(w):
            x0, x1 = tx * src_w / w, (tx + 1) * src_w / w
            r = g = b = a = area = 0.0
            for sy in range(int(y0), min(src_h, int(y1) + 1)):
                oy = max(0.0, min(y1, sy + 1) - max(y0, sy))
                if oy <= 0:
                    continue
                for sx in range(int(x0), min(src_w, int(x1) + 1)):
                    ox = max(0.0, min(x1, sx + 1) - max(x0, sx))
                    if ox <= 0:
                        continue
                    wgt = ox * oy
                    pr, pg, pb, pa = data[sy * src_w + sx]
                    r += pr * wgt
                    g += pg * wgt
                    b += pb * wgt
                    a += pa * wgt
                    area += wgt
            if area <= 0:
                row.append((0.0, 0.0, 0.0, 0.0))
                continue
            alpha = a / area
            if alpha > 0.001:
                row.append((r / (alpha * area), g / (alpha * area), b / (alpha * area), alpha))
            else:
                row.append((0.0, 0.0, 0.0, 0.0))
        out.append(row)
    return out


def extract_palette(img, max_colors=12):
    """Exact dominant colours of the source art (no k-means / no averaging).

    Pixel art already uses a fixed palette. Keeping the exact source colours
    and mapping rare shades to the nearest dominant one keeps edges crisp and
    avoids the speckled "blurred" look from averaging.
    """
    from collections import Counter

    counts = Counter(p for p in img.convert("RGBA").getdata() if p[3] > 128)
    colors = [c[:3] for c, _ in counts.most_common(max_colors)]
    return sorted(set(colors), key=lambda c: c[0] * 0.3 + c[1] * 0.6 + c[2] * 0.1)


def nearest_palette_index(palette, r, g, b):
    best, best_d = 0, 1 << 30
    for i, (pr, pg, pb) in enumerate(palette):
        d = (r - pr) ** 2 + (g - pg) ** 2 + (b - pb) ** 2
        if d < best_d:
            best, best_d = i, d
    return best


def majority_resize(img, palette, w, h, alpha_threshold=96):
    """Crisp pixel-art downscale: nearest palette colour + majority vote.

    Area averaging blurs the sprite; for pixel art we map every source pixel to
    the limited palette first, then each target cell takes the most frequent
    colour. Edges stay blocky and the outline survives.
    """
    src = img.convert("RGBA")
    sw, sh = src.size
    data = list(src.getdata())
    classes = []
    for r, g, b, a in data:
        classes.append(-1 if a < alpha_threshold else nearest_palette_index(palette, r, g, b))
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
            if total == 0 or not counts:
                row.append(-1)
                continue
            covered = sum(counts.values()) / total
            if covered < 0.3:
                row.append(-1)
            else:
                row.append(max(counts.items(), key=lambda kv: kv[1])[0])
        rows.append(row)
    return rows


def grid_from_classes(classes, palette):
    rows = []
    for row in classes:
        rows.append("".join("." if idx < 0 else LETTERS[idx] for idx in row))
    return tuple(rows)


def grid_from_cells(cells, palette, threshold=0.34):
    rows = []
    for row in cells:
        out = []
        for r, g, b, a in row:
            out.append("." if a < threshold else LETTERS[nearest(palette, (r, g, b))])
        rows.append("".join(out))
    return tuple(rows)


def cell_at(cells, x, y):
    if y < 0 or y >= len(cells) or x < 0 or x >= len(cells[0]):
        return (0.0, 0.0, 0.0, 0.0)
    return cells[y][x]


def rgba(cell):
    r, g, b, a = cell
    return (int(r), int(g), int(b), int(a * 255))


def render_preview_classes(classes, palette, path, cell_w=8, cell_h=16):
    h, w = len(classes), len(classes[0])
    img = Image.new("RGBA", (w * cell_w, h * cell_h // 2), BG + (255,))
    pix = img.load()
    for cy in range(0, h, 2):
        for cx in range(w):
            top = classes[cy][cx]
            bot = classes[cy + 1][cx] if cy + 1 < h else -1
            for dx in range(cell_w):
                for dy in range(cell_h // 2):
                    x, y = cx * cell_w + dx, (cy // 2) * cell_h + dy
                    if top >= 0:
                        pix[x, y] = palette[top] + (255,)
                    if bot >= 0:
                        pix[x, y + cell_h // 2] = palette[bot] + (255,)
    img.save(path)


DOT_BITS = {(0, 0): 0x01, (0, 1): 0x02, (0, 2): 0x04, (1, 0): 0x08,
            (1, 1): 0x10, (1, 2): 0x20, (0, 3): 0x40, (1, 3): 0x80}


def render_preview_braille(grid, palette, path, cell_w=8, cell_h=16):
    h, w = len(grid), len(grid[0])
    rows, cols = (h + 3) // 4, (w + 1) // 2
    img = Image.new("RGBA", (cols * cell_w, rows * cell_h), BG + (255,))
    pix = img.load()
    for ry in range(rows):
        for rx in range(cols):
            counts = {}
            bits = 0
            for dy in range(4):
                for dx in range(2):
                    y, x = ry * 4 + dy, rx * 2 + dx
                    if y >= h or x >= w:
                        continue
                    ch = grid[y][x]
                    if ch == ".":
                        continue
                    bits |= DOT_BITS[(dx, dy)]
                    counts[ch] = counts.get(ch, 0) + 1
            if not counts:
                continue
            ch = max(counts.items(), key=lambda kv: kv[1])[0]
            color = palette[LETTERS.index(ch)]
            if sum(color) < 180:                 # keep the outline visible
                color = (86, 82, 78)
            for (dx, dy), bit in DOT_BITS.items():
                if bits & bit:
                    x, y = rx * cell_w + dx * 4, ry * cell_h + dy * 4
                    for px in range(4):
                        for py in range(4):
                            pix[x + px, y + py] = color + (255,)
    img.save(path)


def render_preview(cells, palette, path, cell_w=8, cell_h=16):
    h, w = len(cells), len(cells[0])
    img = Image.new("RGBA", (w * cell_w, h * cell_h // 2), BG + (255,))
    pix = img.load()
    for cy in range(0, h, 2):
        for cx in range(w):
            top = rgba(cell_at(cells, cx, cy))
            bot = rgba(cell_at(cells, cx, cy + 1))
            for dx in range(cell_w):
                for dy in range(cell_h // 2):
                    x, y = cx * cell_w + dx, (cy // 2) * cell_h + dy
                    if top[3] > 128:
                        pix[x, y] = (top[0], top[1], top[2], 255)
                    if bot[3] > 128:
                        pix[x, y + cell_h // 2] = (bot[0], bot[1], bot[2], 255)
    img.save(path)


def main():
    src = pathlib.Path(sys.argv[1]) if len(sys.argv) > 1 else HERE / "kestrel-256.png"
    img = Image.open(src).convert("RGBA")
    palette = extract_palette(img)
    print("palette:", palette)

    giant = majority_resize(img, palette, 192, 192)
    huge = majority_resize(img, palette, 128, 128)
    big = majority_resize(img, palette, 96, 96)
    med = majority_resize(img, palette, 64, 64)
    small = majority_resize(img, palette, 48, 48)
    tiny = majority_resize(img, palette, 32, 32)
    # header mark: the bird itself (no branch) so it stays readable when small
    mark_src = img.crop((62, 3, 242, 183))
    mark24 = majority_resize(mark_src, palette, 24, 24)
    mark32 = majority_resize(mark_src, palette, 32, 32)

    def pad(classes, n):
        w = len(classes[0]) + 2 * n
        empty = [-1] * w
        out = [empty[:] for _ in range(n)]
        for row in classes:
            out.append([-1] * n + row + [-1] * n)
        out += [empty[:] for _ in range(n)]
        return out

    mark36 = pad(mark32, 2)

    grids = {
        "GRID_192": grid_from_classes(giant, palette),
        "GRID_128": grid_from_classes(huge, palette),
        "GRID_96": grid_from_classes(big, palette),
        "GRID_64": grid_from_classes(med, palette),
        "GRID_48": grid_from_classes(small, palette),
        "GRID_32": grid_from_classes(tiny, palette),
        "MARK_24": grid_from_classes(mark24, palette),
        "MARK_32": grid_from_classes(mark32, palette),
        "MARK_36": grid_from_classes(mark36, palette),
    }
    lines = [
        '"""Generated by tools/art/build_art.py from tools/art/kestrel-256.png.',
        "",
        "Do not edit by hand; rerun the generator after changing the source art.",
        '"""',
        "",
        "PALETTE = {",
    ]
    for i, (r, g, b) in enumerate(palette):
        lines.append(f'    "{LETTERS[i]}": ({r}, {g}, {b}),')
    lines.append("}")
    lines.append("")
    for name, grid in grids.items():
        lines.append(f"{name} = (")
        for row in grid:
            lines.append(f'    "{row}",')
        lines.append(")")
        lines.append("")
    OUT_MODULE.write_text("\n".join(lines))
    # The TUI renders art with braille dots (2x4 pixels per terminal cell), so
    # the preview must use the same dots or it does not match the interactive UI.
    render_preview_braille(grid_from_classes(huge, palette), palette, OUT_PREVIEW)
    print("wrote", OUT_MODULE, "and", OUT_PREVIEW)


if __name__ == "__main__":
    main()
