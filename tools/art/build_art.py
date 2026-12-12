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
LETTERS = "0123456789abcdef"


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


def extract_palette(img, k=12):
    px = [(r, g, b) for r, g, b, a in img.convert("RGBA").getdata() if a > 160]
    px = px[:: max(1, len(px) // 16000)]
    px.sort(key=lambda c: c[0] * 0.3 + c[1] * 0.6 + c[2] * 0.1)
    centers = [px[min(len(px) - 1, int((i + 0.5) * len(px) / k))] for i in range(k)]
    for _ in range(14):
        groups = [[] for _ in range(k)]
        for r, g, b in px:
            best, best_d = 0, 1 << 30
            for i, (cr, cg, cb) in enumerate(centers):
                d = (r - cr) ** 2 + (g - cg) ** 2 + (b - cb) ** 2
                if d < best_d:
                    best, best_d = i, d
            groups[best].append((r, g, b))
        for i, grp in enumerate(groups):
            if grp:
                n = len(grp)
                centers[i] = (sum(c[0] for c in grp) / n, sum(c[1] for c in grp) / n,
                              sum(c[2] for c in grp) / n)
    palette = [(round(r), round(g), round(b)) for r, g, b in centers]
    # Merge near-duplicate colours (k-means often splits the outline into
    # several near-blacks), keeping the result inside the 16-letter alphabet.
    merged: list[tuple[int, int, int]] = []
    for color in palette:
        for i, other in enumerate(merged):
            if sum((a - b) ** 2 for a, b in zip(color, other)) < 26 ** 2:
                merged[i] = tuple(round((a + b) / 2) for a, b in zip(color, other))
                break
        else:
            merged.append(color)
    while len(merged) > 16:
        best = min(((sum((a - b) ** 2 for a, b in zip(merged[i], merged[j])), i, j)
                    for i in range(len(merged)) for j in range(i + 1, len(merged))))
        _, i, j = best
        merged[i] = tuple(round((a + b) / 2) for a, b in zip(merged[i], merged[j]))
        del merged[j]
    return sorted(merged, key=lambda c: c[0] * 0.3 + c[1] * 0.6 + c[2] * 0.1)


def nearest(palette, rgb):
    r, g, b = rgb
    best, best_d = 0, 1 << 30
    for i, (pr, pg, pb) in enumerate(palette):
        d = (r - pr) ** 2 + (g - pg) ** 2 + (b - pb) ** 2
        if d < best_d:
            best, best_d = i, d
    return best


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
    palette = extract_palette(img, 20)
    print("palette:", palette)

    big = area_resize(img, 96, 96)
    med = area_resize(img, 64, 64)
    small = area_resize(img, 48, 48)
    # header mark: the bird itself (no branch) so it stays readable when small
    mark_src = img.crop((84, 6, 224, 170)).resize((96, 96), Image.BOX)
    mark_cells = area_resize(mark_src, 24, 24)
    mark32_cells = area_resize(mark_src, 32, 32)

    grids = {
        "GRID_96": grid_from_cells(big, palette),
        "GRID_64": grid_from_cells(med, palette),
        "GRID_48": grid_from_cells(small, palette),
        "MARK_24": grid_from_cells(mark_cells, palette),
        "MARK_32": grid_from_cells(mark32_cells, palette),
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
    render_preview(med, palette, OUT_PREVIEW)
    print("wrote", OUT_MODULE, "and", OUT_PREVIEW)


if __name__ == "__main__":
    main()
