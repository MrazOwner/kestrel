# kestrel-menu (TRIAL UI prototype)

`kestrel-menu.py` is a **visual prototype only**. It never touches the network,
systemd, files or the kestrel daemon: every action is a mocked toast. It exists
to lock the look & feel and navigation before any real logic is written.

Inspired by the Serpantinum installer TUI: custom ANSI renderer with truecolor /
256 / 16 / `NO_COLOR` fallbacks, framed cards, pixel-art logo rendered with
half blocks, responsive block wordmark, key hints and a rollback/version picker.

```bash
python3 tools/kestrel-menu.py            # interactive TUI (needs a tty)
python3 tools/kestrel-menu.py --art      # logo + wordmark (colored)
python3 tools/kestrel-menu.py --plain-art
python3 tools/kestrel-menu.py --dump main|configs|versions|update|about
```

Screens:

- **Overview** — mocked status, active config, counters, recent events;
- **Configs** — proven / ab profiles with badges (`apply` mocked);
- **Versions & rollback** — list of versions from `v0.15.0` to `v0.25.0` with a
  mocked staged-download progress bar (`Enter` starts the fake download);
- **Update** — mocked version check + changelog card;
- **Service / Privacy / Diagnostics / About** — static cards;
- **About** — full pixel-art scene + wordmark.

`kestrel-menu-art.png` is a rendered preview of the pixel-art sprite.

Next iteration (real logic, not this prototype): git-based update/rollback
(staged replace, checksum, health check, rollback), systemd/service actions,
config validation via `kestrel config check`, zero telemetry guarantee.

Art: the scene is a 64x58 pixel grid rendered to terminal cells with half
blocks; the header uses a cropped 24x24 mark and a 7-row block wordmark that is
picked by terminal width. `kestrel-menu-art.png` is the sprite preview.

The art source is `tools/art/kestrel-256.png` (256x256 pixel-art kestrel on an
oak branch). `tools/art/build_art.py` (Pillow, dev-time only) extracts a limited
palette and generates `tools/kestrel_art.py` with 96x96 / 64x64 / 48x48 terminal
grids plus a 32x32 header mark. `kestrel-menu-art.png` is rendered exactly like
the terminal (half blocks), so it matches the interactive UI. The runtime needs
no Pillow.
