# kestrel-menu (TRIAL UI prototype)

`kestrel-menu.py` is a TUI for the local kestrel daemon. Test runs the kestrel
test command, the menu itself never opens sockets by itself,
systemd, files or the kestrel daemon: every action is a mocked toast. It exists
to lock the look & feel and navigation before any real logic is written.

Inspired by the Serpantinum installer TUI: custom ANSI renderer with truecolor /
256 / 16 / `NO_COLOR` fallbacks, framed cards, pixel-art logo rendered with
half blocks, responsive block wordmark, key hints and a rollback/version picker.

```bash
python3 tools/kestrel-menu.py            # interactive TUI (needs a tty)
python3 tools/kestrel-menu.py --art      # logo + wordmark (colored)
python3 tools/kestrel-menu.py --plain-art
python3 tools/kestrel-menu.py --dump main|configs|test|versions|update|about
```

Screens:

- Overview — mocked status, active config, counters, recent events;
- Configs — proven / ab profiles with badges (`apply` mocked);
- Versions & rollback — list of versions from `v0.15.0` to `v0.25.0` with a
  mocked staged-download progress bar (`Enter` starts the fake download);
- Update — mocked version check + changelog card;
- Service / Privacy / Diagnostics / About — static cards;
- About — a random kestrel sprite out of 16 (from the 4x4 sheet) + wordmark;
  `r` re-rolls the sprite, `v` toggles a full-wallpaper art mode
  (largest grid that fits the terminal, no clipping). Art is drawn with
  braille cells (2x4 dots per terminal cell) so a 30-42 row terminal still
  shows the beak, talons and oak branch; on huge terminals it uses up to the
  192 grid. `KESTREL_MENU_RENDER=halfblock` forces the old half-block renderer
  if the terminal font has no braille glyphs.

`kestrel-menu-art.png` is a rendered preview of the pixel-art sprite.

Next iteration (real logic, not this prototype): git-based update/rollback
(staged replace, checksum, health check, rollback), systemd/service actions,
config validation via `kestrel config check`, zero telemetry guarantee.

Art: the scene is a 64x64 pixel grid rendered to terminal cells with half
blocks; the header uses a smaller mark and a multi-size wordmark picked by
terminal width. `kestrel-menu-art.png` is the sprite preview and
`kestrel-menu-anim.gif` previews the logo animation.

The art source is `tools/art/kestrel-256.png` (256x256). The generator
auto-trims transparent margins (`tools/art/kestrel-tight.png`, used by the kitty
path) and builds a 64x64 grid by exact 4:1 majority (no blur). Like Serpantinum's
`logo_pixel.py`, the TUI keeps one clean pixel grid instead of noisy
downscales: `tools/art/build_art.py` (Pillow, dev-time only) writes
`tools/kestrel_art.py` with `LOGO_40` (40x44, exact source palette), plus
`MARK_24`/`MARK_32` for the header. `kestrel-menu-art.png` is rendered with the
same half-block cells as the TUI, so it matches the interactive About screen.

The wordmark is `KESTREL-MENU` in the ANSI-shadow style (╗ ╔ ═ ║), three
sizes; the About screen prefers the larger 56x62 logo and the whole layout is
vertically centred like Serpantinum's screens.

On About the real 256px PNG is shown through the kitty graphics protocol
whenever the terminal supports it (kitty/WezTerm/ghostty) - that is the
pixel-exact artwork, not a terminal approximation. Without graphics support it
falls back to the clean half-block logo. Override with
`KESTREL_MENU_KITTY=0` (force text) or `=1` (force graphics). On About, `v`
toggles full-art mode: on kitty/WezTerm/ghostty the real 256px PNG is shown
through the kitty graphics protocol (as Serpantinum does in `logo_pixel.py`);
everywhere else the logo is scaled by whole numbers (crisp, no blur). Set
`KESTREL_MENU_KITTY=0` to force the text renderer.

Colours: the sheet is anti-aliased, so the generator clusters its flat colours
(23 dominant exact colours) and maps every pixel (alpha == 0 is the only
transparent case) to the nearest one - no semi-transparent holes. Near-black
outline is recoloured to dark brown so it stays visible on the dark terminal;
`KESTREL_MENU_LIFT=0` restores the original outline colour exactly. For exact
1:1 colours the terminal must report truecolor (`COLORTERM=truecolor`).

Logo animation: the current sprite is shifted along a small float path
(8 frames, 220 ms each). It runs on the main screen and on About only, so the
rest of the UI stays cheap; Service state is cached for a second. Toggle it in
Settings, the value is persisted in the menu state file. With kitty graphics
the same frames are generated in memory as PNG (no Pillow at runtime) and sent
through the kitty protocol; without graphics the text renderer animates the
half-block mark.
