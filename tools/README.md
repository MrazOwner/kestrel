# kestrel-menu

`kestrel-menu.py` is a TUI for the local kestrel daemon: service control,
config application, TLS/RTC tests, strategy auto-search, real update/rollback
from GitHub release tags, journal, settings and art. The menu itself does not
send telemetry; network is used only for an explicit update check/download.

```bash
python3 tools/kestrel-menu.py            # interactive TUI (needs a tty)
python3 tools/kestrel-menu.py --art      # logo + wordmark (colored)
python3 tools/kestrel-menu.py --plain-art
python3 tools/kestrel-menu.py --dump main|configs|test|auto|versions|update|about
```

Screens:

- Status — daemon/service state, counters, start/stop/restart/install/foreground;
- Configs — proven / ab profiles, apply with validation and service restart;
- Test — TLS reachability through the selected profile with a domain list;
- Auto — choose config, target strategy and provider, run `kestrel auto`,
  inspect results and apply the selected candidate;
- Versions & rollback — release tags from GitHub; Enter installs or rolls back
  (previously built versions switch instantly from `/usr/lib/kestrel/versions`);
- Update — check GitHub tags, show changelog, update to the latest version;
- Diagnostics — scrollable journal; Settings — colour, graphics, animation;
- Privacy / About — no telemetry, sprite and art mode.

Update/rollback live in `kestrel_update.py`: it downloads the tag archive,
builds a release locally, stores a versioned payload, keeps a rollback snapshot
of the current installation, validates the new binary and config, restarts
`kestrel.service` and restores the previous version if the health check fails.
It needs root, network and the build dependencies from `install.sh`.

`kestrel-menu-art.png` is a rendered preview of the pixel-art sprite.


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
