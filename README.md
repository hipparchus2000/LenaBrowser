# LenaBrowser alpha

LenaOS's own browser engine, running on Linux. Purpose: browse
the web with a small, readable, own-engine browser that does
not track you — and prove LenaOS components can live outside
LenaOS.

**Alpha, honestly labelled.** Headless/screenshot
rendering runs in a sandboxed worker process (slice 9);
the interactive window still renders in-process.
Renders real pages and LenaOS apps; it is not
Chrome-compatible and must not be promised as a daily-driver
replacement yet. The destination is a fully featured browser;
the staged roadmap is in
`~/workspace/your_files/LENABROWSER-AND-LINUX-DESKTOP-PLAN-2027-01-01.md`.

## What is ours, what is the host's

- Ours: HTML, CSS, layout, JavaScript engine, rendering,
  image/video codecs, fonts (Noto subsets, SIL OFL 1.1) —
  the LenaOS kernel browser sources, copied 1 Jan 2027.
- Host: sockets and **TLS (OpenSSL via native-tls)**. Jeff's
  decision 1 Jan 2027: own engine, host TLS, say so.
- Window: minifb, X11 backend (XWayland on Wayland desktops,
  so the window manager draws title bar/minimise/close and
  the icon matches; minifb's Wayland backend gave neither on
  GNOME — bug 796). HTTP client: ureq.

## alpha.4 (1 Jan 2027)

Google search box click-to-type fixed (hidden /
pointer-events:none overlays no longer steal hit-testing;
editable-under-point focus fallback), loading indicator
now a thick animated bar plus a Loading pill animated for
a perceptible interval before the blocking load, small
page text and chrome text smoother (AA atlas down to 8px,
gamma-boosted alpha, larger tab/address/status text).
Bugs 800/801/802.

## alpha.3 (1 Jan 2027)

Window controls restored (decorated, resizable X11/XWayland
window; resize stretches the fixed buffer, reflow-on-resize
later), vertical scroll bar with thumb drag and track
page-click, proper icon shipped in the package
(hicolor 512x512) and set on the window (_NET_WM_ICON).
Bugs 796/797.

## Run

```
cargo +stable build --release
./target/release/lenabrowser [URL]
./target/release/lenabrowser --screenshot out.ppm [URL]
./target/release/lenabrowser --default-browser-help
```

Profile (cookies, localStorage, permissions) lives in
`~/.local/share/lenabrowser/profile`, override with
`LENABROWSER_PROFILE`. `LENABROWSER_LOG=1` turns on engine logs.

## Default browser: your choice

LenaBrowser never makes itself your default browser. If you
want it: install `packaging/lenabrowser.desktop`, then
`xdg-settings set default-web-browser lenabrowser.desktop`,
or use your desktop's default-applications settings.

## Slice 2 state (1 Jan 2027)

Tabs (Ctrl+T/W, Ctrl+Shift+T reopen, Ctrl+Tab, Ctrl+1..9)
with session restore on startup (--no-restore to skip),
per-tab history, searchable-by-eye history page (Ctrl+H),
bookmarks (Ctrl+D, Ctrl+B), address-bar search (engine
user-chosen in profile settings.tsv, DuckDuckGo HTML
default, no sold default), find-in-page count (Ctrl+F),
download current page (Ctrl+S, about:downloads list).
Tabs are shell-level: switching re-navigates the single
engine, per-tab DOM state is not preserved yet.
Slice 3: SameSite cookie enforcement (Strict/Lax/None,
None-without-Secure rejected), real WebSocket client
(RFC 6455, wss via host TLS, echo-tested), host audio
sink via pw-play/paplay/aplay when present.
Slice 4: external stylesheet fetch (+ one @import level)
and protocol-relative URL fix — Wikipedia renders styled
(1,117 CSS rules vs 142 inline-only). Top-50 smoke in
smoke/: 27/50 pass on title basis; fast failures are VM
proxy 403s, stated there.
Slice 5: settings page (about:settings) with JS/images/
CSS toggles, clear browsing data, zoom Ctrl+/-/0,
print-to-file Ctrl+P (PPM; PDF via host later).
Slice 6: reader mode (Ctrl+Shift+R), bookmark import/
export in Netscape HTML format, unsigned .deb + tarball
packaging (packaging/build-deb.sh, dist/ with SHA256SUMS;
signing/release is Jeff's gate, nothing published).
Slice 7 (web-platform core): shadow DOM now renders —
layout splices shadow trees into a flattened clone with
named/unnamed slot distribution and fallback content;
assignedNodes/assignedElements work; style encapsulation
is approximate (shadow styles can leak). Slice 8:
declarative shadow DOM (<template shadowrootmode>)
attaches before scripts, :host/::slotted selectors
rewritten for the flattened cascade, getComputedStyle
display defaults, Request/PerformanceObserver/caches/
createImageBitmap surface.
Promise.withResolvers/try, full TypedArray prototype
surface, WeakRef/FinalizationRegistry (strong-reference,
honest remainder), AbortController/AbortSignal,
requestIdleCallback, Event.composedPath.
Slice 9 (sandboxing): screenshot rendering delegates to
a --render-worker child that applies rlimits, no_new_privs,
a seccomp denylist and Landlock (read-only system,
read-write profile + /tmp only) before page code runs;
escape writes are refused and never fall back to
unsandboxed. Interactive window in-process for now.
Slice 10: --fuzz SECONDS [SEED] mutation-fuzzes HTML/CSS/
JS parsers under a watchdog; hangs/crashes save the input.
Slice 11: signed auto-update design/build — Ed25519
manifest verification, hash-checked staging, never silent
install; release key is Jeff's gate (zero key embedded,
all updates rejected until then). --check-update.
Windows shell: packaging/windows/ (NSIS installer,
default-browser capability registration only, signing
route documented, Jeff's gate). Windows sandbox/update
verify fail closed until AppContainer/CNG slices.
Alpha.2 (1 Jan 2027, Jeff's Linux bug batch 788-795):
address-bar editing keys (Ctrl+A/C/X/V, selection, host
clipboard paste), loading bar, favourites bar + star,
Chrome/Chromium/Brave favourites import
(about:import-chrome), srcset/<picture> hero images,
area-supersampled font rendering, drag scrolling
(content follows pointer), and page keyboard dispatch
(games/inputs/contenteditable receive keys; click fires
on release so drags do not click).
Not yet: passwords (audit first), per-tab DOM state,
extensions, sync, signed release (Jeff's word).

## Licence

MIT — see `LICENSE`. Fonts: Noto subsets, SIL OFL 1.1.

## LenaOS aggregation

LenaOS aggregates this repository at a pinned tag/commit, never
floating `main`. See `AGGREGATION.md`.
