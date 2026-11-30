# UI

## 1. Reference and scope

The layout follows the familiar Discord structure, observed from the public web
client: a server rail, a channel sidebar, a chat pane and a member list. BetweenUs
uses its own name, logo, colours and icons. No Discord assets, trademarks or
artwork are copied.

The mark is the BetweenUs one (a lowercase b whose bowl is a speech bubble),
from the earlier BetweenUs project (`design/brand/` there). `Logo` in
`crates/bu-app/src/ui/mod.rs` draws its three paths in `currentColor`; the
favicon and app icon SVGs are in `crates/bu-app/assets/`. The one animated
moment is the launch splash: bubble pops, stem rises, tail flicks, then three
typing dots play in the bowl.

## 2. Framework choice

Requirements: one Rust UI codebase for desktop and web; a dense chat UI with rich
text, selection, IME and screen-reader support; video tiles for calls and screen
share at 1080p with low CPU; native desktop features (tray, notifications,
keychain, global push-to-talk).

### Candidates (state as of late 2026)

| Framework | Desktop | Web | Chat-UI fit | Video tiles | Verdict |
|---|---|---|---|---|---|
| **Dioxus 0.7** | webview (wry); experimental GPU renderer Blitz | real DOM via WASM | CSS layout, DOM text, a11y, IME on web | browser `<video>` on web; desktop see below | **chosen** |
| Leptos + Tauri v2 | Tauri webview, mature plugins | real DOM via WASM | same as Dioxus | same webview limits | strong runner-up |
| GPUI (Zed) | native GPU, very fast | `gpui_web` single canvas, WebGPU/WebGL2, young | custom text stack | custom texture | web too young; no browser a11y |
| Slint | native, mature | WASM canvas; docs say no accessibility on web | own markup language | no documented video path | web not product-grade; GPL or royalty-free licence |
| iced 0.14 | native wgpu | weak, old DOM backend archived | Elm model, fine | community GStreamer widget | web gap |
| egui | native, low idle CPU | canvas | immediate mode, basic layout | texture | wrong fit for a polished chat app |
| Makepad 1.0 | native GPU, has a video widget | WASM | own DSL, small ecosystem | yes | too niche to bet on |
| Freya 0.4 | Skia, native | none | good | possible | no web target |

Why canvas-based UIs lose on the web: the browser no longer handles text
selection, find-in-page, spell-check, IME, autofill or screen readers. A chat
app uses all of these constantly.

Why Dioxus over Leptos + Tauri: on desktop, Dioxus runs the app logic as
**native Rust** and sends only DOM edits to the webview. So `bu-client`,
`bu-crypto`, SQLite, tokio and the native media engine run at full native speed
with direct calls. With Leptos + Tauri, the UI logic runs as WASM inside the
webview and reaches native code over IPC. Tauri's plugin set (updater, tray,
deep links) is more mature; Dioxus reuses the same `wry`/`tao` stack, and the
missing pieces (tray, notifications, global shortcut, keychain) come from the
same crates Tauri wraps (`tray-icon`, `notify-rust`, `global-hotkey`, `keyring`).

### The video problem and the plan

The desktop webview is a different browser engine per OS:

| OS | Webview | Browser WebRTC |
|---|---|---|
| Windows | WebView2 (Chromium) | full |
| macOS | WKWebView (Safari) | full |
| Linux | WebKitGTK | WebRTC disabled by default (open WebKit bug 274711); `getUserMedia` partial |

So the desktop app does not rely on the webview's WebRTC. Plan:

1. Native media engine (`str0m`, platform capture, hardware encoder) runs in the
   Rust process on every desktop OS. Same behaviour everywhere.
2. Received video stays **encoded** (H.264/VP8 access units, a few Mbps) and is
   streamed to the webview over a local custom protocol. The webview decodes it
   with WebCodecs `VideoDecoder` (hardware-backed) into a `<canvas>`. No raw
   frame copies (raw 1080p60 RGBA would be ~500 MB/s).
3. Fallback if WebCodecs is missing in a webview build: a native wgpu child
   surface placed over the video tile's rectangle.
4. Web build: browser WebRTC and `<video>` directly.

A spike must confirm step 2 on WebKitGTK, WebView2 and WKWebView before phase 4
(see TODO). If it fails and the fallback proves fragile, the escape hatch is
Dioxus Native (Blitz, WGPU) with `use_wgpu` custom paint sources for video
tiles, once Blitz leaves experimental status.

Sources: Dioxus 0.7 release and `dioxus-native` docs; WebKit bug 274711 and
Tauri discussion #8426; Slint web platform docs; Zed `gpui_web` notes and
gpui-component PR #2102; iced 0.14 crate docs; Freya 0.4 announcement.

## 3. Layout

```
┌────┬──────────────┬──────────────────────────────────┬────────────┐
│ R  │ Server name ▾│ # channel-name   topic   search  │            │
│ a  ├──────────────┼──────────────────────────────────┤  Members   │
│ i  │ ▾ TEXT       │                                  │  ONLINE—2  │
│ l  │  # general   │  message list (virtualised)      │   ● Ana    │
│    │  # movies    │                                  │   ● Sam    │
│ 72 │ ▾ VOICE      │                                  │            │
│ px │  ◖ Lounge    │                                  │            │
│    │    ● Ana     ├──────────────────────────────────┤            │
│    ├──────────────┤  [+]  Message #general           │            │
│    │ avatar  user │                                  │   240 px   │
└────┴──────────────┴──────────────────────────────────┴────────────┘
       240 px                 flexible
```

| Region | Width | Content |
|---|---|---|
| Server rail | 72 px | home (DMs), server icons with unread pill, add server |
| Channel sidebar | 240 px | server header menu, categories, text and voice channels, voice participants, user panel (mute, deafen, settings) |
| Chat | flex | header (name, topic, call buttons, search, member toggle), messages grouped by author within 7 minutes, composer |
| Member list | 240 px, toggleable | grouped by status |
| Call view | replaces chat or splits top | video tiles, screen share stage, watch-together player, controls bar |

Responsive: under 1024 px the member list hides; under 768 px the rail and
sidebar become a slide-in drawer.

## 4. Design tokens

Dark theme first; a light theme reuses the same token names.

| Token | Value | Use |
|---|---|---|
| `--bg-rail` | `#111214` | server rail |
| `--bg-sidebar` | `#1a1b1e` | channel list, member list |
| `--bg-chat` | `#222327` | chat pane |
| `--bg-input` | `#2c2d32` | composer, inputs |
| `--bg-hover` | `#2e3036` | row hover |
| `--bg-active` | `#383a41` | selected row |
| `--text` | `#ececf1` | primary text |
| `--text-muted` | `#a3a6af` | secondary text (about 6:1 on `--bg-chat`) |
| `--brand` / `--accent` | `#7c5cff` | brand violet (the logo): focus ring, selected borders |
| `--accent-strong` | `#6a44f5` | filled buttons; white text on `--accent` is only 4.3:1 |
| `--accent-hover` | `#5a35e0` | |
| `--accent-text` | `#b3a1ff` | links on dark surfaces |
| `--online` | `#2fb36b` | presence (always paired with a shape or label) |
| `--idle` | `#e5a50a` | |
| `--danger` | `#c9353c` | destructive, hang up (`--danger-text` `#ff8b8f` for text) |
| `--radius-s/m/l` | 4 / 8 / 16 px | |
| spacing | 4 px grid: 4, 8, 12, 16, 24, 32 | |
| font | Inter if installed, then `system-ui` (no font CDN) | 15 px messages, 13 px meta, 12 px category labels |
| motion | 120 ms hover, 200 ms panels, `cubic-bezier(.2,.8,.2,1)`; none under `prefers-reduced-motion` | |

Tokens live in `crates/bu-app/assets/main.css`. Components never use raw hex.

## 5. Rules

- Icons: inline SVG (Lucide set), one stroke width (2 px). No emoji as UI icons.
- Every icon button has `aria-label` and a `title` tooltip.
- Visible focus ring: 2 px `--accent`.
- Server rail icons morph from circle to rounded square on hover and select
  (border-radius transition only, no layout shift).
- The message list virtualises once a channel renders more than 50 rows.
- Unread and mention state use a pill **and** bold text, never colour alone.

## 6. Feature map

| Feature | Phase |
|---|---|
| Login / register, GitHub and Google buttons, forgot password | 1 |
| Server rail, create and join server via invite | 1 |
| Categories, text and voice channels | 1 |
| DMs and group DMs | 1 |
| Messages: send, edit, delete, reply, attachments, typing, unread | 1 |
| Voice/video call, screen share, watch-together | 2 |
| Roles and permissions UI | 2 |
| Devices: list, revoke, approve a new device (vault grant) | 1–2 |
| Reactions, pins, read receipts (seen by) | 1 |
| Threads | 3 |
| Settings: profile, devices, audio/video, appearance | 1–2 |
| Friends: requests, block | 1 |
| Optional recovery code in Settings (shown once); placeholder for undecryptable messages | 1 |
| Admin panel: sign-in providers, email domains, users, password reset, registration mode, SMTP, stats, audit | 1 |

## 7. Running and building

```bash
./run.sh                                      # server on :8080
cd crates/bu-app && dx serve --web --port 8081
```

`Dioxus.toml` proxies `/api` (REST and the gateway) to `localhost:8080`. The
sign-in screen can point at any other server. `dx` must match the `dioxus`
version (`cargo install dioxus-cli --version 0.7.10 --locked`; it needs the
system OpenSSL headers).

`web` is the default feature. The desktop build (`--no-default-features
--features desktop`) needs the WebKitGTK and `libxdo` development packages on
Linux and has not been built yet.

