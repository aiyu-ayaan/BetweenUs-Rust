# UI

## 1. Reference and scope

The layout follows the familiar Discord structure, observed from the public web
client: a server rail, a channel sidebar, a chat pane and a member list. BetweenUs
uses its own name, logo, colours and icons. No Discord assets, trademarks or
artwork are copied.

## 2. Layout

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

## 3. Design tokens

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
| `--accent` | `#d6336c` | brand rose: primary buttons, unread pill, focus ring |
| `--accent-hover` | `#c2255c` | |
| `--online` | `#2fb36b` | presence (always paired with a shape or label) |
| `--idle` | `#e5a50a` | |
| `--danger` | `#e5484d` | destructive, hang up |
| `--radius-s/m/l` | 4 / 8 / 16 px | |
| spacing | 4 px grid: 4, 8, 12, 16, 24, 32 | |
| font | Inter, then `system-ui` | 15 px messages, 13 px meta, 12 px category labels |
| motion | 120 ms hover, 200 ms panels, `cubic-bezier(.2,.8,.2,1)`; none under `prefers-reduced-motion` | |

Tokens live in `crates/bu-app/assets/main.css`. Components never use raw hex.

## 4. Rules

- Icons: inline SVG (Lucide set), one stroke width (2 px). No emoji as UI icons.
- Every icon button has `aria-label` and a `title` tooltip.
- Visible focus ring: 2 px `--accent`.
- Server rail icons morph from circle to rounded square on hover and select
  (border-radius transition only, no layout shift).
- The message list virtualises once a channel renders more than 50 rows.
- Unread and mention state use a pill **and** bold text, never colour alone.

## 5. Feature map

| Feature | Phase |
|---|---|
| Login / register / recovery passphrase | 1 |
| Server rail, create and join server via invite | 1 |
| Categories, text and voice channels | 1 |
| DMs and group DMs | 1 |
| Messages: send, edit, delete, reply, attachments, typing, unread | 1 |
| Voice/video call, screen share, watch-together | 2 |
| Roles and permissions UI | 2 |
| Device verification (emoji compare) | 2 |
| Reactions, threads, pins | 3 |
| Settings: profile, devices, audio/video, appearance | 1–2 |
| Recovery key at signup, restore with recovery key | 1 |
| Admin panel: users, password reset, registration mode, SMTP, stats, audit | 1 |
