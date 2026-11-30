# P2P media: calls, video, screen share, watch-together

## 1. Goals

- Voice, camera, screen share (1080p, 30 or 60 fps) and watch-together between
  peers, with no SFU.
- Low CPU: hardware encode and decode wherever the platform offers it.
- End-to-end encrypted on every path, including the optional relay.

## 2. Connection setup

1. Caller sends a `signal` frame over the gateway with an `invite` payload (SDP
   offer). The server routes it to the callee's devices.
2. Callee answers with an `answer` payload. Trickle ICE candidates follow as
   `ice` payloads.
3. Each SDP carries `fp_mac`, an HMAC of the DTLS fingerprint under a call key
   derived from the channel key. The far peer checks it; a mismatch aborts the
   call, so the server cannot swap in its own fingerprint unless it planted the
   channel key (ENCRYPTION.md §1, §10).
4. ICE picks the best candidate pair. Media flows directly.

Candidate sources, in preference order:

| Candidate | Source | Notes |
|---|---|---|
| host (LAN, IPv6) | local interfaces | IPv6 is often globally reachable: no NAT at all |
| mapped | UPnP-IGD / NAT-PMP / PCP port mapping (desktop) | opens a port on the home router |
| server-reflexive | STUN on the edge coturn (UDP 3478) | classic hole punching |
| relay | self-hosted coturn, **off by default** | only when everything else fails |

## 3. Why direct-only is not always enough

Hole punching fails when **both** peers sit behind symmetric NAT or a firewall
that blocks UDP. Mobile carriers (CGNAT) and some office or apartment networks
behave this way. Common estimates put this at 10–20% of attempts. The call then
does not connect at all; it does not degrade.

Decision: direct P2P is the default and the goal. The user can enable a
**self-hosted relay** (coturn on the same box as `bu-server`) for the rare
fallback. Clients try direct paths first and use the relay only if ICE finds no
other pair. The relay sees only SRTP packets; DTLS keys never reach it, so media
stays end-to-end encrypted. Config: `BU_TURN_ENABLED`, `BU_TURN_URL`,
`BU_TURN_SECRET` (time-limited credentials, HMAC, coturn `use-auth-secret`).

## 4. Reference deployment: home server + small public edge VM

```
 clients ──HTTPS/WSS──► Cloudflare ══Tunnel (cloudflared)══► home server
                                                              bu-server (all services)
                                                              Postgres
 clients ──UDP 3478───► edge VM (public IP): STUN + coturn (fallback relay)
 peer ◄════════════ direct P2P media (preferred) ════════════► peer
```

| Box | Runs | Why |
|---|---|---|
| Home server | `bu-server`, Postgres, `cloudflared` | data stays at home; public HTTPS/WSS with no port forwarding, works behind CGNAT |
| Edge VM (e.g. Oracle free tier, 1 GB) | STUN, coturn | Cloudflare Tunnel carries HTTP/WebSocket only, not UDP; STUN and relay need a real public IP |

Cloudflare Tunnel limits:

- No UDP, so STUN/TURN cannot use it (hence the edge VM).
- Free plan caps request bodies at 100 MB: attachment upload is chunked
  (`media` accepts 8 MiB chunks).
- Idle WebSockets are closed after ~100 s: the gateway heartbeats every 30 s.
- Cloudflare terminates TLS and sees request metadata (paths, sizes, IPs).
  Bodies are E2EE ciphertext, so content stays private.

Edge VM budget: coturn ~20 MB. Add a 2 GB swapfile anyway. Bandwidth matters more than RAM: a 1080p screen share runs
4–8 Mbps, and a relayed call forwards it both ways (Oracle free tier includes
10 TB/month egress).

Oracle firewall: open ports in the VCN Security List **and** in the instance
firewall (Oracle Ubuntu images reject by default): 3478/udp+tcp and the relay
range 49152–49252/udp.

Deployment files live in `deploy/` (home compose with `cloudflared`, coturn
template for the edge).

## 5. Media engines

One trait in `bu-client::media`, two backends:

| Backend | Used by | Implementation |
|---|---|---|
| browser | web build | `RTCPeerConnection`, `getUserMedia`, `getDisplayMedia` via `web-sys` |
| native | desktop build | `str0m` (sans-IO WebRTC) + platform capture + hardware encoders; received video stays encoded and is decoded in the webview with WebCodecs (UI.md §2) |

Native capture and encode:

| Platform | Screen capture | Encoder |
|---|---|---|
| Linux | PipeWire portal (Wayland), XShm/XComposite (X11) | VAAPI (Intel/AMD), NVENC; openh264 fallback |
| Windows | Windows.Graphics.Capture (DXGI) | Media Foundation (QSV/AMF/NVENC) |
| macOS | ScreenCaptureKit | VideoToolbox |

Low-CPU rules:

- Keep frames on the GPU: capture to a DMA-BUF or D3D texture and hand it to the
  encoder with no CPU copy.
- Screen share uses H.264 with content hint `detail`: favour resolution over
  frame rate, so text stays sharp. 1080p30 default, 1080p60 opt-in.
- Camera uses VP8/H.264 at 720p30; it drops to 360p when screen share runs.
- Audio: Opus 48 kHz, 32 kbps voice, 128 kbps stereo for movie audio,
  echo cancellation off for system-audio capture.
- Bandwidth estimation (GCC/TWCC) adapts bitrate; never resend full keyframes on
  every loss, use NACK + PLI.

## 6. Watch-together

Two modes, chosen by the host:

1. **Stream a file.** The host decodes a local movie and sends it as a video track
   plus a stereo Opus track. Camera picture-in-picture runs as a separate track.
   Both peers see the same frame; no sync logic needed.
2. **Synced playback.** Both have the same file. Only play, pause and seek events
   travel over the data channel, with timestamps. Zero video bandwidth.

Playback controls (play, pause, seek, reactions) use the data channel in both
modes.

## 7. Live text over P2P

When a call or a DM peer connection is up, new messages are also sent over the
data channel for instant delivery. The server copy is still written, so history
syncs to every device. Clients dedupe by message id.
