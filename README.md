# RTCI Access

> Part of the [`rtci`](https://github.com/Brainwires/rtci) ecosystem (formerly ReachMyDevice).
> Hosted instance: [reachmy.dev](https://reachmy.dev).

**Self-hostable, end-to-end-encrypted remote desktop / KVM-over-IP powered by [`rtci 1.0`](https://rtci.dev).** A clean, ownable replacement for
RealVNC's departed cloud tier: install a host agent on the machine you want to reach, a viewer anywhere
else, point both at your own rendezvous server on a cheap VPS, and get a low-latency encrypted session —
**P2P when possible, relayed when not, with no third-party cloud and no subscription required.**

> **Status:** macOS + Linux hosts/viewers working end-to-end, with a full egui viewer UI, reconnect,
> clipboard, resumable file transfer, audio (real desktop capture → speaker), and multi-monitor.
> **A real cross-NAT session is proven** (host on a cloud box ↔ viewer behind home NAT, signaling through
> a self-hosted rendezvous, media STUN-traversed and DTLS-SRTP encrypted — see
> [`docs/validation.md`](docs/validation.md)). Linux hosts capture on both X11 and Wayland
> (the latter via PipeWire + xdg-desktop-portal). The Windows backend and hardware encode are next.

## Components

- **Host agent** (`apps/host`, binary `rtci-accessd`) — captures the screen, hardware-accelerated or software H.264 encodes it (VideoToolbox, VA-API, NVENC, Media Foundation, or OpenH264; optional AV1 via `rav1e`), streams it over `rtci` WebRTC, and injects the viewer's keyboard/mouse. Headless; runs unattended.
- **Viewer** (`apps/viewer`, binary `rtci-access`) — GPU-accelerated (winit + wgpu) native display of the remote desktop; sends input.
- **Web viewer** (`apps/web-viewer`) — a **no-install browser viewer** (WASM): connects over WebRTC, decodes H.264 in the browser, supports usernameless WebAuthn passkeys and crisp zoomed viewport overlays, and ships a responsive mobile touch keyboard. Served at `/app` by the rendezvous.
- **Rendezvous** (`apps/rendezvous`, binary `rtci-access-rendezvous`) — self-hostable signaling + device registry + **web console** + **public landing page** (axum + SQLite), paired with **coturn** for STUN/TURN. Ships as Docker + a Cloudflare-tunnel or Caddy/ACME deployment.

## How it fits together

Native Rust workspace. Screen → **H.264** → **WebRTC** (the sans-IO
[`rtci`](https://github.com/Brainwires/rtci) engine from crates.io) with **DTLS-SRTP** encryption, **ICE** NAT
traversal (host, STUN server-reflexive and TURN relayed candidates, gathered through rtci's shared
`PeerDriver`), and **GCC** adaptive bitrate; input + control travel a
reliable data channel. The rendezvous/TURN servers only ever see **ciphertext** (proven by an automated
test). Direct LAN connections work even when the rendezvous is unreachable.

Platform backends, selected at runtime. **Capture:** macOS ScreenCaptureKit; Linux X11 XGetImage;
GNOME Wayland via mutter's direct ScreenCast (no consent prompt, clean teardown); other Wayland
(KDE, wlroots) via PipeWire + xdg-desktop-portal — capture is verified live on X11 and GNOME
Wayland; the KDE Plasma / wlroots portal path is wired but not yet verified on hardware.
**Input:** macOS CGEvent; Linux `uinput` (a kernel virtual device — native on X11 and every Wayland
compositor; run `rmdd setup-linux input` once), falling back to X11 XTest. Software H.264 (openh264)
today; VideoToolbox/NVENC/etc. behind the same trait next.

On a headless host, `rmdd setup-linux display` keeps the desktop alive across a monitor unplug by
forcing the real connector (captured EDID + `video=…e` kernel params), or arms a VKMS virtual display
when no connector exists at all — a one-time bootloader change that needs a reboot (verify remote
access first). `rmdd setup-linux` with no argument does both the input and display setup.

## Security

ReachMyDevice is built so the machine that introduces your devices — the rendezvous — is **untrusted for
session content**. Everything below is implemented; see [`docs/threat-model.md`](docs/threat-model.md) for
the adversary model and residual risks.

**End-to-end encryption**
- Media (**SRTP**) and the control/data channel (**SCTP-over-DTLS**) are encrypted **host↔viewer**; keys are
  negotiated per session and never shared with the rendezvous or TURN relay.
- The relay only ever forwards **ciphertext** — asserted by an automated test that a plaintext canary never
  appears in relayed bytes.

**Device identity & key protection**
- Each device has a long-lived **ed25519** identity; its public-key fingerprint is the `device_id`.
- The private key is **encrypted at rest** (Argon2id → XChaCha20-Poly1305) when a passphrase is set,
  **zeroized** in memory, and stored with owner-only permissions (unix `0600` **and** Windows ACL).

**Authenticating the peer (anti-MITM)**
- **Host identity proof:** the host signs a proof **bound to both endpoints' DTLS certificates** (format v3,
  algorithm-tagged) on every `HelloAck`; the viewer — native and browser alike — accepts it only if it's
  valid **and** matches the device it selected **and** the key pinned for that host, and refuses a host that
  presents no proof. A malicious relay can neither swap the host's key nor DTLS-MITM the session.
- **TOFU** pins a host's key on first use with a 6-digit **SAS** to compare out-of-band; a later key change
  is refused.
- **Direct PAKE pairing** (no account): establish trust device-to-device with a **SPAKE2 short code**
  exchanged over a stateless relay mailbox — on the host with `rmdd pair <code>`, which also authorizes the
  paired viewer for unattended access. The code's secret never reaches the relay, and confirmation is
  directional + constant-time (reflection-safe).
- **Post-quantum by default:** PAKE pairing is a **SPAKE2 + ML-KEM-1024 hybrid** (protocol v3; a 0.9.x
  device pairs as v2 with ML-KEM-768; a post-quantum version is always required, classical v1 is
  refused), and every TLS connection the apps make offers
  **X25519MLKEM768** first. ed25519 signatures stay classical; see
  [`docs/threat-model.md`](docs/threat-model.md#post-quantum).

**Unattended access**
- A host can require an **authorized-keys** allow-list (`rmdd pair` fills it); a viewer must present an
  ed25519 **access proof bound to both DTLS certificates**, so an unauthorized device — or a relay or
  another host replaying a captured proof — is rejected, and an unauthorized peer is dropped. A visible on-host indicator (and optional tray) shows when a remote is connected.

**Self-hosted rendezvous hardening**
- Passwords hashed with **Argon2id** (pinned params); device tokens stored only as SHA-256 hashes;
  **registration closed by default**; **per-username login lockout** with backoff plus per-IP rate limiting;
  TLS via Caddy/ACME or Cloudflare.

**Supply chain & assurance**
- The WebRTC engine (`rtci`) comes from **crates.io**, locked by `Cargo.lock` (no git dependencies),
  gated by **cargo-deny** (advisories including transitive unsound/unmaintained crates, licences, bans,
  sources), with a **CycloneDX SBOM**, a pinned toolchain, and **signed** releases that the installer
  verifies against a pinned key (a verifier is required).
- All `unsafe` (the macOS capture FFI plus a few libc / IOKit calls, inventoried in
  [`docs/unsafe-audit.md`](docs/unsafe-audit.md)) is reviewed + length-guarded;
  the untrusted-input parsers are **fuzzed** (`cargo-fuzz`) with stable no-panic tests in CI.
- An **independent security-review pass** was run against this codebase (it found and we fixed two
  authentication-bypass bugs in the pairing/host-proof crypto). A full third-party audit is recommended
  before high-stakes use.

> Full formal certification (FIPS / NSA CSfC / Common Criteria) and hardware-backed keys (TPM / Secure
> Enclave) are **out of scope** today; the design meets their technical prerequisites.

## Install

**Prebuilt (macOS Apple Silicon and Intel, Linux x86_64 and arm64):**

```sh
curl -fsSL https://raw.githubusercontent.com/Brainwires/reachmydevice/main/deploy/release/install.sh | sh
```

Detects your OS/arch, downloads the latest **signed** release, verifies its
minisign signature against the key pinned in the script (`minisign` or `rsign2`
must be installed; `RMD_ALLOW_UNSIGNED=1` is the only way around it), refuses a
downgrade, and installs the client **`rmd`** + the host daemon **`rmdd`** into
`~/.local/bin` (add it to your `PATH`). macOS builds are **Developer ID-signed
and notarized** (since 0.9.1). The public key is also published as
[`deploy/release/rmd-minisign.pub`](deploy/release/rmd-minisign.pub).

Other download options on the [Releases](https://github.com/Brainwires/reachmydevice/releases)
page: a `.dmg` (viewer `.app`) for macOS, `.deb` packages (host + rendezvous) for
Debian/Ubuntu, and plain `.tar.gz` archives — each with a minisign `.minisig`.

**Build from source** (any platform, and the **only** route on **Windows** — see
[Build](#build)). How releases are produced: [`deploy/release/README.md`](deploy/release/README.md).

## Quick start (self-hosted)

1. **Deploy the rendezvous** on a VPS (`deploy/docker-compose.yml`, or the single container behind an
   existing Cloudflare tunnel). See [`docs/vps-deployment.md`](docs/vps-deployment.md). It serves a web
   console at `https://<your-domain>/`.
2. **Create an account** in the console (or `POST /api/register`).
3. **Register and run the host daemon** (`rmdd`) on the machine to control:
   ```sh
   rmdd set rendezvous_url wss://<domain>/ws
   rmdd register                                 # asks for the account's username + password
   rmdd set password <a-connection-password>   # optional; viewers must enter it
   rmdd                                          # or: rmdd enable  — run as a background service
   ```
   `rmdd register` enrols this host's **identity key** with the account (its device id is the
   key's fingerprint, which the host proves to every viewer) and stores the issued device
   token; the password is read from the terminal with echo off and is not stored. The console
   no longer creates host entries: an entry it made before 0.10.4 has a random id no host can
   prove, so viewers refuse it ("the host's proven identity does not match the device you
   selected") and the console marks it **needs re-register**. Run `rmdd register` on that host,
   then `rmdd restart`; it offers to remove the old entry. `rmdd` logs an ERROR at startup
   naming both ids whenever its token is bound to an entry other than its identity's.
   Secrets go in `rmdd`'s **encrypted settings store** (above); every knob also has an
   env var — see [Configuration](#configuration). (From a source checkout instead:
   `cargo run --release -p rmd-host`.)
4. **Run the viewer** (`rmd`) anywhere and pick the host from the device list, or **pair directly with no account**
   from the viewer's *Pair a device* screen (share a one-time code — QR/PAKE). The env-var path also works
   for scripted/headless viewers.

## Configuration

`rmdd` resolves each setting in this order: **encrypted settings store**
(`rmdd set <key> <value>` — recommended for secrets; never appears in `ps`) →
**environment variable** → built-in default.

**Host (`rmdd`)**

| Variable | Default | Meaning | `rmdd set` key |
|---|---|---|---|
| `RMD_RENDEZVOUS_URL` | — | Rendezvous `wss://…/ws`; enables rendezvous mode | `rendezvous_url` |
| `RMD_TOKEN` / `RMD_TOKEN_FILE` | — | Device bearer token (prefer the store or a `0600` file — env leaks in `ps`) | `token` |
| `RMD_NAME` | hostname | Device name shown to viewers | — |
| `RMD_ICE` | — | Comma-separated STUN/TURN URLs | — |
| `RMD_BIND` | `0.0.0.0:0` | Transport UDP bind address. A wildcard IP gathers on every interface's address (IPv4 and IPv6, never loopback); a concrete IP on that address only. **On a firewalled/public host, pin a fixed port and open it** — a random port is blocked, forcing ICE onto the relay | — |
| `RMD_DISPLAY` | `0` | Display index to capture | — |
| `RMD_WIDTH` / `RMD_HEIGHT` | `1920` / `1080` | Capture/encode size (advisory on X11 — native resolution wins) | `width` / `height` |
| `RMD_FPS` | `30` | Frame rate | `fps` |
| `RMD_BITRATE` | `8000000` | Target bitrate in bps (GCC adapts down) | `bitrate` |
| `RMD_CODEC` | `h264` | `h264` \| `av1` (AV1 needs `--features av1`) | — |
| `RMD_AUDIO` | off | Set to enable host→viewer Opus audio | — |
| `RMD_KEY_PASSPHRASE` | — | Override for at-rest identity-key encryption. The key is encrypted at rest **by default** via the OS keyring (macOS Keychain / Windows Credential Manager / Linux Secret Service); set this (or use a `key.env`) to encrypt with a passphrase instead — required on headless hosts with no keyring, which otherwise fall back to a plaintext `0600` key with a warning | — |
| `RMD_AUTHORIZED_KEYS` | `~/.config/rmd/authorized_keys` | Allow-list file for unattended access | — |
| `RMD_REQUIRE_AUTH` | off | Force the unattended-access gate (auto-on when the allow-list exists) | — |
| `RMD_NO_KEEPAWAKE` | off | Don't inhibit system sleep | — |
| `RMD_TRAY` | off | `=1` runs the desktop tray (needs `--features tray`) | — |
| `RMD_SIGNAL_ADDR` | `127.0.0.1:9000` | LAN dev signaling relay (used when no rendezvous URL is set) | — |

The connection password is store-only: `rmdd set password <pw>`. On Linux, the X11
capture/input path uses **`DISPLAY`** / **`XAUTHORITY`** — point them at the target
server (e.g. `DISPLAY=:99` for a headless Xvfb). On a Wayland session, screen capture
instead goes through the xdg-desktop-portal ScreenCast interface: a one-time "share
your screen" consent, after which a saved restore token re-grants headlessly (no
prompt) on later connects and across reboots.

**Run `rmdd` as a background service** (per-user; systemd `--user` on Linux, launchd
on macOS):

```sh
rmdd enable        # install + enable autostart + start
# disable | status | start | stop | restart | log [-f]
```

**Viewer (`rmd`):** `RMD_SERVER` (account server, default `https://app.reachmy.dev`),
`RMD_TOKEN` + `RMD_PEER_DEVICE_ID` (scripted/headless connect), `RMD_BIND`.

**Rendezvous server:** `RMD_RZ_ADDR`, `RMD_TURN_ENABLED` / `RMD_TURN_HOST` /
`RMD_TURN_PORT` / `RMD_TURN_SECRET` / `RMD_TURN_TTL` (ephemeral-cred lifetime,
default **600s**), `RMD_RZ_ADMIN_TOKEN`, `RMD_RZ_OPEN_REGISTRATION`,
`RMD_WEBVIEWER_DIR`, `DATABASE_URL` — see
[`deploy/.env.example`](deploy/.env.example) and
[`docs/vps-deployment.md`](docs/vps-deployment.md). Hardening knobs:

- `RMD_RZ_BOOTSTRAP_TOKEN` — required to create the **first** account over HTTP (and
  to provision further accounts while signup is closed). Set this on any
  internet-reachable deployment to prevent a first-account land-grab.
- `RMD_TRUSTED_PROXY_HEADER` — name of the forwarding header set by your trusted
  ingress (`cf-connecting-ip` behind Cloudflare, `x-real-ip` behind nginx). The real
  client IP (for rate-limiting + auth-failure logging) is taken **only** from this
  header; unset ⇒ trust the socket peer only and ignore client-supplied
  `X-Forwarded-For` (prevents IP-spoofed rate-limit / log evasion).
- `RMD_RZ_TOKEN_TTL` — lifetime of newly issued device tokens in seconds (default
  **90 days**; `0` = no expiry). Re-registering a device rotates its token.

**Relay access model:** the open-source build gates the TURN relay only on "must be a
registered device with a valid token" (the default `AllowAll` entitlement); keep
`RMD_RZ_OPEN_REGISTRATION=false` so only accounts you provision can obtain relay
credentials. Apps integrate by calling `GET /api/ice` with `Authorization: Bearer
<device-token>` **server-side** — the shared `RMD_TURN_SECRET` never leaves the server.
A subscription-gated (paid) policy is a separate private component; see
[`crates/entitlement`](crates/entitlement).

**Installer** (`install.sh`): `RMD_MODE`, `RMD_PREFIX`, `RMD_VERSION`, `RMD_SERVICE`
(set up the service), `RMD_NO_PATH`, `RMD_FORCE`, `RMD_PURGE` — see the script header.

## Build

```sh
git clone <repo>
cargo build --all-targets
cargo test --all
cargo clippy --all-targets -- -D warnings
```

Needs only the pinned Rust toolchain (`rust-toolchain.toml`) — the default build is **pure Rust**
(no `protoc`, no CMake): the protobuf schema compiles with `protox`. Optional features pull extra
tooling: `--features av1` (host AV1 encode via rav1e) and `nasm` for its SIMD, and `--features audio`
(Opus) needs CMake. On Linux install the X11 dev packages plus — for Wayland
screen capture (PipeWire/portal) — `libpipewire-0.3-dev`, `libspa-0.2-dev`, and `clang`
(full list in `.github/workflows/ci.yml`). macOS hosts
require **Screen Recording** + **Accessibility** permissions ([`docs/macos-permissions.md`](docs/macos-permissions.md)).

The **browser viewer** (`apps/web-viewer`, WASM) is built separately with
[`trunk`](https://trunkrs.dev): `cd apps/web-viewer && trunk build --release --public-url /app/`.

## Docs
Architecture · Decisions (ADRs) · [Threat model](docs/threat-model.md) · [Unsafe audit](docs/unsafe-audit.md) ·
[Validation log](docs/validation.md) · VPS deployment · Permissions · HACKING — all in [`docs/`](docs).
Developer guide: [`docs/HACKING.md`](docs/HACKING.md).

## License

Licensed under the **[Elastic License 2.0](LICENSE)** (source-available). In
short: you may use, modify, and **self-host it for free — including commercially,
inside your own company** — but you may **not** offer it to third parties as a
hosted or managed service (i.e. no reselling it as a SaaS). See [`NOTICE`](NOTICE)
for the plain-language summary and relicensing details.

> Versions up to and including **0.2.15** were released under *MIT OR Apache-2.0*
> and remain available under those terms; the relicense applies from **0.2.16**.
