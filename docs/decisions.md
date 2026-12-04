# ReachMyDevice — Architecture Decision Record

Each entry: decision, context, rationale, and consequences. Newest concerns first.

## ADR-0008 — Post-quantum key agreement: hybrid pairing (v2, required) and TLS

**Decision.** (1) Direct PAKE pairing becomes protocol v2: SPAKE2 then ML-KEM-768
(RustCrypto `ml-kem` 0.3.4, pure Rust, `zeroize`). The initiator (the smaller identity
key) sends a fresh encapsulation key HMAC-SHA256'd under
HKDF(salt `rmd-pairing-v2-pq-ek-mac`, ikm spake_key, info sorted keys); the responder
verifies the MAC, applies the FIPS 203 section 7.2 check, encapsulates and returns the
ciphertext; the key is HKDF-SHA256(salt `rmd-pairing-v2-pq`, ikm `spake_key ‖
kem_ss`, info sorted identity keys ‖ SHA-256 transcript of both identities, names,
SPAKE2 messages, `ek` and `ct`). The confirmation tags are computed from that key.
The Hello carries `v: 2`; a peer without it (v1) is **refused** unless the
`allow_classical_pairing` setting is on, in which case v1 runs and the pin is marked
`classical`. (2) Every TLS client connection offers X25519MLKEM768 first, built in
`rmd-session` (`tls.rs`) on the WebRTC engine's rustls provider
(`rtci_dtls::rustls_provider::ring_crypto_provider`: ring plus the pure-Rust
X25519MLKEM768, KAT-tested in rtci). (3) Media DTLS picks up DTLS 1.3 with
X25519MLKEM768 from the engine (rtci 0.6.5) without app configuration.
**Context.** The adversary is "harvest now, decrypt later". The pairing key is the
long-lived trust anchor and its SPAKE2 transcript crosses an untrusted relay. The
other key agreements in the app layer: none (grep for x25519 / ecdh / Diffie-Hellman /
`Ed25519Group`: only SPAKE2; the settings store and the identity file use symmetric
keys derived by HKDF / Argon2id). ed25519 signatures stay classical: forging one needs
a quantum computer during the session, not after it.
**Rationale.** A hybrid keeps today's security if ML-KEM fails and adds post-quantum
security if Ed25519 falls. MAC'ing the encapsulation key under the SPAKE2 output
keeps the relay from substituting its own; binding the transcript makes a swapped
ciphertext a confirmation failure. Requiring v2 by default (pre-launch, no installed
base to protect) keeps a relay from forcing a downgrade: stripping `v` only works
against a user who turned on `allow_classical_pairing`. For TLS, rustls's ring
provider has no post-quantum group and switching to aws-lc-rs would add a C/CMake
crypto build to every target; `rustls-post-quantum` also needs aws-lc-rs. rtci 0.6.5
ships the hybrid on ring for its own TLS (TURN over TLS) and DTLS 1.3, tested against
the NIST ACVP vectors and other providers, so RMD takes that one group instead of
keeping its own (the first version of this change carried a local copy). One rustls
version in the tree. (3) needs no app setting: rtci offers DTLS 1.2-1.3 with the
hybrid first; RMD's engine policy sets no version, suites or groups.
**Consequences.** A new release cannot pair with an older one unless the setting is
on. The pairing exchange gains 1184 + 1088 bytes (hex on the wire) and one round
trip. The TLS ClientHello grows by ~1.2 KB. The rendezvous normally sits behind a
TLS proxy, which must offer the group too (`docs/vps-deployment.md`). rtci's stats
report the DTLS version, not the group, so RMD's test asserts DTLS 1.3 and relies on
the engine's tests for the group. A browser viewer's media is as post-quantum as the
browser makes it.

## ADR-0001 — Language & workspace: Rust, single cargo workspace

**Decision.** Host, viewer, and (later) rendezvous are Rust, in one workspace with shared crates
(`protocol`, `transport`, `capture`, `codec`, `input`, `session`).
**Rationale.** Native OS input injection, unattended background services, hardware-codec control, and
no browser sandbox — none achievable from a web runtime. Shared crates keep host/viewer wire-compatible.
**Consequences.** Heavy platform FFI (ScreenCaptureKit, VideoToolbox, CGEvent, later DXGI/X11). Accepted.

## ADR-0002 — Spike platform: macOS first (deviates from spec)

**Decision.** The Phase-1 de-risking spike targets macOS 13+ (ScreenCaptureKit + VideoToolbox + CGEvent),
not Linux/X11 as the spec's execution plan suggested.
**Context.** The spec de-risks on Linux/X11; the operator's available hardware is two+ Macs on a LAN.
**Rationale.** De-risk on hardware we can actually run and measure on. Linux/X11 and Windows move to Phase 3.
**Consequences.** More FFI/permission friction (TCC: Screen Recording + Accessibility) up front. Documented
in `docs/macos-permissions.md`.

## ADR-0003 — Transport: sans-IO `rtc` fork (`Brainwires/webrtc-rs-rtc`), not libwebrtc FFI

**Decision.** The `transport` crate builds on the **sans-IO** `webrtc-rs/rtc` fork maintained at
`Brainwires/webrtc-rs-rtc`, pinned as a git dependency. libwebrtc FFI is dropped.
**Context.** The spec named webrtc-rs media/adaptive-bitrate maturity as the #1 risk, with libwebrtc FFI
as the fallback. Investigation found two Brainwires forks carrying substantial self-owned work:
- `Brainwires/webrtc-rs-rtc` (sans-IO): **107 commits ahead** of upstream — GCC sender-side bandwidth
  estimator, JitterBuffer, DTLS-restart after ICE restart, TCP TURN, RTX/FEC routing, RTP bounds checks,
  SCTP/RTCP RFC compliance, datachannel fixes.
- `Brainwires/webrtc-rs` (async): 32 ahead — datachannel-video, mDNS, TCP-ICE, driver robustness.

None of the ~24 upstream PRs (`webrtc-rs/webrtc` #785–#798, `webrtc-rs/rtc` #76–#85) merged upstream, but
all changes are integrated into each fork's `master`.
**Rationale.** GCC (the hard "adaptive bitrate driven by congestion feedback" requirement) exists **only**
in the sans-IO fork. It also uniquely carries jitter buffering and DTLS-restart (reconnect-on-blip). Sans-IO
is the more complete and more deterministically testable of the two (serves the CI integration-test
requirement). The transport risk the spec flagged is therefore largely retired by reuse.
**Consequences.** The `transport` crate owns the UDP-socket + timer **driver loop** (sans-IO does no I/O).
mDNS (LAN discovery, Phase 3) will be ported from the async fork into our I/O layer. *Contingency:* if the
sans-IO driver loop blocks the Phase-1 timeline, fall back to the async fork for the spike and revisit GCC
before Phase 2.

**Amendment (security hardening).** The fork is no longer a `git = …, branch = "master"` dependency —
that was only branch-pinned (a moving target) and fetched from GitHub at build time. It is now a **git
submodule** at `third_party/webrtc-rs-rtc`, pinned to an **exact commit**, with `transport` depending on it
via a `path`. Rationale: reproducible/offline builds, an exact pin, and the fork's source present locally
for audit (it is `rtc 0.20.0-alpha.1` — pre-1.0, unaudited crypto, and thus the primary target of the
external security audit). Clone with `--recurse-submodules`; `cargo deny check` forbids any external
git/registry source from creeping back in.

**Note (2026-11-30).** The engine is now [`rtci`](https://crates.io/crates/rtci), the fork's renamed
successor, taken from crates.io (MIT OR Apache-2.0) and locked by `Cargo.lock`. The
`third_party/webrtc-rs-rtc` submodule is removed; the amendment above describes the arrangement it
replaced. `cargo deny check` still forbids any git source.

## ADR-0004 — Wire format: Protobuf via `prost`

**Decision.** Control/data-channel messages use Protobuf (`prost`), with a `ProtocolVersion` handshake as
the first message.
**Rationale.** Best schema-evolution/versioning story ("versioned from day one" — a v1 viewer must cleanly
reject an incompatible host via field-number-stable evolution). Cross-language, enabling a future web-viewer
extension point without reformatting the wire.
**Consequences.** A `build.rs` + `.proto` toolchain (`protoc` available in dev/CI). Accepted.

## ADR-0005 — macOS bindings: the `objc2-*` framework crates

**Decision.** Use the `objc2-*` framework crates (`objc2-screen-capture-kit`, `objc2-video-toolbox`,
`objc2-core-media`, `objc2-core-video`, `objc2-foundation`) as the primary FFI layer.
**Rationale.** Actively maintained, idiomatic, single consistent objc runtime.
**Consequences.** Fallbacks if binding friction is high: `cidre` (ergonomic VT+SCK) or the `screencapturekit`
crate. Validating compile-and-capture is the first spike task. *(Revisit if the primary proves impractical.)*
**Update (capture built).** The `screencapturekit` convenience crate was tried first and **abandoned**: it
has a *mandatory* (non-optional) `apple-metal` dependency whose build.rs runs a Swift bridge build that is
broken against the current SDK (`MTLSamplerReductionMode` unresolved), and a mandatory Swift/Metal build
chain is a CI/portability liability regardless. The capture backend is now the objc2 family as decided here:
a custom `SCStreamOutput`/`SCStreamDelegate` via `define_class!`, `SCShareableContent`'s async fetch bridged
to a channel, and CVPixelBuffer lock→copy→unlock. SCK's objc2 features gate by *module* (`SCStream`,
`SCShareableContent`), not per class. See `crates/capture/src/mac.rs`.

## ADR-0007 — Codec: software H.264 (openh264) first, VideoToolbox next

**Decision.** The `codec` crate defines `Encoder`/`Decoder` traits and ships a **software H.264**
backend (`openh264`, which builds from source — no system lib) for the Phase-1 pipeline, with
`yuvutils-rs` for BGRA↔I420 conversion. A **VideoToolbox hardware** backend is the immediate next
increment behind the same traits.
**Context.** ADR-0005 targets VideoToolbox. The Phase-1 *goal*, though, is to prove the end-to-end
pipeline (capture→encode→transport→decode→display) and measure latency; hardware encode is an
optimization on top. The spec explicitly permits a software fallback (x264/openh264).
**Rationale.** Software-first is the lower-risk sequencing: it removes heavy VideoToolbox FFI from the
critical path to a *working* demo, and openh264 encode/decode is portable (also serves Linux/Windows in
Phase 3). Once the pipeline is proven and measured, the VideoToolbox backend swaps in behind the trait
to hit the 1080p30/<8 Mbps hardware target.
**Consequences.** Higher CPU during the spike; a per-frame BGRA→I420 conversion. Both acceptable at
720p/1080p30 for de-risking. VideoToolbox remains the macOS production target (tracked, not dropped).

## ADR-0006 — Reference-only asset: the browser `webrtc` demo

**Decision.** The existing `~/Source/Brainwires/webrtc` (React `getDisplayMedia` client + 14-line Node `ws`
broadcast server) is **reference-only** — no code carries forward.
**Rationale.** A browser cannot inject OS input, run unattended, drive hardware encoders, or capture the
secure desktop. Kept for its signaling message shapes (offer/answer/candidate) and as a network smoke test.
**Consequences.** Rendezvous is built fresh in Rust/axum; viewer is native Rust (winit/wgpu). Not web/Electron.
