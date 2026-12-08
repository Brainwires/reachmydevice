# ReachMyDevice — Architecture Decision Record

Each entry: decision, context, rationale, and consequences. Newest concerns first.

## ADR-0009 — Host records are bound to the host's key; no token-authenticated re-key

**Decision.** (1) A rendezvous record that serves as a host (role `host` or `both`)
must carry the host's identity key, and its `device_id` must be that key's
fingerprint (the L3 check). `POST /api/devices` refuses a new keyless host record, and
a token re-issue for an existing keyless one, with "run `rmdd register` on the host";
a re-issue that sends a placeholder key (the console's "issue a fresh token") keeps
the record's bound key instead of overwriting it. (2) Hosts enrol themselves:
`rmdd register` asks for the account's username and password on the terminal (echo
off, from `/dev/tty`; never argv, env or a pipe; never stored or logged), registers
`device_id` + public key with role `host`, stores the issued token, and offers to
remove the record the previous token was bound to (default yes for a keyless record,
default no for a record bound to another key, which may be another live device; the
server deletes only within the signed-in account). The web console no longer mints
host records. (3) `GET /api/device` (device bearer token, header only) returns the
record a token is bound to (`device_id`, `name`, `role`, `key_bound`); the host asks
it at startup and after `rmdd set token`, and logs an ERROR naming both ids and
`rmdd register` when the record is not its identity's. `GET /api/devices` carries
`key_bound` per record; the console marks a keyless host "needs re-register", and the
web viewer, after refusing a host that proved another id than the one dialed, says
how to fix it when the dialed record is keyless. `judge_host_ack` is unchanged and
still refuses. (4) **No token-authenticated re-key**: a host holding a valid token for
record X cannot move X to a new key, even with a proof of possession of the new key.

**Context.** Two production hosts (2026-12-08) signed in as records the 0.10.x web
viewer refused. Their identity keys had not changed: the host log on one of them shows
the same `device_id` on every start since the key was created (2026-10-31, through the
plaintext-to-keyring upgrade, which rewraps the same seed). The records came from the
console's "Register a host" (`apps/web-viewer/index.html`, since 2026-07): it minted a
record with a random 128-bit id (`crypto.randomUUID()`) and `public_key: "browser"`,
and printed `rmdd set token …` with its token. The host then signed in under that
random id while proving its own key's id, and the viewers before 0.10.0, which did not
check the proven id against the dialed one, hid it. `DeviceIdentity::load_or_create`
never regenerates an existing key file (an encrypted file that cannot be unwrapped is
an error), and no upgrade path moves or rewrites the key except that same-seed rewrap
and `rmdd setup-linux system`, which copies it to the system state directory.

**Rationale for (4).** The host proof exists so that a relay, or anyone holding a
host's bearer token, cannot pose as the host: a token lets its holder sign in to
signaling under the record's id, but not prove that id's key, so viewers refuse it. A
re-key authenticated by the token would turn a stolen token into a full host
impersonation: the thief proves possession of *their own* key, the record moves to it,
and every viewer that dials the record (and has no pin, or the web viewer on a new
browser) accepts the thief as the host. It would also break the invariant that a
record's `device_id` is its key's fingerprint, so viewers' pins keyed by `host_id`
would start failing with "HOST KEY CHANGED" for a legitimate change, training users to
dismiss it. The existing key-proven refresh (`POST /api/token/refresh`) is the safe
counterpart: it re-mints a token for the record of the key that signs, and never
changes which key a record names. Re-enrolment therefore needs the account password
(`rmdd register`), the same authority that creates records, and produces a new record
with a new `device_id`; viewers pin the new key on first use, and pins for the old id
simply stop being used.

**Consequences.** A host entry created from the console before 0.10.4 must be replaced
by running `rmdd register` on the host; the console's "issue a fresh token" works only
for key-bound hosts. A rendezvous before 0.10.4 has no `/api/device`; the host then
skips the check (debug log) and `rmdd register` still registers but cannot name the
stale record. A Linux host in system mode (`rmdd setup-linux system`) keeps its
identity in `/var/lib/rmd`; register it as the `rmd` user with the broker
unit's environment (`RMD_STATE_DIR=/var/lib/rmd`, plus `/etc/rmd/key.env` if present).

## ADR-0008 — Post-quantum key agreement: hybrid pairing (v2, required) and TLS

**Decision.** (1) Direct PAKE pairing becomes protocol v2: SPAKE2 then ML-KEM-768
(RustCrypto `ml-kem` 0.3.4, pure Rust, `zeroize`). The initiator (the smaller identity
key) sends a fresh encapsulation key HMAC-SHA256'd under
HKDF(salt `rmd-pairing-v2-pq-ek-mac`, ikm spake_key, info sorted keys); the responder
verifies the MAC, applies the FIPS 203 section 7.2 check, encapsulates and returns the
ciphertext; the key is HKDF-SHA256(salt `rmd-pairing-v2-pq`, ikm `spake_key ‖
kem_ss`, info sorted identity keys ‖ SHA-256 transcript of both identities, names,
SPAKE2 messages, `ek` and `ct`). The confirmation tags are computed from that key.
The Hello carries `v: 2`; a peer without it (v1) is **refused** (until the 2026-12-07
amendment below, the `allow_classical_pairing` setting let v1 run with the pin marked
`classical`; that option is gone). (2) Every TLS client connection offers X25519MLKEM768 first, built in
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
base to protect) keeps a relay from forcing a downgrade. **Amendment 2026-12-07 (security review L10):**
the opt-in classical v1 path is removed altogether. A relay that deletes `v` and `vs`
from both Hellos made each side see a pre-0.9 peer and, with `allow_classical_pairing`
on, pair classically with only a `classical` mark in `known_peers`. A pre-0.9 device
cannot hold a session with 0.10 anyway (the identity-proof format changed in 0.10.0), so
v1 had nothing left to serve; both sides now refuse it. For TLS, rustls's ring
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

**Addendum (2026-12-04): pairing protocol v3, ML-KEM-1024.**
**Decision.** The PAKE pairing's KEM moves from ML-KEM-768 to ML-KEM-1024 as pairing
protocol v3: v2 with ML-KEM-1024 (encapsulation key 1568 bytes, ciphertext 1568; the
FIPS 203 section 7.2 type and modulus checks for k = 4), its own domain tags (key
salt `rmd-pairing-v3-pq`, MAC-key salt `rmd-pairing-v3-pq-ek-mac`). Negotiation: each
Hello carries `vs`, the versions its sender speaks (`[3, 2]`), next to `v` (now 3); the
highest common version runs. A 0.9.x device sends `v: 2` and no list and pairs as v2
(ML-KEM-768, post-quantum too): v2 is **not** refused. v1 (classical) is refused
(since the L10 amendment, without exception). When both Hellos carry a list, the transcript hash
starts with `rmd-pairing-v3-pq-transcript`, then the negotiated version, the v2 fields,
and both lists as each device sent and received them, for a v3 and a v2 result alike.
Against a 0.9.x peer the v2 transcript is 0.9.x's, byte for byte. `known_peers`
records the KEM of a post-quantum pairing (`kem=ML-KEM-1024` or `kem=ML-KEM-768`;
`post_quantum` stays true for both) and the viewer shows it in the device list.
**Context.** Anthropic's quantum module-lattice result of 30 November 2026 and the
classical results derived from OpenAI and ETH's work are far from practical against
ML-KEM-768. CIRG nevertheless advises the highest security level each application can
support (cirg.org/statements/1).
**Rationale.** Pairing is rare and its key is a long-lived trust anchor: ~900 more bytes
(384 in the key, 480 in the ciphertext, hex on the wire) once per pairing cost
nothing. Keeping v2 keeps 0.9.x devices pairing post-quantum without a setting. A
relay that edits a list (removes 3 to force v2) changes one device's transcript and
not the other's, so the confirmation fails (`relay_stripping_v3_from_the_offer_fails_the_confirmation`).
**Consequences.** One residual the lists cannot close: a relay that removes the whole
list from both Hellos and sets `v: 2` makes each device look like a 0.9.x one, whose
v2 transcript binds no list, so the devices pair as v2. That pairing is still
post-quantum (ML-KEM-768), and it is recorded as `kem=ML-KEM-768` and shown in the
device list; refusing it would mean refusing 0.9.x devices. The ML-KEM-1024 code is
KAT-tested against NIST ACVP (FIPS 203 final; keyGen, encapsulation,
encapsulationKeyCheck and seed-format decapsulation vectors from usnistgov/ACVP-Server
`c719d09`, generated by `crates/session/scripts/gen-mlkem1024-acvp.py`). TLS and media
DTLS keep X25519MLKEM768: they are per-session and follow the standard groups.

**Addendum (2026-12-05): media DTLS on SecP384r1MLKEM1024; rendezvous TLS unchanged.**
**Decision.** (1) The transport's engine policy (`app_engine_policy`,
`crates/transport/src/driver.rs`) sets rtci 0.6.7's
`SettingEngineBuilder::with_prefer_post_quantum_1024(true)` on both roles: as the DTLS
1.3 client the engine offers SecP384r1MLKEM1024 (RFC 10024: P-384 ECDH and
ML-KEM-1024, 0x11ED) first with its key share, and X25519MLKEM768's share second. The
host offers the session and a native viewer answers as the DTLS server, so the host
is the client and a host ↔ native viewer session keys with SecP384r1MLKEM1024. A
browser viewer answers as the DTLS client (`a=setup:active`) and offers
X25519MLKEM768, which the host lists and takes with no HelloRetryRequest: unchanged.
(2) The rendezvous TLS (`crates/session/src/tls.rs`) keeps X25519MLKEM768 first.
**Context.** rtci 0.6.7 adds the group and the setting, and reports the negotiated
group in its stats (`RTCStatsReport::tls_group`). The reachmy.dev edge (Cloudflare),
checked 2026-12-05 with OpenSSL 4.1.1 (`openssl s_client -connect reachmy.dev:443
-tls1_3 -groups SecP384r1MLKEM1024`): handshake_failure alert (40), the group is not
supported; offered `SecP384r1MLKEM1024:X25519MLKEM768` it selects X25519MLKEM768.
**Rationale.** Media and data-channel keys protect the session content (screen,
input, clipboard, files) that a "harvest now" adversary records; between two RMD
endpoints the higher level costs one larger ClientHello per session, in line with the
CIRG advice behind pairing v3. Preferring SecP384r1MLKEM1024 in the rendezvous TLS
would add 1.6 KB to every connection's ClientHello for a group the production edge
does not negotiate, so it would buy nothing; revisit when Cloudflare supports it.
**Consequences.** The DTLS ClientHello grows by 1600 bytes, to three datagrams at the
default MTU instead of two, once per session. `host_and_viewer_negotiate_dtls_1_3`
asserts `tlsGroup` SecP384r1MLKEM1024 on both sides (the engine now reports it, so the
group no longer relies on the engine's tests alone). The setting also covers the
engine's TURN over TLS and DTLS: a TURNS server without either hybrid (coturn on
OpenSSL older than 3.5) now costs a HelloRetryRequest for X25519 (rustls sends at
most two key shares); TURN carries only DTLS ciphertext, so this is a round trip at
allocation time, not a security change.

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
