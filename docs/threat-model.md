# ReachMyDevice — Threat Model

Scope: the ReachMyDevice host agent, viewer, and self-hostable rendezvous (signaling +
device registry) with coturn (STUN/TURN). This documents assets, adversaries,
trust boundaries, the guarantees the design provides, and residual risks.

## Assets
- **Session content** — the host's screen frames, injected keyboard/mouse, clipboard,
  and transferred files. The most sensitive asset.
- **Device identity keys** — each device's long-lived ed25519 private key.
- **Account credentials** — rendezvous usernames/passwords and device bearer tokens.
- **Availability** — the ability to reach and control one's own machines.

## Trust boundaries
```
[Host machine]───DTLS-SRTP (E2EE)───[Viewer machine]
      │                                   │
      └──────── signaling (WSS) ──────────┘
                     │
        [Rendezvous + TURN — UNTRUSTED for content]
```
- The **host** and **viewer** endpoints are trusted (they hold the media keys).
- The **rendezvous server** and **TURN relay** are **untrusted with respect to session
  content**: they route signaling metadata and relay ciphertext, but never possess the
  DTLS-SRTP keys.

## Adversaries & mitigations

### A1. Passive network eavesdropper (incl. a malicious/compromised TURN relay)
- **Goal:** read screen/input/clipboard/files.
- **Mitigation:** all media and the data channel are **DTLS-SRTP / DTLS-SCTP**
  end-to-end encrypted between host and viewer. The relay only ever forwards
  ciphertext — **verified by an automated test** (`relay_only_sees_ciphertext`): a
  known plaintext canary sent over the data channel never appears in relayed bytes.
- **Residual:** the relay observes traffic *metadata* (volume, timing, endpoint
  mappings) and the signaling SDP (DTLS fingerprints, ICE candidates) — not content.

### A2. Malicious/compromised rendezvous server
- **Goal:** impersonate a host to a viewer (MITM), or read content.
- **Mitigation:** content is E2EE (A1), so the server cannot read it. **The host proves
  its identity, bound to the session's DTLS certificates**, on every `HelloAck` it sends
  (an ed25519 signature, format v3: `"rmd-access-proof-v3" || alg || role || host_pubkey ||
  0x00 || binding`, where `binding` hashes **both** endpoints' certificate fingerprints;
  each verifier takes the peer's fingerprint from the certificate its own DTLS handshake
  verified, never from signaling — `rmd_protocol::proof`). A valid proof is **necessary
  but not sufficient**: the viewer additionally requires the proven identity to match
  **both** the device the user selected *and the key pinned for it* (`known_peers`) — a
  valid self-proof over the relay's *own* key is rejected because it doesn't match the
  pinned key — and an identified viewer **refuses a host that presents no proof** (a
  stripped or impersonated host), before it discloses the connection password or sends a
  clipboard change. So a server that lies about the host's key is defeated (SAS/pin
  mismatch), and a full-DTLS-MITM relay is defeated on any **reconnect** (its own key ≠
  the pinned key). A changed key is refused (`known_peers::trust_on_first_use`).
- **Browser viewer:** the web viewer verifies the host proof too (`rmd_protocol::proof`,
  the same code the native viewer runs, compiled to WASM): the session binding is computed
  from the `a=fingerprint` of its own answer and of the host's offer — authentic in a
  browser, whose DTLS stack refuses a peer certificate that does not match the offer's
  fingerprint — and the proven key must match the device the user selected and the key
  pinned for it in `localStorage` (`rmd_hostkey_<device_id>`), pinned on first use. A
  missing, invalid or changed key ends the session ("UNVERIFIED HOST — refusing") with no
  automatic reconnect. The browser has no device identity, so it sends no viewer proof and
  shows no SAS: a first-use pin is labelled as such in the status bar, and the pin is per
  browser profile (a new browser or a cleared profile is a new first use). The connection
  password — remembered per tab or typed — is sent only after the host's signed
  `password_required` ack has verified, never in the first `Hello`.
- **Residual:** a server that performs a *full* DTLS MITM (its own cert on both legs)
  can present a self-consistent proof over its own key/fingerprint; the pin check refuses
  it on every later connection, and only the **SAS out-of-band check** (native viewer) or
  the PAKE pairing path catches it on the very first one (the SAS reflects the
  actually-negotiated endpoints, so it differs under MITM). The browser viewer's first use
  has no SAS, so its first contact is trust-on-first-use. The **PAKE pairing path** closes
  the first-contact window for devices paired on both sides — `rmdd pair <code>` on the
  host authorizes the viewer and the viewer pins the host's key from the same exchange —
  because the pairing key, not the registry, is then the trust anchor.

### A3. Credential theft / brute force against the rendezvous
- **Mitigation:** passwords hashed with **Argon2id** (explicitly pinned params:
  64 MiB / t=3 / p=1); device tokens stored only as **SHA-256 hashes** (a DB leak
  yields neither passwords nor live tokens). **Per-IP rate limiting** (tower_governor)
  plus a **login lockout with exponential backoff** on repeated password failures,
  keyed per (username, client IP) with a slower global per-username tier (defeats
  IP-rotating credential stuffing that per-IP limits miss, without letting one
  address lock the owner out).
  **Registration is closed by default** (`RMD_RZ_OPEN_REGISTRATION` must be
  explicitly enabled). TLS everywhere via Caddy/Cloudflare.
- **Residual:** no MFA yet (optional TOTP is a tracked item — but the account system
  is being superseded by the direct QR/PAKE pairing path, which removes server-side
  credentials entirely for that flow).

### A4. Unauthorized control of a host (the core risk of any remote-access tool)
- **Mitigation:** a viewer can only reach a host it is paired with; the device token
  authenticates the signaling channel, and the DTLS handshake + TOFU authenticate the
  peer. Every active session shows a **visible host indicator** (`★ REMOTE SESSION
  ACTIVE ★`; tray state in the UI).
- **Unattended-access gate (implemented, channel-bound):** a host with
  `require_authorization` accepts a session only from a viewer whose `Hello` carries a
  valid **access proof** — the same v3 format as the host's, role *viewer*, bound to both
  DTLS certificates — *and* whose derived `device_id` is in the host's `authorized_keys`
  list. The signature proves the viewer holds the private key for the claimed identity
  (not a spoofable id claim), and the **binding over both certificates ties the proof to
  this exact session**: a malicious rendezvous that MITMs the DTLS must present its own
  certificate to the host, and a proof harvested by one host of the account cannot be
  presented to another (`host::tests::authorize_accepts_bound_proof_and_rejects_mitm`,
  `authorize_rejects_a_proof_made_towards_another_host`). Nothing — no video, audio,
  clipboard or file frame — leaves the host for a peer that is not authorized, and a
  rejected, silent or `Hello`-spamming peer is dropped. The connection password is
  throttled host-wide (10 failures → 30 s, doubling to an hour) and must be 8+
  characters. Enabled by `rmdd pair <code>` (which fills `~/.config/rmd/authorized_keys`),
  by editing that file (or `RMD_AUTHORIZED_KEYS`), or with `RMD_REQUIRE_AUTH=1`.
- **System mode (Linux) and `RMD_SESSION_LOCK=1`:** an authorized remote session also
  **unlocks the physical console** (`loginctl unlock-session`). The host's connection
  password and allow-list are then equivalent to the console login — choose them as such,
  and prefer the allow-list (pairing) over a password alone on such hosts. The broker
  accepts a capture agent only from root, the greeter accounts, or the owner of the active
  seat0 session, so another local account cannot substitute the screen source.

### A5. Stolen device / extracted identity key
- **Mitigation:** the identity private key is stored `0600` in the user config dir.
  Revoking a device (delete via the console / API) invalidates its tokens server-side.
- **Residual:** the key is encrypted at rest (Argon2id + XChaCha20-Poly1305) under a
  passphrase from the OS keyring by default, or `RMD_KEY_PASSPHRASE` / `key.env`; a
  headless host without any keyring falls back to a plaintext `0600` file with a loud
  warning, where OS disk encryption is the control. There is no key rotation path (the
  `device_id` derives from the key, so rotation means re-registering and re-pairing:
  `rmdd register`, which needs the account password). A device bearer token cannot move
  a record to another key (ADR-0009): a stolen token signs its holder in under the
  record's id but cannot prove that id's key, so viewers still refuse it.
  Hardware-backed keys (item 2 below) remain the strongest answer.

### A6. Malicious peer content (a compromised host or viewer)
- **Mitigation:** input injection is gated (view-only mode; unattended gating). An
  incoming file is a **request** the viewer accepts or declines before anything is
  written (the headless host, whose peer is an authorized operator, auto-accepts); files
  are capped in size (4 GiB), may not run past their declared size, never overwrite an
  existing file, and hostile names (control / reserved characters, device names) are
  refused. Clipboard sync is loop-guarded and only runs once the peer is authorized /
  verified. The native viewer's H.264 decoder (OpenH264, C) is fed only what RMD's encoder
  produces: SVC/MVC NAL units are dropped and a changed SPS recreates the decoder.
- **Residual:** a trusted-but-compromised peer can do what a legitimate peer can — this
  is inherent to remote control; scope trust accordingly.

### A7. Denial of service against the rendezvous and the relay
- **Goal:** take signaling or pairing down, or exhaust the VPS.
- **Mitigation:** a per-IP rate limiter in front of every API and socket route; Argon2
  (login *and* registration) under a concurrency gate on the blocking pool; WebSocket
  messages capped at 64 KiB on `/ws` and `/pair`; the unauthenticated pairing mailbox has
  a frame-rate limit, bounded per-member queues, a 120 s room / socket lifetime, at most
  8 sockets per client IP and a six-digit channel space; coturn runs with peer deny lists,
  `--unauthorized-ratelimit` and per-user / total / bandwidth quotas; a host drops a peer
  that stays unauthorized. The static web app is served outside the rate budget.
- **Residual:** volumetric floods are upstream of any of this. The login lockout is
  keyed per (username, client IP) — five failures, then backoff up to an hour for that
  pair only — so an attacker on one address locks out only itself. A slower global
  per-username tier (thirty failures across all addresses, then backoff capped at five
  minutes) still slows IP rotation; an attacker with many addresses can trip it, but an
  address that has signed in to the account before is exempt, and passkey login never
  consults the throttle. A first-time sign-in from a new address can therefore be
  delayed by at most five minutes per lock window while a distributed attack runs.
  **Registration posture:** the self-hosted default is closed registration
  (`RMD_RZ_OPEN_REGISTRATION=false`); the hosted instance **reachmy.dev runs open
  registration**, so every signed-up user can mint TURN credentials — which is why the
  coturn hardening above is required there, not optional.

## Cryptography summary
- **Transport:** DTLS 1.3 by default (rtci; the native viewer requires DTLS 1.3 with a
  post-quantum hybrid group, the host accepts 1.2 from browsers) with SRTP (media) and
  SCTP-over-DTLS (data channel) — keys negotiated per session, never shared with relays.
- **Pairing:** SPAKE2 (Ed25519) + ML-KEM-1024, HKDF-SHA256 over both secrets and the
  transcript (protocol v3; v2 with ML-KEM-768 against a 0.9.x device; see
  "Post-quantum"). **TLS (clients):** X25519MLKEM768
  first, then SecP384r1MLKEM1024 (no share), X25519 / P-256 / P-384.
- **Passwords:** Argon2id, pinned 64 MiB/t=3/p=1 (PHC). **Tokens:** random 256-bit,
  stored as SHA-256.
- **Device identity:** ed25519, encrypted at rest (Argon2id + XChaCha20-Poly1305) under
  the OS-keyring passphrase by default. **SAS:** SHA-256 over the sorted key pair → 6
  digits. **Identity proofs** (both directions) are ed25519 signatures, format v3 with an
  on-wire algorithm tag (`ProofAlg`), bound to both endpoints' DTLS certificate
  fingerprints (`rmd_protocol::proof`); the tag is the hook for a post-quantum signature
  later without a flag day.

## Post-quantum

The adversary here **records traffic today and decrypts it once a large quantum
computer exists** ("harvest now, decrypt later"). Key agreement is what such an
adversary breaks after the fact; signatures it would have to break *during* the
session, so they are out of this section's reach.

**Post-quantum (on by default):**
- **Pairing anchors (SPAKE2 path).** SPAKE2 is a Diffie-Hellman over Ed25519, so a
  recorded exchange would give up the pairing key. Pairing protocol v3 runs an
  ML-KEM-1024 (FIPS 203) exchange after SPAKE2: the initiator's encapsulation key is
  HMAC'd under a key derived from the SPAKE2 output (the relay cannot swap it), the
  responder runs the FIPS 203 section 7.2 modulus check before encapsulating, and the
  pairing key is HKDF-SHA256 over `spake_key ‖ kem_shared_secret` with the sorted
  identity keys and a hash of the whole transcript (both encapsulation key and
  ciphertext) as info. The key holds while either SPAKE2 or ML-KEM-1024 holds.
  A post-quantum version is **required**: a v1 peer is always refused. (Until the
  L10 fix, `allow_classical_pairing` let a v1 pairing through, marked *classical* in
  `known_peers`; a relay could force that by deleting `v` and `vs` from both Hellos.
  Both devices now refuse, whatever their settings.) See
  `crates/session/src/pairing.rs`, ADR-0008 and its addendum.
- **Why ML-KEM-1024 (v3), not 768.** Anthropic's quantum module-lattice result of 30
  November 2026 and the classical results derived from OpenAI and ETH's work are far
  from practical against ML-KEM-768, but CIRG (cirg.org/statements/1) advises the
  highest security level each application can support. Pairing is rare and the
  pairing key is a long-lived trust anchor, so the ~900 extra bytes once per pairing
  cost nothing. TLS stays on X25519MLKEM768 (per-session keys, the standard hybrid
  group); media DTLS between native endpoints moved to SecP384r1MLKEM1024 (below).
- **Version negotiation and downgrade.** Each Hello lists the versions its sender
  speaks; the highest common one runs. A 0.9.x device (v2 only, ML-KEM-768, no list)
  pairs as v2, which is post-quantum. When both Hellos carry a list, both lists and
  the negotiated version are in the transcript hash that keys the pairing, so a relay
  that removes 3 from a list to force v2 makes the confirmation fail. **Residual:** a
  relay that deletes the lists entirely makes both devices look like 0.9.x devices,
  and they pair as v2 (ML-KEM-768, still post-quantum). `known_peers` records the KEM
  (`kem=ML-KEM-768` / `kem=ML-KEM-1024`) and the viewer's device list shows it, so a
  v2 pairing between two current devices is visible; pair again to get v3.
- **TLS from the apps.** Every TLS connection the host and the native viewer open
  (rendezvous signaling `wss://`, the pairing mailbox, the account API) offers the
  hybrid group **X25519MLKEM768** first (`crates/session/src/tls.rs`, the WebRTC
  engine's rustls provider on ring), falling back to X25519 with a server that lacks it. Whether the hybrid is negotiated depends on the
  server end, which is normally the operator's TLS proxy (see
  `docs/vps-deployment.md`, "Post-quantum TLS"). On reachmy.dev the public edge
  (Cloudflare) and the tunnel to the origin both negotiate it.
- **Media DTLS between native endpoints.** The engine (rtci 0.6.10) offers DTLS 1.3 by
  default, and RMD's engine policy sets `with_prefer_post_quantum_1024`: as the DTLS
  client it offers the hybrid **SecP384r1MLKEM1024** (RFC 10024: P-384 ECDH and
  ML-KEM-1024) first and X25519MLKEM768 second. The host is the DTLS client towards a
  native viewer, so a host ↔ native viewer session keys with SecP384r1MLKEM1024, and
  the DTLS-SRTP keys (media) and the SCTP-over-DTLS keys (data channel, input,
  clipboard, files) are post-quantum at the ML-KEM-1024 level. Tested:
  `host_and_viewer_negotiate_dtls_1_3` (crates/transport) asserts both sides report
  DTLS 1.3 (`tlsVersion` `FEFC`) and `tlsGroup` `SecP384r1MLKEM1024`. The engine's
  TURN over TLS / DTLS offers the same groups in the same order. ADR-0008, addendum
  2026-12-05.
- **The native viewer requires it.** Since 0.10.1 (rtci 0.6.9's
  `with_require_post_quantum_key_exchange`) the native viewer, the DTLS server, accepts only
  DTLS 1.3 with SecP384r1MLKEM1024 or X25519MLKEM768 and refuses any other ClientHello with
  insufficient_security: a downgrade to a classical group or to DTLS 1.2 ends the session
  instead of keying it classically. On by default (`ViewerConfig::require_post_quantum`);
  `allow_classical_key_exchange` on the viewer (the checkbox "Allow a classical key
  exchange"; until 0.10.1 named `allow_classical_pairing`, which is still read as an alias
  for one release) turns it off. Every host a native viewer can reach (0.10.x) offers the hybrids. The host does
  not require it, because the same host peer connection serves the browser web viewer (below),
  and the host does not know which kind of viewer will answer when it builds it.
- **Rendezvous TLS stays on X25519MLKEM768.** The reachmy.dev edge (Cloudflare) refuses
  SecP384r1MLKEM1024 (checked 2026-12-05), so offering it first would add 1.6 KB to
  every ClientHello for nothing.

**Not post-quantum:**
- **Identity and proofs.** Device identities, the access proofs and the host's
  identity proof are **ed25519** signatures. Forging one needs a quantum computer
  *at the time of the session*; a recording does not help later. They stay classical
  until a standard post-quantum signature is practical here.
- **The browser web viewer's DTLS** is the browser's own; RMD does not configure it.
  The browser is the DTLS client and the host accepts DTLS 1.3 with X25519MLKEM768
  (no HelloRetryRequest), unchanged by the ML-KEM-1024 setting; the host accepts DTLS 1.2
  and classical groups too, since requiring the hybrids would refuse every browser.
  Whether a browser session ends up post-quantum depends on the browser offering DTLS 1.3
  and that group, which RMD does not control and does not claim.
- **TLS ends RMD does not run**: a self-hosted proxy without X25519MLKEM768, or coturn
  TLS (TURNS) on OpenSSL older than 3.5, negotiates classical ECDHE. TURN carries
  only DTLS ciphertext either way, so this affects metadata, not session content.
- **Classical pairings** made with `allow_classical_pairing` by an earlier version,
  until re-paired (they stay marked *classical* in `known_peers`; no new ones are made).

## Non-goals / assumptions
- Endpoints are not hardened against a fully compromised host OS (kernel-level malware
  on either machine defeats any userspace remote-access tool).
- The rendezvous operator runs the provided hardened config (TLS, rate limiting, closed
  registration) on a maintained VPS.

## Open hardening items (tracked)
1. An out-of-band check (SAS) for the browser viewer's first contact; today it is
   trust-on-first-use with the pin shown as such.
2. Hardware-backed identity keys (TPM / Apple Secure Enclave) — non-exportable, the
   strongest answer to A5.
3. TOTP MFA for the account as a second factor (the per-host connection password exists).
4. Post-quantum identity proofs (ML-DSA) behind the `ProofAlg` tag; a signed successor-key
   statement for identity rotation first.

*(Resolved:
 — A4 unattended-access proof bound to both DTLS certificates (v3), unauthorized peers
   dropped, host-global password throttle;
 — A2 host identity proof on every ack, bound to both DTLS certificates, verified by the
   native and the browser viewer, with a missing proof refused and the key pinned;
 — A2 PAKE pairing on both sides (`rmdd pair`), the pairing key as the trust anchor;
 — A6 file-transfer consent, size cap, no overwrite;
 — A5 identity key encrypted at rest (Argon2id + XChaCha20-Poly1305) + zeroized + Windows ACL;
 — A3 registration closed by default, Argon2id params pinned (login and registration
   gated), login lockout per (username, client IP) with a slower global tier.)*
