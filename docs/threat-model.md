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
- **Mitigation:** content is E2EE (A1), so the server cannot read it. **The host now
  proves its identity, bound to the session's DTLS fingerprint**, in its `HelloAck`
  (an ed25519 signature over `"rmd-access-proof-v2" || host_pubkey || 0x00 ||
  dtls_fingerprint`). A valid proof is **necessary but not sufficient**: the viewer
  additionally requires the proven identity to match **both** the device the user
  selected *and the key pinned for it* (`known_peers`) — a valid self-proof over the
  relay's *own* key is rejected because it doesn't match the pinned key. So a server
  that lies about the host's key is defeated (SAS/pin mismatch), and a full-DTLS-MITM
  relay is defeated on any **reconnect** (its own key ≠ the pinned key). A changed key
  is refused (`known_peers::trust_on_first_use`).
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
  has no SAS, so its first contact is trust-on-first-use.

### A3. Credential theft / brute force against the rendezvous
- **Mitigation:** passwords hashed with **Argon2id** (explicitly pinned params:
  64 MiB / t=3 / p=1); device tokens stored only as **SHA-256 hashes** (a DB leak
  yields neither passwords nor live tokens). **Per-IP rate limiting** (tower_governor)
  plus a **per-username lockout with exponential backoff** on repeated password
  failures (defeats IP-rotating credential stuffing that per-IP limits miss).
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
  valid **access proof** — an ed25519 signature over
  `"rmd-access-proof-v2" || public_key || 0x00 || dtls_fingerprint` — *and* whose
  derived `device_id` is in the host's `authorized_keys` list. The signature proves the
  viewer holds the private key for the claimed identity (not a spoofable id claim), and
  the **DTLS-fingerprint binding ties the proof to this exact session**: a malicious
  rendezvous that MITMs the DTLS must present its own certificate to the host, so the
  fingerprint the host verifies no longer matches the one the viewer signed, and the
  proof is rejected (see `host::tests::authorize_accepts_bound_proof_and_rejects_mitm`).
  Enabled by placing device_ids in `~/.config/rmd/authorized_keys` (or
  `RMD_AUTHORIZED_KEYS`), or with `RMD_REQUIRE_AUTH=1`.

### A5. Stolen device / extracted identity key
- **Mitigation:** the identity private key is stored `0600` in the user config dir.
  Revoking a device (delete via the console / API) invalidates its tokens server-side.
- **Residual:** no at-rest passphrase encryption of the key in v1 (OS disk encryption is
  the assumed control). Passphrase-wrapping the key is a hardening item.

### A6. Malicious peer content (a compromised host or viewer)
- **Mitigation:** input injection is gated (view-only mode; unattended gating). File
  transfers are written to a user-chosen location; clipboard sync is loop-guarded.
- **Residual:** a trusted-but-compromised peer can do what a legitimate peer can — this
  is inherent to remote control; scope trust accordingly.

## Cryptography summary
- **Transport:** DTLS 1.2+ with SRTP (media) and SCTP-over-DTLS (data channel) —
  keys negotiated per session, never shared with relays.
- **Pairing:** SPAKE2 (Ed25519) + ML-KEM-1024, HKDF-SHA256 over both secrets and the
  transcript (protocol v3; v2 with ML-KEM-768 against a 0.9.x device; see
  "Post-quantum"). **TLS (clients):** X25519MLKEM768
  first, then SecP384r1MLKEM1024 (no share), X25519 / P-256 / P-384.
- **Passwords:** Argon2id, pinned 64 MiB/t=3/p=1 (PHC). **Tokens:** random 256-bit,
  stored as SHA-256.
- **Device identity:** ed25519, encrypted at rest (Argon2id + XChaCha20-Poly1305) when
  a passphrase is set. **SAS:** SHA-256 over the sorted key pair → 6 digits. **Identity
  proofs** (both directions) are ed25519 signatures bound to the session DTLS fingerprint.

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
  A post-quantum version is **required**: a v1 peer is refused unless
  `allow_classical_pairing` is on, and a pairing made that way is marked *classical*
  in `known_peers` and in the viewer's device list. See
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
- **QR seed-transfer.** The trust root is a 256-bit secret carried in the QR pixels,
  a symmetric value: a quantum computer gains at most Grover's square root (128-bit
  security). Post-quantum already; unchanged.
- **TLS from the apps.** Every TLS connection the host and the native viewer open
  (rendezvous signaling `wss://`, the pairing mailbox, the account API) offers the
  hybrid group **X25519MLKEM768** first (`crates/session/src/tls.rs`, the WebRTC
  engine's rustls provider on ring), falling back to X25519 with a server that lacks it. Whether the hybrid is negotiated depends on the
  server end, which is normally the operator's TLS proxy (see
  `docs/vps-deployment.md`, "Post-quantum TLS"). On reachmy.dev the public edge
  (Cloudflare) and the tunnel to the origin both negotiate it.
- **Media DTLS between native endpoints.** The engine (rtci 0.6.8) offers DTLS 1.3 by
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
  (no HelloRetryRequest), unchanged by the ML-KEM-1024 setting; whether a browser
  session ends up post-quantum depends on the browser offering DTLS 1.3 and that
  group, which RMD does not control and does not claim.
- **TLS ends RMD does not run**: a self-hosted proxy without X25519MLKEM768, or coturn
  TLS (TURNS) on OpenSSL older than 3.5, negotiates classical ECDHE. TURN carries
  only DTLS ciphertext either way, so this affects metadata, not session content.
- **Classical pairings** made with `allow_classical_pairing`, until re-paired.

## Non-goals / assumptions
- Endpoints are not hardened against a fully compromised host OS (kernel-level malware
  on either machine defeats any userspace remote-access tool).
- The rendezvous operator runs the provided hardened config (TLS, rate limiting, closed
  registration) on a maintained VPS.

## Open hardening items (tracked)
1. QR/PAKE direct-pairing path (removes the A2 first-connect window and server-side
   credentials entirely for enrolled devices).
2. Hardware-backed identity keys (TPM / Apple Secure Enclave) — non-exportable, the
   strongest answer to A5.
3. Optional per-host password / TOTP MFA as a second factor.

*(Resolved:
 — A4 unattended-access proof bound to the session DTLS fingerprint;
 — A2 host identity proof bound to DTLS on the interactive path, with TOFU pinning the
   proven key;
 — A5 identity key encrypted at rest (Argon2id + XChaCha20-Poly1305) + zeroized + Windows ACL;
 — A3 registration closed by default, Argon2id params pinned, per-username login lockout.)*
