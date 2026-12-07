//! Direct device pairing — a QR seed-transfer (co-located) and a SPAKE2 PAKE
//! (remote), establishing a shared pairing key **without trusting the relay**.
//!
//! - **QR seed-transfer:** the presenter shows a [`PairingTicket`] — its identity
//!   key + a 256-bit one-time `seed` + a relay locator + an expiry. The QR pixels
//!   are the confidential channel, so the seed transfers MITM-free; both sides
//!   HKDF it, bound to the sorted identity keys, into a shared key.
//! - **SPAKE2 PAKE:** both sides run SPAKE2 over a short human-transferred code —
//!   MITM-safe even over the untrusted relay (an attacker gets one online guess).
//!   The result is HKDF-bound to both identity keys.
//!
//! Either way the output is a 32-byte pairing key. A short [`confirmation`] tag
//! lets the two sides detect a mismatch (wrong code / wrong seed) before trusting
//! it. The key then authenticates the subsequent session and/or issues the
//! minimal stored anchor for unattended reconnection.
//!
//! ## Post-quantum pairing (protocol v2)
//!
//! SPAKE2 is a Diffie-Hellman over Ed25519: a relay that records the exchange
//! today could recover the key once a large quantum computer exists. Protocol v2
//! (0.9.x; still spoken, with v3 below preferred, and a post-quantum version is
//! required unless `allow_classical_pairing` is set) makes the PAKE path hybrid:
//!
//! 1. SPAKE2 as before → `spake_key`.
//! 2. The **initiator** (the smaller identity key, [`role_labels`]) sends a fresh
//!    ML-KEM-768 encapsulation key, MAC'd with [`ek_mac`] under a key derived
//!    from `spake_key` ([`ek_mac_key`]), so the relay cannot swap it.
//! 3. The responder verifies the MAC, runs the FIPS 203 section 7.2 check on the
//!    key ([`kem_encapsulate`]), encapsulates and returns the ciphertext.
//! 4. Both derive the key with [`derive_key_pq`]: HKDF-SHA256 with salt
//!    [`PAIR_TAG_V2`], ikm `spake_key ‖ kem_shared_secret`, info the sorted
//!    identity keys ‖ [`transcript_hash`] (every message, `ek` and `ct` included).
//!
//! The pairing key, and so the confirmation tags, then hold unless *both* SPAKE2
//! and ML-KEM-768 fall. The QR seed-transfer path needs no change: its secret is a
//! 256-bit symmetric value carried in the QR pixels, which a quantum computer does
//! not recover (Grover leaves 128-bit security).
//!
//! ## Protocol v3: ML-KEM-1024 and version negotiation
//!
//! Protocol v3 is v2 with [`Kem::MlKem1024`] (encapsulation key and ciphertext
//! 1568 bytes each, FIPS 203 section 7.2 modulus check for k = 4) and its own
//! domain tags ([`PAIR_TAG_V3`], `rmd-pairing-v3-pq-ek-mac`). Each Hello carries
//! the list of versions its sender speaks ([`SUPPORTED_VERSIONS`]); the highest
//! common one wins ([`negotiate`]). A 0.9.x device sends no list (only `v: 2`) and
//! pairs as v2, which is post-quantum as well (ML-KEM-768).
//!
//! When both Hellos carry a list, the transcript ([`Transcript::offered_versions`])
//! covers the negotiated version and both lists as each side saw them, under the
//! tag `rmd-pairing-v3-pq-transcript`, for a v3 *and* a v2 result. A relay that
//! rewrites a list (removing 3 to force v2) gives the two devices different
//! transcripts, so different keys, so the confirmation fails. Against a 0.9.x peer
//! (no list) the v2 transcript is the 0.9.x one, byte for byte.

use hkdf::Hkdf;
use hmac::{Hmac, Mac};
use ml_kem::kem::{Decapsulate, Encapsulate, KeyExport};
use ml_kem::{DecapsulationKey, EncapsulationKey, MlKem768, MlKem1024, Seed};
use sha2::{Digest, Sha256};
use spake2::{Ed25519Group, Identity, Password, Spake2};
use zeroize::{Zeroize, Zeroizing};

/// Ticket format magic ("ReachMyDevice Pairing v1").
const TICKET_MAGIC: &[u8; 4] = b"ORP1";
/// Domain-separation tag for all pairing key derivations.
const PAIR_TAG: &[u8] = b"rmd-pairing-v1";
/// The salt of the v2 (post-quantum hybrid) pairing key.
pub const PAIR_TAG_V2: &[u8] = b"rmd-pairing-v2-pq";
/// The salt of the key that MACs the v2 encapsulation key.
const EK_MAC_TAG: &[u8] = b"rmd-pairing-v2-pq-ek-mac";
/// The domain tag that starts the v2 transcript hash (against a 0.9.x peer, which
/// sends no version list).
const TRANSCRIPT_TAG: &[u8] = b"rmd-pairing-v2-pq-transcript";
/// The salt of the v3 (SPAKE2 + ML-KEM-1024) pairing key.
pub const PAIR_TAG_V3: &[u8] = b"rmd-pairing-v3-pq";
/// The salt of the key that MACs the v3 encapsulation key.
const EK_MAC_TAG_V3: &[u8] = b"rmd-pairing-v3-pq-ek-mac";
/// The domain tag that starts the transcript hash when both Hellos carried a
/// version list (a v3 result, or v2 between two devices that negotiated it).
const TRANSCRIPT_TAG_V3: &[u8] = b"rmd-pairing-v3-pq-transcript";
/// The highest pairing protocol version this build speaks: 3, SPAKE2 +
/// ML-KEM-1024. Sent as the Hello's `v` (a 0.9.x device reads `v >= 2` as "v2").
pub const PAIRING_VERSION: u8 = 3;
/// The versions this build offers in its Hello's list, highest first. v1
/// (classical) is not offered; a v1 device sends no list and is handled by the
/// `allow_classical_pairing` policy.
pub const SUPPORTED_VERSIONS: &[u8] = &[3, 2];
/// Length of an ML-KEM-768 encapsulation key (FIPS 203 Table 3).
pub const ML_KEM_768_EK_LEN: usize = 1184;
/// Length of an ML-KEM-768 ciphertext (FIPS 203 Table 3).
pub const ML_KEM_768_CT_LEN: usize = 1088;
/// Length of an ML-KEM-1024 encapsulation key (FIPS 203 Table 3).
pub const ML_KEM_1024_EK_LEN: usize = 1568;
/// Length of an ML-KEM-1024 ciphertext (FIPS 203 Table 3).
pub const ML_KEM_1024_CT_LEN: usize = 1568;

/// The ML-KEM parameter set of a post-quantum pairing.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Kem {
    /// Protocol v2 (0.9.x): ML-KEM-768, NIST security category 3.
    MlKem768,
    /// Protocol v3: ML-KEM-1024, NIST security category 5.
    MlKem1024,
}

impl Kem {
    /// The KEM of a post-quantum protocol version; `None` for v1 (classical) and
    /// unknown versions.
    pub fn for_version(version: u8) -> Option<Self> {
        match version {
            2 => Some(Self::MlKem768),
            3 => Some(Self::MlKem1024),
            _ => None,
        }
    }

    /// The protocol version that uses this KEM.
    pub fn version(self) -> u8 {
        match self {
            Self::MlKem768 => 2,
            Self::MlKem1024 => 3,
        }
    }

    /// The FIPS 203 name, as stored in `known_peers` and shown in the viewer.
    pub fn name(self) -> &'static str {
        match self {
            Self::MlKem768 => "ML-KEM-768",
            Self::MlKem1024 => "ML-KEM-1024",
        }
    }

    /// The encapsulation key length (FIPS 203 Table 3).
    pub fn ek_len(self) -> usize {
        match self {
            Self::MlKem768 => ML_KEM_768_EK_LEN,
            Self::MlKem1024 => ML_KEM_1024_EK_LEN,
        }
    }

    /// The ciphertext length (FIPS 203 Table 3).
    pub fn ct_len(self) -> usize {
        match self {
            Self::MlKem768 => ML_KEM_768_CT_LEN,
            Self::MlKem1024 => ML_KEM_1024_CT_LEN,
        }
    }
}

/// The highest version in both lists (`None` when they share none).
pub fn negotiate(ours: &[u8], theirs: &[u8]) -> Option<u8> {
    ours.iter().copied().filter(|v| theirs.contains(v)).max()
}

/// A QR pairing ticket: everything a scanner needs to derive the shared key.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PairingTicket {
    /// The presenter's ed25519 identity public key.
    pub identity_pubkey: [u8; 32],
    /// A 256-bit one-time secret — the trust root, carried in the QR pixels.
    pub seed: [u8; 32],
    /// Relay locator (WebSocket URL, or an ephemeral rendezvous code).
    pub relay: String,
    /// Expiry (seconds since the Unix epoch); scanners reject stale tickets.
    pub expiry_unix: u64,
}

impl PairingTicket {
    /// Create a fresh ticket with a random seed.
    pub fn new(
        identity_pubkey: [u8; 32],
        relay: impl Into<String>,
        expiry_unix: u64,
    ) -> anyhow::Result<Self> {
        let mut seed = [0u8; 32];
        getrandom::getrandom(&mut seed).map_err(|e| anyhow::anyhow!("getrandom: {e}"))?;
        Ok(Self {
            identity_pubkey,
            seed,
            relay: relay.into(),
            expiry_unix,
        })
    }

    /// Compact binary encoding (`MAGIC ‖ pubkey ‖ seed ‖ expiry ‖ relay`).
    pub fn encode(&self) -> Vec<u8> {
        let relay = self.relay.as_bytes();
        let mut out = Vec::with_capacity(4 + 32 + 32 + 8 + 2 + relay.len());
        out.extend_from_slice(TICKET_MAGIC);
        out.extend_from_slice(&self.identity_pubkey);
        out.extend_from_slice(&self.seed);
        out.extend_from_slice(&self.expiry_unix.to_le_bytes());
        out.extend_from_slice(&(relay.len() as u16).to_le_bytes());
        out.extend_from_slice(relay);
        out
    }

    /// Decode a binary ticket.
    pub fn decode(bytes: &[u8]) -> anyhow::Result<Self> {
        let fixed = 4 + 32 + 32 + 8 + 2;
        anyhow::ensure!(
            bytes.len() >= fixed && &bytes[..4] == TICKET_MAGIC,
            "not an ReachMyDevice pairing ticket"
        );
        let mut o = 4;
        let identity_pubkey: [u8; 32] = bytes[o..o + 32].try_into().unwrap();
        o += 32;
        let seed: [u8; 32] = bytes[o..o + 32].try_into().unwrap();
        o += 32;
        let expiry_unix = u64::from_le_bytes(bytes[o..o + 8].try_into().unwrap());
        o += 8;
        let rlen = u16::from_le_bytes(bytes[o..o + 2].try_into().unwrap()) as usize;
        o += 2;
        anyhow::ensure!(bytes.len() >= o + rlen, "truncated pairing ticket");
        let relay = String::from_utf8(bytes[o..o + rlen].to_vec())
            .map_err(|_| anyhow::anyhow!("relay is not valid UTF-8"))?;
        Ok(Self {
            identity_pubkey,
            seed,
            relay,
            expiry_unix,
        })
    }

    /// Hex string suitable for a QR payload or a copyable code.
    pub fn to_code(&self) -> String {
        hex::encode(self.encode())
    }

    /// Parse a hex code back into a ticket.
    pub fn from_code(s: &str) -> anyhow::Result<Self> {
        Self::decode(&hex::decode(s.trim())?)
    }

    /// Whether the ticket has expired as of `now_unix`.
    pub fn is_expired(&self, now_unix: u64) -> bool {
        now_unix > self.expiry_unix
    }
}

/// HKDF-SHA256(ikm, salt=PAIR_TAG, info=sorted(pubkeys)) → 32-byte key. Sorting
/// the keys means both devices derive the same key regardless of who scanned.
fn kdf(ikm: &[u8], pubkey_a: &[u8; 32], pubkey_b: &[u8; 32]) -> Zeroizing<[u8; 32]> {
    let mut keys = [pubkey_a, pubkey_b];
    keys.sort();
    let mut info = Vec::with_capacity(64);
    info.extend_from_slice(keys[0]);
    info.extend_from_slice(keys[1]);
    let hk = Hkdf::<Sha256>::new(Some(PAIR_TAG), ikm);
    let mut okm = Zeroizing::new([0u8; 32]);
    hk.expand(&info, okm.as_mut())
        .expect("32 is a valid HKDF length");
    okm
}

/// Derive the shared pairing key from a QR ticket's seed, bound to both identities.
pub fn derive_key_from_seed(
    seed: &[u8; 32],
    pubkey_a: &[u8; 32],
    pubkey_b: &[u8; 32],
) -> Zeroizing<[u8; 32]> {
    kdf(seed, pubkey_a, pubkey_b)
}

/// A **directional** confirmation tag over a pairing key. Each side sends the tag
/// for *its own* role and verifies the tag for the *peer's* role; because the two
/// roles produce different tags, a party that doesn't hold the key cannot pass the
/// check by reflecting the tag it received. Roles are assigned deterministically
/// by [`role_label`] (whoever has the lexicographically-smaller public key is the
/// "initiator"), so both sides agree without negotiation.
pub fn confirmation(key: &[u8; 32], role: &[u8]) -> [u8; 16] {
    let hk = Hkdf::<Sha256>::new(Some(b"rmd-pairing-confirm-v2"), key);
    let mut tag = [0u8; 16];
    hk.expand(role, &mut tag)
        .expect("16 is a valid HKDF length");
    tag
}

/// Deterministic role labels `(ours, peers)` from the two public keys: the
/// smaller key is the "initiator". Both sides compute the same split.
pub fn role_labels(
    our_pubkey: &[u8; 32],
    peer_pubkey: &[u8; 32],
) -> (&'static [u8], &'static [u8]) {
    if our_pubkey < peer_pubkey {
        (b"initiator", b"responder")
    } else {
        (b"responder", b"initiator")
    }
}

/// Constant-time equality for the fixed-size confirmation tags.
pub fn tags_equal(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff = 0u8;
    for (x, y) in a.iter().zip(b.iter()) {
        diff |= x ^ y;
    }
    diff == 0
}

/// Render a pairing ticket as a compact Unicode QR code for a terminal, so a
/// headless host can display its pairing QR (the GUI viewer renders an image).
/// The QR encodes the ticket's hex code — scanning it recovers the ticket.
pub fn render_qr_terminal(ticket: &PairingTicket) -> anyhow::Result<String> {
    use qrcode::render::unicode;
    let qr = qrcode::QrCode::new(ticket.to_code().as_bytes())
        .map_err(|e| anyhow::anyhow!("qr encode: {e}"))?;
    Ok(qr.render::<unicode::Dense1x2>().quiet_zone(true).build())
}

/// Alphabet for the pairing-code secret: lowercase minus ambiguous letters
/// (i, l, o, u) plus digits 2–9 — easy to read aloud / type. 30 symbols.
const CODE_ALPHABET: &[u8] = b"abcdefghjkmnpqrstvwxyz23456789";
/// Secret length in symbols (8 × log2(30) ≈ 39 bits).
const CODE_SECRET_LEN: usize = 8;
/// Channel space: six decimal digits. The channel is public and the relay's
/// pairing rooms are keyed by it, so a wider space makes squatting every room
/// (two sockets per channel) impractical (M5); it costs the user three more
/// digits to read out.
const CODE_CHANNELS: u32 = 1_000_000;

/// Generate a human-transferable pairing code: `"<channel>-<secret>"`.
///
/// The **channel** (a six-digit number) is a *public* rendezvous id — it routes
/// the relay mailbox and the relay sees it. The **secret** (~39 bits) is the
/// SPAKE2 password and is **never** sent to the relay. Splitting them this way (à
/// la Magic Wormhole) is what keeps a low-entropy code safe over an untrusted
/// relay: the relay can't brute-force the PAKE because it never learns the
/// secret. Both parts are drawn by rejection sampling, so no symbol is favoured.
pub fn generate_pairing_code() -> anyhow::Result<String> {
    let channel = uniform_below(CODE_CHANNELS)?;
    let mut secret = String::with_capacity(CODE_SECRET_LEN);
    for _ in 0..CODE_SECRET_LEN {
        let i = uniform_below(CODE_ALPHABET.len() as u32)? as usize;
        secret.push(CODE_ALPHABET[i] as char);
    }
    Ok(format!("{channel:06}-{secret}"))
}

/// A uniform random integer in `0..n` from the OS CSPRNG (rejection sampling
/// over 32-bit draws; `n` is tiny next to 2^32, so a retry is rare).
fn uniform_below(n: u32) -> anyhow::Result<u32> {
    debug_assert!(n > 0);
    let zone = u32::MAX - (u32::MAX % n);
    loop {
        let mut raw = [0u8; 4];
        getrandom::getrandom(&mut raw).map_err(|e| anyhow::anyhow!("getrandom: {e}"))?;
        let v = u32::from_le_bytes(raw);
        if v < zone {
            return Ok(v % n);
        }
    }
}

/// Split a pairing code into `(channel, secret)` on the first `-`. The channel is
/// the relay-mailbox room; the secret is the PAKE password.
pub fn split_code(code: &str) -> anyhow::Result<(String, String)> {
    let (channel, secret) = code
        .trim()
        .split_once('-')
        .ok_or_else(|| anyhow::anyhow!("pairing code must be <channel>-<secret>"))?;
    anyhow::ensure!(
        !channel.is_empty() && !secret.is_empty(),
        "empty channel or secret in pairing code"
    );
    Ok((channel.to_string(), secret.to_string()))
}

/// In-progress SPAKE2 exchange (holds the secret state until finished).
pub struct PakeExchange(Spake2<Ed25519Group>);

/// Begin a SPAKE2 exchange from a short shared `code`. Returns the state and the
/// outbound message to send to the peer over the relay.
pub fn pake_start(code: &str) -> (PakeExchange, Vec<u8>) {
    let (state, msg) = Spake2::<Ed25519Group>::start_symmetric(
        &Password::new(code.as_bytes()),
        &Identity::new(PAIR_TAG),
    );
    (PakeExchange(state), msg)
}

/// Finish the SPAKE2 exchange with the peer's message, then bind the result to
/// both identity keys → the shared pairing key. (SPAKE2 alone yields a key even
/// on a wrong code; use [`confirmation`] to detect that before trusting it.)
///
/// This is the **classical** (v1) pairing key; v2 uses [`pake_finish_raw`] and
/// [`derive_key_pq`].
pub fn pake_finish(
    exchange: PakeExchange,
    peer_msg: &[u8],
    pubkey_a: &[u8; 32],
    pubkey_b: &[u8; 32],
) -> anyhow::Result<Zeroizing<[u8; 32]>> {
    let key = pake_finish_raw(exchange, peer_msg)?;
    Ok(kdf(&key, pubkey_a, pubkey_b))
}

/// Finish the SPAKE2 exchange and return its raw output (`spake_key`), the first
/// input of the post-quantum key ([`derive_key_pq`]) and of [`ek_mac_key`].
pub fn pake_finish_raw(
    exchange: PakeExchange,
    peer_msg: &[u8],
) -> anyhow::Result<Zeroizing<Vec<u8>>> {
    exchange
        .0
        .finish(peer_msg)
        .map(Zeroizing::new)
        .map_err(|e| anyhow::anyhow!("PAKE failed: {e:?}"))
}

/// The sorted identity keys, `min ‖ max` (both sides compute the same bytes).
fn sorted_keys(pubkey_a: &[u8; 32], pubkey_b: &[u8; 32]) -> [u8; 64] {
    let mut keys = [pubkey_a, pubkey_b];
    keys.sort();
    let mut out = [0u8; 64];
    out[..32].copy_from_slice(keys[0]);
    out[32..].copy_from_slice(keys[1]);
    out
}

/// The key that MACs the initiator's encapsulation key:
/// HKDF-SHA256(salt = `rmd-pairing-v2-pq-ek-mac` for [`Kem::MlKem768`] or
/// `rmd-pairing-v3-pq-ek-mac` for [`Kem::MlKem1024`], ikm = `spake_key`, info =
/// sorted identity keys). Only the holders of the SPAKE2 output (the two devices
/// that know the code) have it, so the relay can neither forge nor swap the key.
pub fn ek_mac_key(
    kem: Kem,
    spake_key: &[u8],
    pubkey_a: &[u8; 32],
    pubkey_b: &[u8; 32],
) -> Zeroizing<[u8; 32]> {
    let salt = match kem {
        Kem::MlKem768 => EK_MAC_TAG,
        Kem::MlKem1024 => EK_MAC_TAG_V3,
    };
    let hk = Hkdf::<Sha256>::new(Some(salt), spake_key);
    let mut okm = Zeroizing::new([0u8; 32]);
    hk.expand(&sorted_keys(pubkey_a, pubkey_b), okm.as_mut())
        .expect("32 is a valid HKDF length");
    okm
}

/// HMAC-SHA256 of the encapsulation key under [`ek_mac_key`].
pub fn ek_mac(mac_key: &[u8; 32], ek: &[u8]) -> [u8; 32] {
    let mut mac = <Hmac<Sha256> as Mac>::new_from_slice(mac_key).expect("HMAC takes any key");
    mac.update(ek);
    mac.finalize().into_bytes().into()
}

/// Verify [`ek_mac`] in constant time.
pub fn ek_mac_verify(mac_key: &[u8; 32], ek: &[u8], tag: &[u8]) -> bool {
    let mut mac = <Hmac<Sha256> as Mac>::new_from_slice(mac_key).expect("HMAC takes any key");
    mac.update(ek);
    mac.verify_slice(tag).is_ok()
}

/// `getrandom` (the crate's CSPRNG everywhere else) seen through the `rand_core`
/// 0.10 traits ml-kem encapsulates and generates with. A failed OS generator is a
/// panic, never a predictable key.
pub(crate) struct OsRng010;

impl rand_core_010::TryRng for OsRng010 {
    type Error = core::convert::Infallible;

    fn try_next_u32(&mut self) -> Result<u32, Self::Error> {
        let mut b = [0u8; 4];
        self.try_fill_bytes(&mut b)?;
        Ok(u32::from_le_bytes(b))
    }

    fn try_next_u64(&mut self) -> Result<u64, Self::Error> {
        let mut b = [0u8; 8];
        self.try_fill_bytes(&mut b)?;
        Ok(u64::from_le_bytes(b))
    }

    fn try_fill_bytes(&mut self, dst: &mut [u8]) -> Result<(), Self::Error> {
        getrandom::getrandom(dst).expect("the OS random number generator failed");
        Ok(())
    }
}

impl rand_core_010::TryCryptoRng for OsRng010 {}

/// The initiator's side of the KEM: a fresh ML-KEM key pair, held as its 64-byte
/// seed `d ‖ z` (FIPS 203 section 7.1) and zeroized on drop.
pub struct KemOffer {
    kem: Kem,
    seed: Zeroizing<[u8; 64]>,
    ek: Vec<u8>,
}

/// `ML-KEM.KeyGen_internal` from a seed: the encapsulation key bytes.
macro_rules! ek_from_seed {
    ($p:ty, $seed:expr) => {{
        // The expanded key zeroizes itself on drop (`ml-kem/zeroize`).
        let seed: &[u8; 64] = $seed;
        let dk = DecapsulationKey::<$p>::from_seed(Seed::from(*seed));
        dk.encapsulation_key().to_bytes().to_vec()
    }};
}

/// `ML-KEM.Decaps` with a seed-held key, after the ciphertext length check.
macro_rules! decaps_from_seed {
    ($p:ty, $len:expr, $seed:expr, $ct:expr) => {{
        let ct: &[u8] = $ct;
        let ct = ml_kem::Ciphertext::<$p>::try_from(ct)
            .map_err(|_| anyhow::anyhow!("ML-KEM ciphertext must be {} bytes", $len))?;
        let seed: &[u8; 64] = $seed;
        let dk = DecapsulationKey::<$p>::from_seed(Seed::from(*seed));
        let mut ss = dk.decapsulate(&ct);
        let mut out = Zeroizing::new([0u8; 32]);
        out.copy_from_slice(ss.as_slice());
        AsMut::<[u8]>::as_mut(&mut ss).zeroize();
        out
    }};
}

impl KemOffer {
    /// `ML-KEM.KeyGen` (FIPS 203 Algorithm 19) from a fresh OS seed.
    pub fn generate(kem: Kem) -> anyhow::Result<Self> {
        let mut seed = Zeroizing::new([0u8; 64]);
        getrandom::getrandom(seed.as_mut()).map_err(|e| anyhow::anyhow!("getrandom: {e}"))?;
        Ok(Self::from_seed(kem, seed))
    }

    /// `ML-KEM.KeyGen_internal(d, z)` (FIPS 203 Algorithm 16) from `seed = d ‖ z`.
    fn from_seed(kem: Kem, seed: Zeroizing<[u8; 64]>) -> Self {
        let ek = match kem {
            Kem::MlKem768 => ek_from_seed!(MlKem768, &seed),
            Kem::MlKem1024 => ek_from_seed!(MlKem1024, &seed),
        };
        Self { kem, seed, ek }
    }

    /// The parameter set of this key pair.
    pub fn kem(&self) -> Kem {
        self.kem
    }

    /// The encapsulation key (1184 or 1568 bytes) to send to the responder.
    pub fn encapsulation_key(&self) -> &[u8] {
        &self.ek
    }

    /// `ML-KEM.Decaps` (FIPS 203 Algorithm 21) after the ciphertext length check
    /// (section 7.3). A ciphertext made for another key gives an unrelated secret
    /// (implicit rejection); the confirmation tags are the check.
    pub fn decapsulate(&self, ct: &[u8]) -> anyhow::Result<Zeroizing<[u8; 32]>> {
        Ok(match self.kem {
            Kem::MlKem768 => decaps_from_seed!(MlKem768, ML_KEM_768_CT_LEN, &self.seed, ct),
            Kem::MlKem1024 => decaps_from_seed!(MlKem1024, ML_KEM_1024_CT_LEN, &self.seed, ct),
        })
    }
}

/// The FIPS 203 section 7.2 check of one parameter set, then `ML-KEM.Encaps`.
macro_rules! check_and_encaps {
    ($p:ty, $len:expr, $ek:expr, $encaps:expr) => {{
        let ek: &[u8] = $ek;
        let ek = ml_kem::Key::<EncapsulationKey<$p>>::try_from(ek)
            .map_err(|_| anyhow::anyhow!("ML-KEM encapsulation key must be {} bytes", $len))?;
        let ek = EncapsulationKey::<$p>::new(&ek)
            .map_err(|_| anyhow::anyhow!("ML-KEM encapsulation key failed the modulus check"))?;
        if $encaps {
            let (ct, mut ss) = ek.encapsulate_with_rng(&mut OsRng010);
            let mut out = Zeroizing::new([0u8; 32]);
            out.copy_from_slice(ss.as_slice());
            AsMut::<[u8]>::as_mut(&mut ss).zeroize();
            Some((ct.to_vec(), out))
        } else {
            None
        }
    }};
}

/// The FIPS 203 section 7.2 encapsulation key check for `kem`: the type check
/// (exactly 1184 or 1568 bytes) and the modulus check (`ByteEncode12(ByteDecode12(
/// ek[0..384k]))` equals `ek[0..384k]`, i.e. every coefficient is below q = 3329;
/// k = 3 for ML-KEM-768, 4 for ML-KEM-1024).
pub fn kem_check_encapsulation_key(kem: Kem, ek: &[u8]) -> anyhow::Result<()> {
    match kem {
        Kem::MlKem768 => check_and_encaps!(MlKem768, ML_KEM_768_EK_LEN, ek, false),
        Kem::MlKem1024 => check_and_encaps!(MlKem1024, ML_KEM_1024_EK_LEN, ek, false),
    };
    Ok(())
}

/// The responder's side of the KEM: check the initiator's encapsulation key
/// ([`kem_check_encapsulation_key`]), then `ML-KEM.Encaps` (FIPS 203 Algorithm 20)
/// with fresh randomness. Returns `(ciphertext, shared_secret)`.
pub fn kem_encapsulate(kem: Kem, ek: &[u8]) -> anyhow::Result<(Vec<u8>, Zeroizing<[u8; 32]>)> {
    let out = match kem {
        Kem::MlKem768 => check_and_encaps!(MlKem768, ML_KEM_768_EK_LEN, ek, true),
        Kem::MlKem1024 => check_and_encaps!(MlKem1024, ML_KEM_1024_EK_LEN, ek, true),
    };
    Ok(out.expect("encapsulation was requested"))
}

/// Everything both sides saw in a post-quantum exchange, in role order (the
/// initiator is the smaller identity key). [`transcript_hash`] binds it into the
/// key.
#[derive(Clone, Copy)]
pub struct Transcript<'a> {
    /// The negotiated protocol version: 2 or 3.
    pub version: u8,
    /// The version lists the two Hellos carried, `(initiator's, responder's)`, as
    /// this device sent and received them. `None` when the peer sent none (a 0.9.x
    /// device, v2 only): the transcript is then the 0.9.x v2 one.
    pub offered_versions: Option<(&'a [u8], &'a [u8])>,
    pub initiator_pubkey: &'a [u8; 32],
    pub responder_pubkey: &'a [u8; 32],
    pub initiator_name: &'a str,
    pub responder_name: &'a str,
    pub initiator_spake_msg: &'a [u8],
    pub responder_spake_msg: &'a [u8],
    pub ek: &'a [u8],
    pub ct: &'a [u8],
}

/// SHA-256 over a domain tag, the negotiated version and each transcript field,
/// each length-prefixed (u32, big-endian) so no two transcripts encode alike.
///
/// Without version lists (a 0.9.x peer) the tag is `rmd-pairing-v2-pq-transcript`
/// and the encoding is 0.9.x's. With them the tag is `rmd-pairing-v3-pq-transcript`
/// and the two lists follow the other fields, so a relay that edits either list
/// changes one device's transcript and not the other's.
pub fn transcript_hash(t: &Transcript<'_>) -> [u8; 32] {
    let mut h = Sha256::new();
    let fields = [
        &t.initiator_pubkey[..],
        &t.responder_pubkey[..],
        t.initiator_name.as_bytes(),
        t.responder_name.as_bytes(),
        t.initiator_spake_msg,
        t.responder_spake_msg,
        t.ek,
        t.ct,
    ];
    let lists: &[&[u8]] = match &t.offered_versions {
        None => {
            h.update(TRANSCRIPT_TAG);
            &[]
        }
        Some((initiator, responder)) => {
            h.update(TRANSCRIPT_TAG_V3);
            &[*initiator, *responder]
        }
    };
    h.update([t.version]);
    for field in fields.iter().chain(lists.iter()) {
        h.update((field.len() as u32).to_be_bytes());
        h.update(field);
    }
    h.finalize().into()
}

/// The post-quantum hybrid pairing key:
/// HKDF-SHA256(salt = [`PAIR_TAG_V2`] for [`Kem::MlKem768`] or [`PAIR_TAG_V3`] for
/// [`Kem::MlKem1024`], ikm = `spake_key ‖ kem_shared_secret`, info = sorted
/// identity keys ‖ `transcript_hash`). It stays secret while either SPAKE2 or the
/// ML-KEM parameter set does.
pub fn derive_key_pq(
    kem: Kem,
    spake_key: &[u8],
    kem_shared_secret: &[u8; 32],
    pubkey_a: &[u8; 32],
    pubkey_b: &[u8; 32],
    transcript_hash: &[u8; 32],
) -> Zeroizing<[u8; 32]> {
    let mut ikm = Zeroizing::new(Vec::with_capacity(spake_key.len() + 32));
    ikm.extend_from_slice(spake_key);
    ikm.extend_from_slice(kem_shared_secret);
    let mut info = [0u8; 96];
    info[..64].copy_from_slice(&sorted_keys(pubkey_a, pubkey_b));
    info[64..].copy_from_slice(transcript_hash);
    let salt = match kem {
        Kem::MlKem768 => PAIR_TAG_V2,
        Kem::MlKem1024 => PAIR_TAG_V3,
    };
    let hk = Hkdf::<Sha256>::new(Some(salt), &ikm);
    let mut okm = Zeroizing::new([0u8; 32]);
    hk.expand(&info, okm.as_mut())
        .expect("32 is a valid HKDF length");
    okm
}

#[cfg(test)]
#[path = "pairing_kat_mlkem1024.rs"]
mod kat_mlkem1024;

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ticket_roundtrip_and_expiry() {
        let t = PairingTicket::new([7u8; 32], "wss://relay/ws#abc", 1_000).unwrap();
        let back = PairingTicket::decode(&t.encode()).unwrap();
        assert_eq!(t, back);
        let back2 = PairingTicket::from_code(&t.to_code()).unwrap();
        assert_eq!(t, back2);
        assert!(!t.is_expired(999));
        assert!(t.is_expired(1_001));
        assert!(PairingTicket::decode(b"nope").is_err());
    }

    #[test]
    fn ticket_renders_a_terminal_qr() {
        let t = PairingTicket::new([3u8; 32], "42-abc", 9_999).unwrap();
        let qr = render_qr_terminal(&t).unwrap();
        // A real QR: multi-line block art containing the module glyphs.
        assert!(qr.lines().count() > 10);
        assert!(qr.contains('█') || qr.contains('▀') || qr.contains('▄'));
    }

    #[test]
    fn seed_transfer_agrees_regardless_of_scan_order() {
        let (pa, pb) = ([1u8; 32], [2u8; 32]);
        let seed = [42u8; 32];
        // Presenter derives (pa, pb); scanner derives (pb, pa). Same key (sorted).
        let ka = derive_key_from_seed(&seed, &pa, &pb);
        let kb = derive_key_from_seed(&seed, &pb, &pa);
        assert_eq!(*ka, *kb);
        // Same key + same role label → same tag; different roles → different tags
        // (this directionality is what defeats a reflection attack).
        assert_eq!(
            confirmation(&ka, b"initiator"),
            confirmation(&kb, b"initiator")
        );
        assert_ne!(
            confirmation(&ka, b"initiator"),
            confirmation(&ka, b"responder")
        );
        // A different seed yields a different key.
        let kc = derive_key_from_seed(&[43u8; 32], &pa, &pb);
        assert_ne!(*ka, *kc);
    }

    #[test]
    fn pairing_code_generates_and_splits() {
        let code = generate_pairing_code().unwrap();
        let (channel, secret) = split_code(&code).unwrap();
        assert!(channel.chars().all(|c| c.is_ascii_digit()));
        assert_eq!(channel.len(), 6, "six-digit public channel (M5)");
        assert_eq!(secret.len(), CODE_SECRET_LEN);
        assert!(secret.bytes().all(|b| CODE_ALPHABET.contains(&b)));
        // Two codes differ.
        assert_ne!(
            generate_pairing_code().unwrap(),
            generate_pairing_code().unwrap()
        );
        // Malformed input rejected.
        assert!(split_code("nodash").is_err());
        assert!(split_code("-secret").is_err());
        assert!(split_code("42-").is_err());
    }

    #[test]
    fn pake_agrees_on_matching_code_and_differs_on_mismatch() {
        let (pa, pb) = ([9u8; 32], [8u8; 32]);

        // Matching code → both sides derive the same key.
        let (sa, ma) = pake_start("7-crossbow-mullet");
        let (sb, mb) = pake_start("7-crossbow-mullet");
        let ka = pake_finish(sa, &mb, &pa, &pb).unwrap();
        let kb = pake_finish(sb, &ma, &pa, &pb).unwrap();
        assert_eq!(*ka, *kb, "matching code must agree");
        // Directional confirmation: each side's own-role tag equals the other's
        // expected peer-role tag.
        let (a_role, _b_role) = role_labels(&pa, &pb);
        assert_eq!(confirmation(&ka, a_role), confirmation(&kb, a_role));
        assert!(tags_equal(
            &confirmation(&ka, a_role),
            &confirmation(&kb, a_role)
        ));

        // Mismatched code → keys differ (confirmation tags won't match).
        let (sc, mc) = pake_start("right-code");
        let (sd, md) = pake_start("wrong-code");
        let kc = pake_finish(sc, &md, &pa, &pb).unwrap();
        let kd = pake_finish(sd, &mc, &pa, &pb).unwrap();
        assert_ne!(*kc, *kd, "mismatched code must not agree");
        assert!(!tags_equal(
            &confirmation(&kc, a_role),
            &confirmation(&kd, a_role)
        ));
    }

    /// Stands in for the relay replacing the ciphertext: `(ek, ct) -> ct'`.
    type CtTamper<'a> = &'a dyn Fn(&[u8], &[u8]) -> Vec<u8>;
    type KeyPair = (Zeroizing<[u8; 32]>, Zeroizing<[u8; 32]>);
    /// One device's view of the version lists: `(initiator's, responder's)`.
    type Lists<'a> = (&'a [u8], &'a [u8]);

    /// One post-quantum exchange run with the primitives, both sides in memory.
    /// Returns `(initiator_key, responder_key)`. `tamper_ct` lets a test stand in
    /// for a relay that replaces the ciphertext on its way to the initiator.
    /// `lists` are the version lists each side saw, `(initiator's view,
    /// responder's view)`, each `(initiator's list, responder's list)`.
    fn pq_exchange(
        kem: Kem,
        code_a: &str,
        code_b: &str,
        tamper_ct: Option<CtTamper<'_>>,
        lists: Option<(Lists<'_>, Lists<'_>)>,
    ) -> anyhow::Result<KeyPair> {
        let (pi, pr) = ([1u8; 32], [2u8; 32]); // initiator = smaller key
        let (si, mi) = pake_start(code_a);
        let (sr, mr) = pake_start(code_b);
        let spake_i = pake_finish_raw(si, &mr)?;
        let spake_r = pake_finish_raw(sr, &mi)?;

        // Initiator: fresh ML-KEM key, MAC'd under the SPAKE2 output.
        let offer = KemOffer::generate(kem)?;
        let ek = offer.encapsulation_key().to_vec();
        assert_eq!(ek.len(), kem.ek_len());
        let tag = ek_mac(&ek_mac_key(kem, &spake_i, &pi, &pr), &ek);

        // Responder: verify the MAC, check + encapsulate.
        anyhow::ensure!(
            ek_mac_verify(&ek_mac_key(kem, &spake_r, &pr, &pi), &ek, &tag),
            "ek MAC"
        );
        let (ct, ss_r) = kem_encapsulate(kem, &ek)?;
        assert_eq!(ct.len(), kem.ct_len());

        // On the wire to the initiator (maybe replaced).
        let ct_seen = match tamper_ct {
            Some(f) => f(&ek, &ct),
            None => ct.clone(),
        };
        let ss_i = offer.decapsulate(&ct_seen)?;

        let t = |ct: &[u8], offered: Option<(&[u8], &[u8])>| {
            transcript_hash(&Transcript {
                version: kem.version(),
                offered_versions: offered,
                initiator_pubkey: &pi,
                responder_pubkey: &pr,
                initiator_name: "a",
                responder_name: "b",
                initiator_spake_msg: &mi,
                responder_spake_msg: &mr,
                ek: &ek,
                ct,
            })
        };
        let (li, lr) = match lists {
            Some((li, lr)) => (Some(li), Some(lr)),
            None => (None, None),
        };
        let ki = derive_key_pq(kem, &spake_i, &ss_i, &pi, &pr, &t(&ct_seen, li));
        let kr = derive_key_pq(kem, &spake_r, &ss_r, &pr, &pi, &t(&ct, lr));
        Ok((ki, kr))
    }

    fn confirms(ki: &[u8; 32], kr: &[u8; 32]) -> bool {
        let (i_role, r_role) = role_labels(&[1u8; 32], &[2u8; 32]);
        tags_equal(&confirmation(ki, i_role), &confirmation(kr, i_role))
            && tags_equal(&confirmation(ki, r_role), &confirmation(kr, r_role))
    }

    const BOTH: &[u8] = &[3, 2];

    #[test]
    fn v2_round_trip_agrees_and_confirms() {
        let (ki, kr) = pq_exchange(Kem::MlKem768, "7-crossbow", "7-crossbow", None, None).unwrap();
        assert_eq!(*ki, *kr, "matching code must agree");
        assert!(confirms(&ki, &kr));
    }

    #[test]
    fn v3_round_trip_agrees_and_confirms() {
        let lists = Some(((BOTH, BOTH), (BOTH, BOTH)));
        let (ki, kr) =
            pq_exchange(Kem::MlKem1024, "7-crossbow", "7-crossbow", None, lists).unwrap();
        assert_eq!(*ki, *kr, "matching code must agree");
        assert!(confirms(&ki, &kr));
    }

    #[test]
    fn edited_version_list_breaks_the_confirmation() {
        // A relay rewrites both lists to [2] so both devices run v2. Each binds the
        // list it sent and the one it received, so their transcripts differ.
        let two: &[u8] = &[2];
        let lists = Some(((BOTH, two), (two, BOTH)));
        let (ki, kr) = pq_exchange(Kem::MlKem768, "4-same", "4-same", None, lists).unwrap();
        assert_ne!(*ki, *kr);
        assert!(!confirms(&ki, &kr));
        // The untouched lists agree.
        let lists = Some(((BOTH, BOTH), (BOTH, BOTH)));
        let (ki, kr) = pq_exchange(Kem::MlKem768, "4-same", "4-same", None, lists).unwrap();
        assert!(confirms(&ki, &kr));
    }

    #[test]
    fn negotiation_picks_the_highest_common_version() {
        assert_eq!(negotiate(SUPPORTED_VERSIONS, &[3, 2]), Some(3));
        assert_eq!(negotiate(SUPPORTED_VERSIONS, &[2, 3]), Some(3));
        assert_eq!(negotiate(SUPPORTED_VERSIONS, &[2]), Some(2));
        assert_eq!(negotiate(SUPPORTED_VERSIONS, &[4, 3, 2]), Some(3));
        assert_eq!(negotiate(SUPPORTED_VERSIONS, &[1]), None);
        assert_eq!(negotiate(SUPPORTED_VERSIONS, &[]), None);
        assert_eq!(Kem::for_version(2), Some(Kem::MlKem768));
        assert_eq!(Kem::for_version(3), Some(Kem::MlKem1024));
        assert_eq!(Kem::for_version(1), None);
        assert_eq!(Kem::MlKem1024.name(), "ML-KEM-1024");
        assert_eq!(Kem::MlKem768.name(), "ML-KEM-768");
    }

    #[test]
    fn v2_wrong_code_fails_at_the_ek_mac() {
        // A mistyped code gives different SPAKE2 outputs, so the responder's MAC key
        // differs and the encapsulation key is refused before any KEM work.
        for kem in [Kem::MlKem768, Kem::MlKem1024] {
            assert!(pq_exchange(kem, "7-crossbow", "7-crossbaw", None, None).is_err());
        }
    }

    #[test]
    fn ek_mac_keys_differ_between_versions() {
        let (pa, pb) = ([1u8; 32], [2u8; 32]);
        let spake = [7u8; 32];
        assert_ne!(
            *ek_mac_key(Kem::MlKem768, &spake, &pa, &pb),
            *ek_mac_key(Kem::MlKem1024, &spake, &pa, &pb)
        );
    }

    #[test]
    fn ek_mac_detects_tampering() {
        let (pa, pb) = ([1u8; 32], [2u8; 32]);
        let (sa, ma) = pake_start("9-secret");
        let (sb, mb) = pake_start("9-secret");
        let ka = pake_finish_raw(sa, &mb).unwrap();
        let kb = pake_finish_raw(sb, &ma).unwrap();
        let kem = Kem::MlKem1024;
        let offer = KemOffer::generate(kem).unwrap();
        let ek = offer.encapsulation_key().to_vec();
        let tag = ek_mac(&ek_mac_key(kem, &ka, &pa, &pb), &ek);
        let mac_b = ek_mac_key(kem, &kb, &pb, &pa);
        assert!(ek_mac_verify(&mac_b, &ek, &tag), "untampered key verifies");

        // One flipped bit in the key.
        let mut flipped = ek.clone();
        flipped[100] ^= 0x01;
        assert!(!ek_mac_verify(&mac_b, &flipped, &tag));

        // The relay swaps in its own key, MAC'd under a key it can make (a SPAKE2
        // run of its own with a guessed code): refused.
        let relay_offer = KemOffer::generate(kem).unwrap();
        let (sx, _mx) = pake_start("9-guess");
        let kx = pake_finish_raw(sx, &ma).unwrap();
        let relay_ek = relay_offer.encapsulation_key().to_vec();
        let relay_tag = ek_mac(&ek_mac_key(kem, &kx, &pa, &pb), &relay_ek);
        assert!(!ek_mac_verify(&mac_b, &relay_ek, &relay_tag));
        // ...and our tag on the relay's key fails too.
        assert!(!ek_mac_verify(&mac_b, &relay_ek, &tag));
        // A truncated tag fails.
        assert!(!ek_mac_verify(&mac_b, &ek, &tag[..16]));
        // A v2 MAC of the same key does not pass as a v3 one.
        let v2_tag = ek_mac(&ek_mac_key(Kem::MlKem768, &ka, &pa, &pb), &ek);
        assert!(!ek_mac_verify(&mac_b, &ek, &v2_tag));
    }

    /// The FIPS 203 section 7.2 modulus and type checks for one parameter set.
    fn modulus_and_length_checks(kem: Kem) {
        let offer = KemOffer::generate(kem).unwrap();
        let ek = offer.encapsulation_key().to_vec();
        assert_eq!(ek.len(), kem.ek_len());
        assert!(kem_check_encapsulation_key(kem, &ek).is_ok());
        assert!(kem_encapsulate(kem, &ek).is_ok());

        // ByteDecode12 of ek[0..3] gives two coefficients; make the first 0xFFF
        // (4095 >= q = 3329). The type check passes, the modulus check must not.
        let mut bad = ek.clone();
        bad[0] = 0xFF;
        bad[1] |= 0x0F;
        assert!(kem_check_encapsulation_key(kem, &bad).is_err());
        assert!(kem_encapsulate(kem, &bad).is_err());

        // Exactly q (3329 = 0xD01) is out of range as well.
        let mut at_q = ek.clone();
        at_q[0] = 0x01;
        at_q[1] = (at_q[1] & 0xF0) | 0x0D;
        assert!(kem_encapsulate(kem, &at_q).is_err());

        // The last coefficient of the last polynomial (bytes 384k-2..384k, its high
        // 12 bits): 0xFFF there must fail too, so the check covers all k polynomials.
        let t_len = kem.ek_len() - 32;
        let mut last = ek.clone();
        last[t_len - 1] = 0xFF;
        last[t_len - 2] |= 0xF0;
        assert!(kem_check_encapsulation_key(kem, &last).is_err());
        // rho (the last 32 bytes) is not range-checked: any value is a valid key.
        let mut rho = ek.clone();
        rho[kem.ek_len() - 1] ^= 0xFF;
        assert!(kem_check_encapsulation_key(kem, &rho).is_ok());

        // The type check: wrong lengths.
        assert!(kem_encapsulate(kem, &ek[..kem.ek_len() - 1]).is_err());
        let mut long = ek.clone();
        long.push(0);
        assert!(kem_encapsulate(kem, &long).is_err());
        // And the ciphertext length check on the other side.
        assert!(offer.decapsulate(&vec![0u8; kem.ct_len() - 1]).is_err());
        assert!(offer.decapsulate(&vec![0u8; kem.ct_len() + 1]).is_err());
    }

    #[test]
    fn ek_modulus_check_rejects_out_of_range_coefficients() {
        modulus_and_length_checks(Kem::MlKem768);
    }

    #[test]
    fn ek_modulus_check_rejects_out_of_range_coefficients_1024() {
        modulus_and_length_checks(Kem::MlKem1024);
        // The parameter sets do not take each other's keys or ciphertexts.
        let ek768 = KemOffer::generate(Kem::MlKem768).unwrap();
        let ek1024 = KemOffer::generate(Kem::MlKem1024).unwrap();
        assert!(kem_encapsulate(Kem::MlKem1024, ek768.encapsulation_key()).is_err());
        assert!(kem_encapsulate(Kem::MlKem768, ek1024.encapsulation_key()).is_err());
        assert!(ek1024.decapsulate(&[0u8; ML_KEM_768_CT_LEN]).is_err());
        assert!(ek768.decapsulate(&[0u8; ML_KEM_1024_CT_LEN]).is_err());
    }

    #[test]
    fn swapped_ciphertext_breaks_the_confirmation() {
        // The relay encapsulates its own secret to the (public) encapsulation key
        // and hands the initiator that ciphertext instead of the responder's. It
        // knows the KEM secret the initiator now holds, but the key still differs
        // between the two devices (other KEM secret, other transcript), so the
        // confirmation tags cannot match.
        for kem in [Kem::MlKem768, Kem::MlKem1024] {
            let swap = |ek: &[u8], _ct: &[u8]| -> Vec<u8> {
                let (relay_ct, _relay_knows_this_secret) = kem_encapsulate(kem, ek).unwrap();
                relay_ct
            };
            let lists = Some(((BOTH, BOTH), (BOTH, BOTH)));
            let (ki, kr) = pq_exchange(kem, "5-same", "5-same", Some(&swap), lists).unwrap();
            assert_ne!(*ki, *kr);
            assert!(!confirms(&ki, &kr));
        }
    }

    fn base_transcript() -> Transcript<'static> {
        Transcript {
            version: 3,
            offered_versions: Some((&[3, 2], &[3, 2])),
            initiator_pubkey: &[1u8; 32],
            responder_pubkey: &[2u8; 32],
            initiator_name: "a",
            responder_name: "b",
            initiator_spake_msg: b"mi",
            responder_spake_msg: b"mr",
            ek: b"ek",
            ct: b"ct",
        }
    }

    #[test]
    fn transcript_hash_binds_every_field() {
        let base = base_transcript();
        let h = transcript_hash(&base);
        let other_ct = Transcript { ct: b"cu", ..base };
        assert_ne!(h, transcript_hash(&other_ct));
        let other_ek = Transcript { ek: b"el", ..base };
        assert_ne!(h, transcript_hash(&other_ek));
        let other_name = Transcript {
            responder_name: "c",
            ..base
        };
        assert_ne!(h, transcript_hash(&other_name));
        // Length prefixes: moving a byte between adjacent fields changes the hash.
        let shifted = Transcript {
            ek: b"ekc",
            ct: b"t",
            ..base
        };
        assert_ne!(h, transcript_hash(&shifted));
        // The version and both version lists are bound.
        let v2 = Transcript { version: 2, ..base };
        assert_ne!(h, transcript_hash(&v2));
        let i_list = Transcript {
            offered_versions: Some((&[2], &[3, 2])),
            ..base
        };
        assert_ne!(h, transcript_hash(&i_list));
        let r_list = Transcript {
            offered_versions: Some((&[3, 2], &[2])),
            ..base
        };
        assert_ne!(h, transcript_hash(&r_list));
        let no_lists = Transcript {
            offered_versions: None,
            ..base
        };
        assert_ne!(h, transcript_hash(&no_lists));
    }

    #[test]
    fn transcript_without_lists_is_the_0_9_v2_transcript() {
        // A 0.9.x device computes SHA-256("rmd-pairing-v2-pq-transcript" ‖ 0x02 ‖
        // length-prefixed fields); against it (no list) ours must be the same bytes.
        let t = Transcript {
            version: 2,
            offered_versions: None,
            ..base_transcript()
        };
        let mut h = Sha256::new();
        h.update(b"rmd-pairing-v2-pq-transcript");
        h.update([2u8]);
        for f in [
            &[1u8; 32][..],
            &[2u8; 32][..],
            b"a",
            b"b",
            b"mi",
            b"mr",
            b"ek",
            b"ct",
        ] {
            h.update((f.len() as u32).to_be_bytes());
            h.update(f);
        }
        let expected: [u8; 32] = h.finalize().into();
        assert_eq!(transcript_hash(&t), expected);
    }

    #[test]
    fn v2_key_is_hkdf_of_both_secrets() {
        let spake = [7u8; 32];
        let ss = [9u8; 32];
        let (pa, pb) = ([3u8; 32], [4u8; 32]);
        let th = [5u8; 32];
        for (kem, salt) in [
            (Kem::MlKem768, &b"rmd-pairing-v2-pq"[..]),
            (Kem::MlKem1024, &b"rmd-pairing-v3-pq"[..]),
        ] {
            let key = derive_key_pq(kem, &spake, &ss, &pb, &pa, &th);

            // Recompute from the definition: HKDF-SHA256(salt = the version's tag,
            // ikm = spake_key ‖ kem_ss, info = sorted keys ‖ transcript hash).
            let mut ikm = spake.to_vec();
            ikm.extend_from_slice(&ss);
            let mut info = pa.to_vec();
            info.extend_from_slice(&pb);
            info.extend_from_slice(&th);
            let mut expected = [0u8; 32];
            Hkdf::<Sha256>::new(Some(salt), &ikm)
                .expand(&info, &mut expected)
                .unwrap();
            assert_eq!(*key, expected);

            // Each secret on its own changes the key: neither input is dropped.
            assert_ne!(
                *key,
                *derive_key_pq(kem, &spake, &[10u8; 32], &pa, &pb, &th)
            );
            assert_ne!(*key, *derive_key_pq(kem, &[8u8; 32], &ss, &pa, &pb, &th));
            assert_ne!(*key, *derive_key_pq(kem, &spake, &ss, &pa, &pb, &[6u8; 32]));
            // And it is not the classical key of the same SPAKE2 output.
            assert_ne!(*key, *kdf(&spake, &pa, &pb));
        }
        // The two versions give different keys from the same inputs.
        assert_ne!(
            *derive_key_pq(Kem::MlKem768, &spake, &ss, &pa, &pb, &th),
            *derive_key_pq(Kem::MlKem1024, &spake, &ss, &pa, &pb, &th)
        );
    }

    #[test]
    fn reflected_tag_does_not_pass_directional_check() {
        // An attacker who doesn't hold the key receives our tag and echoes it.
        // With directional tags, the echoed (our-role) tag is NOT the peer-role
        // tag we verify against, so the reflection fails.
        let key = [5u8; 32];
        let our_tag = confirmation(&key, b"initiator");
        let expected_peer = confirmation(&key, b"responder");
        assert!(
            !tags_equal(&our_tag, &expected_peer),
            "reflection must not pass"
        );
    }
}
