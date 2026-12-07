//! Identity proofs: the viewer's access proof in `Hello` and the host's identity
//! proof in `HelloAck`, format v3 (`ProofAlg::Ed25519V3`).
//!
//! Lives in the protocol crate so the native host/viewer and the browser viewer
//! (WASM) verify with the **same** code: the message layout, the channel binding
//! and the acceptance rules are defined once here. Signing stays with the
//! device identity (`rmd_session::identity::DeviceIdentity::access_proof`).
//!
//! The signer signs `TAG || PROOF_ALG_ED25519_V3 || role || public_key || 0x00 ||
//! binding`; verifying it under the presented public key proves the sender holds
//! the matching private key (and thus owns the `device_id`, a hash of that public
//! key); `role` separates a viewer's proof from a host's; and `binding`
//! ([`session_binding`]) ties the proof to **this** DTLS session: a hash over
//! BOTH endpoints' certificate fingerprints, each taken by the verifier from the
//! certificate its own DTLS handshake verified. A proof made towards one host is
//! therefore useless towards another, and a relay cannot pick the fingerprint
//! the verifier compares against by rewriting signaling (H3). v2 (one
//! fingerprint, parsed from the peer's SDP) is refused.

use crate::{HelloAck, ProofAlg};
use ed25519_dalek::{Signature, Verifier, VerifyingKey};
use sha2::{Digest, Sha256};

/// Domain-separation tag of the signed proof message, format v3.
pub const AUTH_PROOF_TAG: &[u8] = b"rmd-access-proof-v3";
/// Algorithm byte in the signed message: ed25519, format v3. Mirrors
/// [`ProofAlg::Ed25519V3`] on the wire.
pub const PROOF_ALG_ED25519_V3: u8 = 1;
/// Domain-separation tag of [`session_binding`].
const SESSION_BINDING_TAG: &[u8] = b"rmd-dtls-pair-v1";

/// Which end a proof authenticates. Part of the signed message, so a viewer's
/// proof cannot be replayed as a host's or the other way round.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u8)]
pub enum ProofRole {
    Viewer = 1,
    Host = 2,
}

/// The channel binding of one DTLS session:
/// `SHA-256(TAG || len(viewer_fp) || viewer_fp || len(host_fp) || host_fp)` over
/// both endpoints' certificate fingerprints in RFC 8122 form (`"SHA-256
/// AB:CD:…"`, upper case; see [`fingerprint_from_sdp`] and
/// [`certificate_fingerprint`]). The same value on both ends: each passes its own
/// fingerprint and the one it verified for its peer, in viewer-then-host order.
/// Both certificates are generated afresh for every peer connection, so the
/// binding is also fresh per session (the verifier's own certificate is its
/// challenge).
pub fn session_binding(viewer_fingerprint: &str, host_fingerprint: &str) -> [u8; 32] {
    let mut h = Sha256::new();
    h.update(SESSION_BINDING_TAG);
    h.update((viewer_fingerprint.len() as u32).to_be_bytes());
    h.update(viewer_fingerprint.as_bytes());
    h.update((host_fingerprint.len() as u32).to_be_bytes());
    h.update(host_fingerprint.as_bytes());
    h.finalize().into()
}

/// The message a device signs to prove key possession for `role` in the session
/// with channel binding `binding` (see [`session_binding`]).
pub fn access_proof_message(public_key: &[u8], role: ProofRole, binding: &[u8; 32]) -> Vec<u8> {
    let mut m = Vec::with_capacity(AUTH_PROOF_TAG.len() + 2 + public_key.len() + 1 + binding.len());
    m.extend_from_slice(AUTH_PROOF_TAG);
    m.push(PROOF_ALG_ED25519_V3);
    m.push(role as u8);
    m.extend_from_slice(public_key);
    m.push(0); // separator so key/binding can't be shifted into each other
    m.extend_from_slice(binding);
    m
}

/// Derive the stable `device_id` (32 hex chars) from raw public-key bytes.
pub fn device_id_from_public_key(public_key: &[u8]) -> String {
    let mut h = Sha256::new();
    h.update(public_key);
    hex::encode(h.finalize())[..32].to_string()
}

/// Verify an identity proof: `signature` under `public_key` over
/// [`access_proof_message`] for `role` and `binding`, where `proof_alg` is the
/// wire's [`ProofAlg`] value (only `Ed25519V3` is accepted: a v2 proof, which
/// arrives as `Unspecified`, is refused). Returns the proven `device_id`.
pub fn verify_access_proof(
    public_key: &[u8],
    signature: &[u8],
    proof_alg: i32,
    role: ProofRole,
    binding: &[u8; 32],
) -> Result<String, String> {
    if proof_alg != ProofAlg::Ed25519V3 as i32 {
        return Err(format!(
            "unsupported identity proof algorithm {proof_alg} (expected ed25519 v3; a 0.9.x peer \
             must be updated)"
        ));
    }
    let key_bytes: [u8; 32] = public_key
        .try_into()
        .map_err(|_| "public key must be 32 bytes".to_string())?;
    let vk = VerifyingKey::from_bytes(&key_bytes).map_err(|e| format!("bad key: {e}"))?;
    let sig_bytes: [u8; 64] = signature
        .try_into()
        .map_err(|_| "signature must be 64 bytes".to_string())?;
    let sig = Signature::from_bytes(&sig_bytes);
    vk.verify(&access_proof_message(public_key, role, binding), &sig)
        .map_err(|e| format!("signature invalid: {e}"))?;
    Ok(device_id_from_public_key(public_key))
}

/// RFC 8122 SHA-256 fingerprint of a DER certificate, as `"SHA-256 AB:CD:…"`
/// (the form [`session_binding`] takes).
pub fn certificate_fingerprint(der: &[u8]) -> String {
    let digest = Sha256::digest(der);
    let hex: Vec<String> = digest.iter().map(|b| format!("{b:02X}")).collect();
    format!("SHA-256 {}", hex.join(":"))
}

/// The first `a=fingerprint:` attribute of an SDP, normalised to the form of
/// [`certificate_fingerprint`] (`"SHA-256 AB:CD:…"`, upper case). Only for a
/// description whose certificate the caller's own DTLS stack binds to it: one's
/// own local description, or — in a browser, which verifies the peer certificate
/// against the remote description's fingerprint itself — the remote one.
pub fn fingerprint_from_sdp(sdp: &str) -> Option<String> {
    sdp.lines()
        .map(str::trim)
        .find_map(|l| l.strip_prefix("a=fingerprint:"))
        .map(|rest| rest.trim().to_ascii_uppercase())
}

/// What a viewer concluded about the host identity proof in a `HelloAck`,
/// against the device it dialed and the key it has pinned for it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum HostAckVerdict {
    /// The proof verified, the proven device is the dialed one, and the key
    /// matches the pin (`first_use == false`) or there was no pin yet and this
    /// key is to be pinned now (`first_use == true`). `public_key_hex` is the
    /// value to pin.
    Verified {
        device_id: String,
        public_key_hex: String,
        first_use: bool,
    },
    /// Refuse the session (reason for the UI). Never send the password, never
    /// treat it as paired.
    Refused(String),
}

impl HostAckVerdict {
    pub fn is_verified(&self) -> bool {
        matches!(self, Self::Verified { .. })
    }
}

/// The viewer-side acceptance rule for a host's `HelloAck`, as one pure
/// function shared by the browser viewer: the proof must be present and valid
/// under the session `binding` (`None` = no session yet → refused); the proven
/// `device_id` must be `dialed_device_id`; and the key must equal `pinned`
/// (hex) when a pin exists. A valid self-proof is necessary but not sufficient:
/// a MITM relay can present its own key with a valid proof over its own
/// certificate, which the dialed-device and pin checks reject.
pub fn judge_host_ack(
    ack: &HelloAck,
    binding: Option<&[u8; 32]>,
    dialed_device_id: &str,
    pinned: Option<&str>,
) -> HostAckVerdict {
    if ack.host_public_key.is_empty() || ack.host_proof.is_empty() {
        return HostAckVerdict::Refused(
            "the host presented no identity proof (an impersonated or stripped host, or a host \
             that needs an update)"
                .into(),
        );
    }
    let Some(binding) = binding else {
        return HostAckVerdict::Refused("no DTLS session binding".into());
    };
    let device_id = match verify_access_proof(
        &ack.host_public_key,
        &ack.host_proof,
        ack.host_proof_alg,
        ProofRole::Host,
        binding,
    ) {
        Ok(id) => id,
        Err(e) => return HostAckVerdict::Refused(format!("host identity proof invalid: {e}")),
    };
    if device_id != dialed_device_id {
        return HostAckVerdict::Refused(
            "the host's proven identity does not match the device you selected".into(),
        );
    }
    let public_key_hex = hex::encode(&ack.host_public_key);
    match pinned {
        Some(p) if p.eq_ignore_ascii_case(&public_key_hex) => HostAckVerdict::Verified {
            device_id,
            public_key_hex,
            first_use: false,
        },
        Some(_) => HostAckVerdict::Refused(
            "HOST KEY CHANGED: the host's key does not match the one remembered for it \
             (possible machine-in-the-middle)"
                .into(),
        ),
        None => HostAckVerdict::Verified {
            device_id,
            public_key_hex,
            first_use: true,
        },
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate as proto;
    use ed25519_dalek::{Signer, SigningKey};

    const FP_V: &str = "SHA-256 AA:BB:CC";
    const FP_H: &str = "SHA-256 11:22:33";

    fn key() -> SigningKey {
        SigningKey::from_bytes(&[7u8; 32])
    }

    fn signed_ack(sk: &SigningKey, binding: &[u8; 32], role: ProofRole) -> HelloAck {
        let pk = sk.verifying_key().to_bytes();
        let sig = sk
            .sign(&access_proof_message(&pk, role, binding))
            .to_bytes();
        let env = proto::with_host_proof(
            proto::hello_ack_ok("h", 0, VideoCodec::H264),
            pk.to_vec(),
            sig.to_vec(),
        );
        match env.payload.unwrap() {
            proto::pb::envelope::Payload::HelloAck(a) => a,
            _ => unreachable!(),
        }
    }
    use crate::VideoCodec;

    #[test]
    fn fingerprints_are_normalised_and_computed_in_rfc_8122_form() {
        let sdp = "v=0\r\na=group:BUNDLE 0\r\na=fingerprint:sha-256 ab:cd:ef\r\nm=video\r\n";
        assert_eq!(
            fingerprint_from_sdp(sdp).as_deref(),
            Some("SHA-256 AB:CD:EF")
        );
        assert_eq!(fingerprint_from_sdp("v=0\r\n"), None);
        let fp = certificate_fingerprint(b"not really DER");
        assert!(fp.starts_with("SHA-256 "));
        assert_eq!(fp.len(), "SHA-256 ".len() + 95);
        assert_eq!(fp, fp.to_ascii_uppercase());
    }

    /// The browser viewer's acceptance rule (H2), end to end over the pure
    /// function: a proof over this session's binding by the dialed device passes
    /// (first use pins, a matching pin verifies); a changed key, another device,
    /// another session, a missing proof or a v2 proof all refuse.
    #[test]
    fn judge_host_ack_pins_on_first_use_and_refuses_everything_else() {
        let sk = key();
        let pk_hex = hex::encode(sk.verifying_key().to_bytes());
        let dialed = device_id_from_public_key(&sk.verifying_key().to_bytes());
        let binding = session_binding(FP_V, FP_H);
        let ack = signed_ack(&sk, &binding, ProofRole::Host);

        // First use: verified, to be pinned.
        assert_eq!(
            judge_host_ack(&ack, Some(&binding), &dialed, None),
            HostAckVerdict::Verified {
                device_id: dialed.clone(),
                public_key_hex: pk_hex.clone(),
                first_use: true,
            }
        );
        // Pinned (case-insensitively): verified.
        let v = judge_host_ack(&ack, Some(&binding), &dialed, Some(&pk_hex.to_uppercase()));
        assert!(matches!(
            v,
            HostAckVerdict::Verified {
                first_use: false,
                ..
            }
        ));
        // Changed key.
        let v = judge_host_ack(
            &ack,
            Some(&binding),
            &dialed,
            Some("00".repeat(32).as_str()),
        );
        assert!(matches!(v, HostAckVerdict::Refused(r) if r.contains("KEY CHANGED")));
        // Not the dialed device.
        let v = judge_host_ack(&ack, Some(&binding), "ffff", None);
        assert!(matches!(v, HostAckVerdict::Refused(r) if r.contains("does not match the device")));
        // Another session (the host's certificate differs — a relay in front of it).
        let other = session_binding(FP_V, "SHA-256 99:88");
        assert!(!judge_host_ack(&ack, Some(&other), &dialed, None).is_verified());
        // No session.
        assert!(!judge_host_ack(&ack, None, &dialed, None).is_verified());
        // A viewer-role proof presented as the host's.
        let wrong_role = signed_ack(&sk, &binding, ProofRole::Viewer);
        assert!(!judge_host_ack(&wrong_role, Some(&binding), &dialed, None).is_verified());
        // Missing proof.
        let bare = match proto::hello_ack_ok("h", 0, VideoCodec::H264)
            .payload
            .unwrap()
        {
            proto::pb::envelope::Payload::HelloAck(a) => a,
            _ => unreachable!(),
        };
        assert!(matches!(
            judge_host_ack(&bare, Some(&binding), &dialed, None),
            HostAckVerdict::Refused(r) if r.contains("no identity proof")
        ));
        // Unversioned (v2) proof.
        let mut v2 = ack.clone();
        v2.host_proof_alg = ProofAlg::Unspecified as i32;
        assert!(!judge_host_ack(&v2, Some(&binding), &dialed, None).is_verified());
    }
}
