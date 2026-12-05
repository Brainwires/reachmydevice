//! Client orchestration for direct pairing over the stateless relay mailbox
//! (`/pair?code=<channel>`). Runs the SPAKE2 exchange, derives + confirms the
//! shared key, and exchanges identity keys — all end-to-end, the relay only
//! forwarding opaque frames.
//!
//! On success both sides learn each other's authenticated device identity, which
//! the caller pins (TOFU) or turns into the minimal unattended anchor.
//!
//! Protocol v3 (the default) adds an ML-KEM-1024 exchange after SPAKE2, so the
//! pairing key resists a recorded-transcript quantum attack (see
//! [`crate::pairing`]). Each Hello lists the versions its sender speaks and the
//! highest common one runs: a 0.9.x device (v2, ML-KEM-768, no list) pairs as v2,
//! which is post-quantum too. A peer that offers only v1 is refused unless
//! [`PairingPolicy::allow_classical`] is set; a pairing made that way is reported
//! as classical ([`PairedPeer::post_quantum`] false).

use crate::identity::DeviceIdentity;
use crate::pairing;
use futures::{SinkExt, StreamExt};
use serde::{Deserialize, Serialize};
use tokio_tungstenite::tungstenite::Message;

/// The peer learned from a successful pairing.
#[derive(Clone, Debug)]
pub struct PairedPeer {
    pub device_id: String,
    pub public_key: [u8; 32],
    pub name: String,
    /// True for a v2 (SPAKE2 + ML-KEM-768) or v3 (SPAKE2 + ML-KEM-1024) pairing;
    /// false for a classical v1 pairing, which only
    /// [`PairingPolicy::allow_classical`] permits.
    pub post_quantum: bool,
    /// The pairing protocol version that keyed this pairing: 1, 2 or 3.
    pub version: u8,
    /// The ML-KEM parameter set of a post-quantum pairing (`None` for v1).
    pub kem: Option<pairing::Kem>,
}

/// What a pairing accepts from the other device.
#[derive(Clone, Copy, Debug, Default)]
pub struct PairingPolicy {
    /// Pair with a device that offers only the classical v1 protocol (SPAKE2
    /// alone, no post-quantum protection). Off by default: such a device is
    /// refused with [`CLASSICAL_REFUSED`]. The `allow_classical_pairing` setting.
    pub allow_classical: bool,
}

/// The error a pairing gives when the other device speaks only v1.
pub const CLASSICAL_REFUSED: &str = "the other device offers only classical pairing \
(an older ReachMyDevice without post-quantum protection). Update ReachMyDevice on it, \
or turn on \"Allow classical pairing\" to pair anyway";

/// Our pairing messages, carried opaquely by the relay inside `{"payload": …}`.
#[derive(Serialize, Deserialize)]
#[serde(tag = "t")]
enum PairMsg {
    /// SPAKE2 message + our identity (exchanged before key derivation, since the
    /// key is bound to both public keys).
    ///
    /// `v` is the highest pairing protocol version the sender speaks (3 for
    /// SPAKE2 + ML-KEM-1024). A v1 device sends no `v` and ignores ours; a 0.9.x
    /// device sends `v: 2` and reads any `v >= 2` as "speaks v2".
    ///
    /// `vs` lists every version the sender speaks (from 0.10: `[3, 2]`). A 0.9.x
    /// device sends none and ignores ours. When both Hellos carry one, both lists
    /// are bound into the transcript, so a relay that edits them fails the
    /// confirmation.
    Hello {
        m: String,      // hex SPAKE2 message
        pubkey: String, // hex ed25519 public key
        name: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        v: Option<u8>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        vs: Option<Vec<u8>>,
    },
    /// v2/v3, initiator → responder: a fresh ML-KEM encapsulation key (768 or
    /// 1024) and its HMAC-SHA256 under a key derived from the SPAKE2 output.
    Ek { ek: String, mac: String },
    /// v2/v3, responder → initiator: the ML-KEM ciphertext.
    Ct { ct: String },
    /// Key-confirmation tag (detects a mistyped code before trusting the key).
    Confirm { tag: String },
}

/// Pair with a peer over `relay_ws_base` (e.g. `ws://host:port`) using `code`,
/// with the default policy: post-quantum (v2 or v3) required.
pub async fn pair_pake(
    relay_ws_base: &str,
    code: &str,
    identity: &DeviceIdentity,
    device_name: &str,
) -> anyhow::Result<PairedPeer> {
    pair_pake_with(
        relay_ws_base,
        code,
        identity,
        device_name,
        PairingPolicy::default(),
    )
    .await
}

/// [`pair_pake`] with an explicit [`PairingPolicy`].
pub async fn pair_pake_with(
    relay_ws_base: &str,
    code: &str,
    identity: &DeviceIdentity,
    device_name: &str,
    policy: PairingPolicy,
) -> anyhow::Result<PairedPeer> {
    let (channel, secret) = pairing::split_code(code)?;
    let url = format!(
        "{}/pair?code={}",
        relay_ws_base.trim_end_matches('/'),
        channel
    );
    let (ws, _) = tokio_tungstenite::connect_async_tls_with_config(
        &url,
        None,
        false,
        Some(crate::tls::ws_connector()),
    )
    .await?;
    let (mut sink, mut stream) = ws.split();

    // Send one of our PairMsgs, relay-wrapped.
    async fn send<S>(sink: &mut S, msg: &PairMsg) -> anyhow::Result<()>
    where
        S: SinkExt<Message> + Unpin,
        S::Error: std::error::Error + Send + Sync + 'static,
    {
        let wrapped = serde_json::json!({ "payload": msg }).to_string();
        sink.send(Message::Text(wrapped.into())).await?;
        Ok(())
    }

    // Wait until the relay signals the other party has joined the room. The relay
    // is a blind mailbox that only forwards frames between members *currently*
    // present, so sending our first message before the peer has joined drops it —
    // and both sides then deadlock waiting for a frame that never arrives. The
    // relay emits `{"peer":"joined"}` to both parties once the room holds two
    // members; gating our first send on that makes the exchange race-free.
    async fn wait_for_peer<S>(stream: &mut S) -> anyhow::Result<()>
    where
        S: StreamExt<Item = Result<Message, tokio_tungstenite::tungstenite::Error>> + Unpin,
    {
        while let Some(msg) = stream.next().await {
            let Message::Text(text) = msg? else { continue };
            let v: serde_json::Value = serde_json::from_str(&text)?;
            match v.get("peer").and_then(|p| p.as_str()) {
                Some("joined") => return Ok(()),
                Some("left") => anyhow::bail!("peer left before pairing started"),
                _ => {}
            }
            if v.get("error").is_some() {
                anyhow::bail!("relay: {text}");
            }
            // Nothing else is expected before the join signal (the peer gates its
            // first send the same way), so ignore any stray frame and keep waiting.
        }
        anyhow::bail!("pairing socket closed before a peer joined");
    }

    // Receive the next PairMsg, skipping relay control frames (`{"peer":…}`).
    async fn recv<S>(stream: &mut S) -> anyhow::Result<PairMsg>
    where
        S: StreamExt<Item = Result<Message, tokio_tungstenite::tungstenite::Error>> + Unpin,
    {
        while let Some(msg) = stream.next().await {
            let Message::Text(text) = msg? else { continue };
            let v: serde_json::Value = serde_json::from_str(&text)?;
            if let Some(payload) = v.get("payload") {
                return Ok(serde_json::from_value(payload.clone())?);
            }
            // else: {"peer":"joined"|"left"} / {"error":…}. A peer that leaves
            // mid-exchange has given up (in v2 the responder leaves when the
            // encapsulation key's MAC fails, i.e. the codes did not match), so
            // stop waiting instead of hanging on a frame that will not come.
            if v.get("error").is_some() {
                anyhow::bail!("relay: {text}");
            }
            if v.get("peer").and_then(|p| p.as_str()) == Some("left") {
                anyhow::bail!(
                    "the other device left before pairing finished (codes did not match?)"
                );
            }
        }
        anyhow::bail!("pairing socket closed before peer responded");
    }

    // 0. Wait for the peer to be present before sending, so the relay actually
    //    forwards our first frame instead of dropping it into an empty room.
    wait_for_peer(&mut stream).await?;

    // 1. Start SPAKE2 and announce ourselves (msg + identity + versions).
    let (exchange, pake_msg) = pairing::pake_start(&secret);
    let our_pubkey = identity.public_key_bytes();
    let our_versions = pairing::SUPPORTED_VERSIONS;
    send(
        &mut sink,
        &PairMsg::Hello {
            m: hex::encode(&pake_msg),
            pubkey: hex::encode(our_pubkey),
            name: device_name.to_string(),
            v: Some(pairing::PAIRING_VERSION),
            vs: Some(our_versions.to_vec()),
        },
    )
    .await?;

    // 2. Receive the peer's Hello.
    let (peer_msg, peer_pubkey, peer_name, peer_v, peer_vs) = loop {
        match recv(&mut stream).await? {
            PairMsg::Hello {
                m,
                pubkey,
                name,
                v,
                vs,
            } => {
                let pk: [u8; 32] = hex::decode(&pubkey)?
                    .try_into()
                    .map_err(|_| anyhow::anyhow!("peer public key must be 32 bytes"))?;
                break (hex::decode(&m)?, pk, name, v, vs);
            }
            _ => continue,
        }
    };
    anyhow::ensure!(
        peer_pubkey != our_pubkey,
        "the other device presented our own identity key"
    );
    if let Some(vs) = &peer_vs {
        anyhow::ensure!(
            !vs.is_empty() && vs.len() <= MAX_VERSIONS,
            "the other device sent a malformed version list"
        );
    }

    // 3. Negotiate: the highest version in both lists. A device without a list is
    //    0.9.x (`v: 2`, speaks v2 only) or older (no `v`, v1 only).
    let version = negotiate_version(peer_v, peer_vs.as_deref())?;

    // 4. Derive the shared key (bound to both identities): v3 or v2 when the peer
    //    speaks it, v1 only when the policy allows a classical pairing.
    let (our_role, peer_role) = pairing::role_labels(&our_pubkey, &peer_pubkey);
    let kem = pairing::Kem::for_version(version);
    let key = if let Some(kem) = kem {
        let spake_key = pairing::pake_finish_raw(exchange, &peer_msg)?;
        let mac_key = pairing::ek_mac_key(kem, &spake_key, &our_pubkey, &peer_pubkey);
        let we_initiate = our_pubkey < peer_pubkey;
        let (ek, ct, kem_secret) = if we_initiate {
            // Initiator: offer a fresh ML-KEM key, MAC'd under the SPAKE2 output.
            let offer = pairing::KemOffer::generate(kem)?;
            let ek = offer.encapsulation_key().to_vec();
            let mac = pairing::ek_mac(&mac_key, &ek);
            send(
                &mut sink,
                &PairMsg::Ek {
                    ek: hex::encode(&ek),
                    mac: hex::encode(mac),
                },
            )
            .await?;
            let ct = loop {
                match recv(&mut stream).await? {
                    PairMsg::Ct { ct } => break hex::decode(&ct)?,
                    _ => continue,
                }
            };
            let secret = offer.decapsulate(&ct)?;
            (ek, ct, secret)
        } else {
            // Responder: the key must carry the MAC of the SPAKE2 holder, pass the
            // FIPS 203 section 7.2 check, and then we encapsulate to it.
            let (ek, mac) = loop {
                match recv(&mut stream).await? {
                    PairMsg::Ek { ek, mac } => break (hex::decode(&ek)?, hex::decode(&mac)?),
                    _ => continue,
                }
            };
            anyhow::ensure!(
                pairing::ek_mac_verify(&mac_key, &ek, &mac),
                "pairing confirmation failed — codes did not match (or a MITM attempt)"
            );
            let (ct, secret) = pairing::kem_encapsulate(kem, &ek)?;
            send(
                &mut sink,
                &PairMsg::Ct {
                    ct: hex::encode(&ct),
                },
            )
            .await?;
            (ek, ct, secret)
        };
        let (i_pub, r_pub, i_name, r_name, i_msg, r_msg) = if we_initiate {
            (
                &our_pubkey,
                &peer_pubkey,
                device_name,
                peer_name.as_str(),
                &pake_msg[..],
                &peer_msg[..],
            )
        } else {
            (
                &peer_pubkey,
                &our_pubkey,
                peer_name.as_str(),
                device_name,
                &peer_msg[..],
                &pake_msg[..],
            )
        };
        // The version lists, in role order, as we sent and received them. Bound
        // only when the peer sent one: a 0.9.x device computes the v2 transcript
        // without them.
        let offered_versions = peer_vs.as_deref().map(|theirs| {
            if we_initiate {
                (our_versions, theirs)
            } else {
                (theirs, our_versions)
            }
        });
        let th = pairing::transcript_hash(&pairing::Transcript {
            version,
            offered_versions,
            initiator_pubkey: i_pub,
            responder_pubkey: r_pub,
            initiator_name: i_name,
            responder_name: r_name,
            initiator_spake_msg: i_msg,
            responder_spake_msg: r_msg,
            ek: &ek,
            ct: &ct,
        });
        pairing::derive_key_pq(kem, &spake_key, &kem_secret, &our_pubkey, &peer_pubkey, &th)
    } else {
        if !policy.allow_classical {
            anyhow::bail!(CLASSICAL_REFUSED);
        }
        tracing::warn!(
            peer = %crate::identity::device_id_from_public_key(&peer_pubkey),
            "pairing with a v1 device: classical (not post-quantum), allowed by allow_classical_pairing"
        );
        pairing::pake_finish(exchange, &peer_msg, &our_pubkey, &peer_pubkey)?
    };

    // 5. Exchange **directional** confirmation tags. We send the tag for our role
    //    and require the peer's tag for *their* role — so an attacker who doesn't
    //    hold the key cannot pass by reflecting the tag we sent. In v2 and v3 the
    //    key, and so the tags, cover the encapsulation key, the ciphertext, both
    //    secrets and (when both sent one) both version lists.
    let our_tag = pairing::confirmation(&key, our_role);
    let expected_peer_tag = pairing::confirmation(&key, peer_role);
    send(
        &mut sink,
        &PairMsg::Confirm {
            tag: hex::encode(our_tag),
        },
    )
    .await?;
    let peer_tag = loop {
        match recv(&mut stream).await? {
            PairMsg::Confirm { tag } => break hex::decode(&tag)?,
            _ => continue,
        }
    };
    anyhow::ensure!(
        pairing::tags_equal(&peer_tag, &expected_peer_tag),
        "pairing confirmation failed — codes did not match (or a MITM attempt)"
    );

    Ok(PairedPeer {
        device_id: crate::identity::device_id_from_public_key(&peer_pubkey),
        public_key: peer_pubkey,
        name: peer_name,
        post_quantum: kem.is_some(),
        version,
        kem,
    })
}

/// The longest version list accepted from a peer.
const MAX_VERSIONS: usize = 16;

/// The version to run with a peer that sent `v` and, from 0.10, the list `vs`.
///
/// With a list: the highest version in both lists, or v1 if the list offers only
/// that. Without one the peer is 0.9.x (`v >= 2`: v2 only) or older (v1 only).
/// v1 is returned only when nothing post-quantum is common; the caller applies
/// [`PairingPolicy::allow_classical`].
fn negotiate_version(v: Option<u8>, vs: Option<&[u8]>) -> anyhow::Result<u8> {
    let legacy;
    let theirs = match vs {
        Some(vs) => vs,
        None => {
            legacy = [if v.unwrap_or(1) >= 2 { 2 } else { 1 }];
            &legacy[..]
        }
    };
    if let Some(version) = pairing::negotiate(pairing::SUPPORTED_VERSIONS, theirs) {
        return Ok(version);
    }
    anyhow::ensure!(
        theirs.contains(&1),
        "the other device speaks no pairing protocol version this one does ({theirs:?})"
    );
    Ok(1)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn version_negotiation() {
        // Two 0.10 devices: v3.
        assert_eq!(negotiate_version(Some(3), Some(&[3, 2])).unwrap(), 3);
        // A 0.9.x device: `v: 2`, no list → v2.
        assert_eq!(negotiate_version(Some(2), None).unwrap(), 2);
        // A list wins over `v`.
        assert_eq!(negotiate_version(Some(3), Some(&[2])).unwrap(), 2);
        // A device before 0.9 (no `v`, no list) → v1, left to the policy.
        assert_eq!(negotiate_version(None, None).unwrap(), 1);
        assert_eq!(negotiate_version(Some(1), Some(&[1])).unwrap(), 1);
        // Nothing in common.
        assert!(negotiate_version(Some(9), Some(&[9])).is_err());
    }

    #[test]
    fn hello_serializes_the_version_list_and_reads_a_0_9_hello() {
        let hello = PairMsg::Hello {
            m: "00".into(),
            pubkey: "11".into(),
            name: "a".into(),
            v: Some(3),
            vs: Some(vec![3, 2]),
        };
        let json = serde_json::to_value(&hello).unwrap();
        assert_eq!(json["v"], 3);
        assert_eq!(json["vs"], serde_json::json!([3, 2]));
        // A 0.9.x Hello has `v: 2` and no `vs`.
        let old: PairMsg = serde_json::from_value(
            serde_json::json!({"t": "Hello", "m": "00", "pubkey": "11", "name": "b", "v": 2}),
        )
        .unwrap();
        let PairMsg::Hello { v, vs, .. } = old else {
            panic!("not a Hello")
        };
        assert_eq!((v, vs), (Some(2), None));
    }
}
