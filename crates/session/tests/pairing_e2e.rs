//! End-to-end direct-pairing test: start the real rendezvous, then pair two
//! fresh device identities over the stateless `/pair` mailbox using a shared
//! code — SPAKE2, key confirmation, and identity exchange, all through the relay
//! (which only forwards opaque frames). Proves pairing.rs + the mailbox + the
//! pairing client work together with no accounts.
//!
//! Pairing is post-quantum by default: protocol v3 (SPAKE2 + ML-KEM-1024) between
//! two current devices, v2 (SPAKE2 + ML-KEM-768) with a 0.9.x device (emulated
//! below). A v1 device (emulated with the classical primitives) is refused unless
//! the policy allows a classical pairing, which is then reported as such. A relay
//! that edits the version lists to force v2 fails the confirmation (emulated with
//! a tampering mailbox).

use rmd_rendezvous::{Config, init_state, serve};
use rmd_session::DeviceIdentity;
use rmd_session::pairing;
use rmd_session::pairing::{Kem, generate_pairing_code};
use rmd_session::pairing_client::{CLASSICAL_REFUSED, PairingPolicy, pair_pake, pair_pake_with};
use std::time::Duration;

#[test]
fn two_devices_pair_over_the_stateless_relay() {
    // --- start the real server in-process on an ephemeral port ---
    let db_path = std::env::temp_dir().join(format!("or-pair-e2e-{}.db", std::process::id()));
    let _ = std::fs::remove_file(&db_path);
    let db_url = format!("sqlite:{}?mode=rwc", db_path.display());

    let (addr_tx, addr_rx) = std::sync::mpsc::channel();
    std::thread::spawn(move || {
        let rt = tokio::runtime::Runtime::new().unwrap();
        rt.block_on(async move {
            let cfg = Config {
                bind_addr: "127.0.0.1:0".parse().unwrap(),
                database_url: db_url,
                allow_open_registration: false, // pairing needs no account
                admin_token: None,
                bootstrap_token: None,
                trusted_proxy_header: None,
                token_ttl_secs: None,
                turn: None,
            };
            let state = init_state(cfg).await.unwrap();
            let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
            addr_tx.send(listener.local_addr().unwrap()).unwrap();
            serve(state, listener).await.unwrap();
        });
    });
    let addr = addr_rx.recv_timeout(Duration::from_secs(5)).unwrap();
    let ws_base = format!("ws://{addr}");

    // --- pair two devices with a shared code ---
    let code = generate_pairing_code().unwrap();
    let id_a = DeviceIdentity::generate().unwrap();
    let id_b = DeviceIdentity::generate().unwrap();

    let rt = tokio::runtime::Runtime::new().unwrap();
    let (ra, rb) = rt.block_on(async {
        let a = pair_pake(&ws_base, &code, &id_a, "device-a");
        let b = pair_pake(&ws_base, &code, &id_b, "device-b");
        tokio::join!(a, b)
    });

    let a_view = ra.expect("device A pairing failed");
    let b_view = rb.expect("device B pairing failed");

    // Each learned the *other's* authenticated identity.
    assert_eq!(a_view.device_id, id_b.device_id());
    assert_eq!(a_view.public_key, id_b.public_key_bytes());
    assert_eq!(a_view.name, "device-b");
    assert_eq!(b_view.device_id, id_a.device_id());
    assert_eq!(b_view.public_key, id_a.public_key_bytes());
    assert_eq!(b_view.name, "device-a");
    // Both ran protocol v3: the pairing key is post-quantum (SPAKE2 + ML-KEM-1024).
    assert!(a_view.post_quantum && b_view.post_quantum);
    assert_eq!((a_view.version, b_view.version), (3, 3));
    assert_eq!(a_view.kem, Some(Kem::MlKem1024));
    assert_eq!(b_view.kem, Some(Kem::MlKem1024));

    let _ = std::fs::remove_file(&db_path);
}

/// Regression test for the first-frame drop race: one device connects and would
/// (in the buggy client) fire its `Hello` into an empty room before the peer
/// joins, deadlocking both sides. Here device B joins ~250ms after A, so A is
/// definitely alone when it starts. The whole exchange is bounded by a timeout —
/// if the race regresses this FAILS quickly instead of hanging to the CI limit.
#[test]
fn staggered_join_still_pairs() {
    let db_path = std::env::temp_dir().join(format!("or-pair-stagger-{}.db", std::process::id()));
    let _ = std::fs::remove_file(&db_path);
    let db_url = format!("sqlite:{}?mode=rwc", db_path.display());
    let (addr_tx, addr_rx) = std::sync::mpsc::channel();
    std::thread::spawn(move || {
        let rt = tokio::runtime::Runtime::new().unwrap();
        rt.block_on(async move {
            let cfg = Config {
                bind_addr: "127.0.0.1:0".parse().unwrap(),
                database_url: db_url,
                allow_open_registration: false,
                admin_token: None,
                bootstrap_token: None,
                trusted_proxy_header: None,
                token_ttl_secs: None,
                turn: None,
            };
            let state = init_state(cfg).await.unwrap();
            let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
            addr_tx.send(listener.local_addr().unwrap()).unwrap();
            serve(state, listener).await.unwrap();
        });
    });
    let addr = addr_rx.recv_timeout(Duration::from_secs(5)).unwrap();
    let ws_base = format!("ws://{addr}");

    let code = generate_pairing_code().unwrap();
    let id_a = DeviceIdentity::generate().unwrap();
    let id_b = DeviceIdentity::generate().unwrap();

    let rt = tokio::runtime::Runtime::new().unwrap();
    let (ra, rb) = rt.block_on(async {
        tokio::time::timeout(Duration::from_secs(15), async {
            let a = pair_pake(&ws_base, &code, &id_a, "device-a");
            let b = async {
                // A is alone in the room while it decides whether to send.
                tokio::time::sleep(Duration::from_millis(250)).await;
                pair_pake(&ws_base, &code, &id_b, "device-b").await
            };
            tokio::join!(a, b)
        })
        .await
        .expect("pairing timed out — the first-frame drop race has regressed")
    });

    assert_eq!(ra.expect("A pairing failed").device_id, id_b.device_id());
    assert_eq!(rb.expect("B pairing failed").device_id, id_a.device_id());
    let _ = std::fs::remove_file(&db_path);
}

#[test]
fn mismatched_code_fails_to_pair() {
    let db_path = std::env::temp_dir().join(format!("or-pair-bad-{}.db", std::process::id()));
    let _ = std::fs::remove_file(&db_path);
    let db_url = format!("sqlite:{}?mode=rwc", db_path.display());
    let (addr_tx, addr_rx) = std::sync::mpsc::channel();
    std::thread::spawn(move || {
        let rt = tokio::runtime::Runtime::new().unwrap();
        rt.block_on(async move {
            let cfg = Config {
                bind_addr: "127.0.0.1:0".parse().unwrap(),
                database_url: db_url,
                allow_open_registration: false,
                admin_token: None,
                bootstrap_token: None,
                trusted_proxy_header: None,
                token_ttl_secs: None,
                turn: None,
            };
            let state = init_state(cfg).await.unwrap();
            let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
            addr_tx.send(listener.local_addr().unwrap()).unwrap();
            serve(state, listener).await.unwrap();
        });
    });
    let addr = addr_rx.recv_timeout(Duration::from_secs(5)).unwrap();
    let ws_base = format!("ws://{addr}");

    // Same channel (so they meet), different secret (wrong PAKE password).
    let id_a = DeviceIdentity::generate().unwrap();
    let id_b = DeviceIdentity::generate().unwrap();
    let rt = tokio::runtime::Runtime::new().unwrap();
    let (ra, rb) = rt.block_on(async {
        let a = pair_pake(&ws_base, "77-rightsecret", &id_a, "a");
        let b = pair_pake(&ws_base, "77-wrongsecret", &id_b, "b");
        tokio::join!(a, b)
    });
    // At least one side must reject (confirmation mismatch).
    assert!(ra.is_err() || rb.is_err(), "mismatched code must not pair");
    let _ = std::fs::remove_file(&db_path);
}

/// Start the real rendezvous in-process; returns its `ws://` base and DB path.
fn start_relay(tag: &str) -> (String, std::path::PathBuf) {
    let db_path = std::env::temp_dir().join(format!("or-pair-{tag}-{}.db", std::process::id()));
    let _ = std::fs::remove_file(&db_path);
    let db_url = format!("sqlite:{}?mode=rwc", db_path.display());
    let (addr_tx, addr_rx) = std::sync::mpsc::channel();
    std::thread::spawn(move || {
        let rt = tokio::runtime::Runtime::new().unwrap();
        rt.block_on(async move {
            let cfg = Config {
                bind_addr: "127.0.0.1:0".parse().unwrap(),
                database_url: db_url,
                allow_open_registration: false,
                admin_token: None,
                bootstrap_token: None,
                trusted_proxy_header: None,
                token_ttl_secs: None,
                turn: None,
            };
            let state = init_state(cfg).await.unwrap();
            let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
            addr_tx.send(listener.local_addr().unwrap()).unwrap();
            serve(state, listener).await.unwrap();
        });
    });
    let addr = addr_rx.recv_timeout(Duration::from_secs(5)).unwrap();
    (format!("ws://{addr}"), db_path)
}

/// A device running the previous release: protocol v1 (SPAKE2 alone, no `v` in
/// its Hello, no ML-KEM step), written with the classical primitives the old
/// client used. Returns the peer's public key once the confirmation matched.
async fn pair_as_v1_device(
    ws_base: &str,
    code: &str,
    identity: &DeviceIdentity,
    name: &str,
) -> anyhow::Result<[u8; 32]> {
    use futures::{SinkExt, StreamExt};
    use tokio_tungstenite::tungstenite::Message;

    let (channel, secret) = pairing::split_code(code)?;
    let (ws, _) =
        tokio_tungstenite::connect_async(format!("{ws_base}/pair?code={channel}")).await?;
    let (mut sink, mut stream) = ws.split();
    let mut next = async || -> anyhow::Result<serde_json::Value> {
        loop {
            let Some(msg) = stream.next().await else {
                anyhow::bail!("socket closed");
            };
            let Message::Text(text) = msg? else { continue };
            return Ok(serde_json::from_str(&text)?);
        }
    };
    // Wait for the peer, as the v1 client did.
    loop {
        if next().await?.get("peer").and_then(|p| p.as_str()) == Some("joined") {
            break;
        }
    }
    let (exchange, msg) = pairing::pake_start(&secret);
    let our_pubkey = identity.public_key_bytes();
    let hello = serde_json::json!({ "payload": {
        "t": "Hello", "m": hex::encode(msg), "pubkey": hex::encode(our_pubkey), "name": name,
    }});
    sink.send(Message::Text(hello.to_string().into())).await?;
    let (peer_msg, peer_pubkey) = loop {
        let v = next().await?;
        let Some(p) = v.get("payload") else { continue };
        if p["t"] == "Hello" {
            let pk: [u8; 32] = hex::decode(p["pubkey"].as_str().unwrap())?
                .try_into()
                .unwrap();
            break (hex::decode(p["m"].as_str().unwrap())?, pk);
        }
    };
    let key = pairing::pake_finish(exchange, &peer_msg, &our_pubkey, &peer_pubkey)?;
    let (our_role, peer_role) = pairing::role_labels(&our_pubkey, &peer_pubkey);
    let confirm = serde_json::json!({ "payload": {
        "t": "Confirm", "tag": hex::encode(pairing::confirmation(&key, our_role)),
    }});
    sink.send(Message::Text(confirm.to_string().into())).await?;
    loop {
        let v = next().await?;
        let Some(p) = v.get("payload") else { continue };
        if p["t"] == "Confirm" {
            let tag = hex::decode(p["tag"].as_str().unwrap())?;
            anyhow::ensure!(
                pairing::tags_equal(&tag, &pairing::confirmation(&key, peer_role)),
                "v1 confirmation mismatch"
            );
            return Ok(peer_pubkey);
        }
    }
}

#[test]
fn v1_peer_is_refused_by_default() {
    let (ws_base, db_path) = start_relay("v1-refused");
    let code = generate_pairing_code().unwrap();
    let id_new = DeviceIdentity::generate().unwrap();
    let id_old = DeviceIdentity::generate().unwrap();

    let rt = tokio::runtime::Runtime::new().unwrap();
    let (ours, theirs) = rt.block_on(async {
        let ours = pair_pake(&ws_base, &code, &id_new, "new");
        // The old device waits for a confirmation that never comes; bound it.
        let theirs = tokio::time::timeout(
            Duration::from_secs(5),
            pair_as_v1_device(&ws_base, &code, &id_old, "old"),
        );
        tokio::join!(ours, theirs)
    });
    let err = ours.expect_err("a v1-only peer must be refused by default");
    assert_eq!(err.to_string(), CLASSICAL_REFUSED);
    assert!(err.to_string().contains("post-quantum"));
    assert!(
        !matches!(theirs, Ok(Ok(_))),
        "the old device must not complete a pairing either"
    );
    let _ = std::fs::remove_file(&db_path);
}

#[test]
fn v1_peer_is_accepted_and_marked_classical_with_the_setting() {
    let (ws_base, db_path) = start_relay("v1-allowed");
    let code = generate_pairing_code().unwrap();
    let id_new = DeviceIdentity::generate().unwrap();
    let id_old = DeviceIdentity::generate().unwrap();

    let rt = tokio::runtime::Runtime::new().unwrap();
    let (ours, theirs) = rt.block_on(async {
        tokio::time::timeout(Duration::from_secs(15), async {
            let ours = pair_pake_with(
                &ws_base,
                &code,
                &id_new,
                "new",
                PairingPolicy {
                    allow_classical: true,
                },
            );
            let theirs = pair_as_v1_device(&ws_base, &code, &id_old, "old");
            tokio::join!(ours, theirs)
        })
        .await
        .expect("classical pairing timed out")
    });
    let peer = ours.expect("allowed classical pairing failed");
    assert_eq!(peer.device_id, id_old.device_id());
    assert!(
        !peer.post_quantum,
        "a v1 pairing must be reported as classical"
    );
    assert_eq!(theirs.unwrap(), id_new.public_key_bytes());

    // The pin records it (what the viewer does with the result).
    let kp = std::env::temp_dir().join(format!("or-pair-kp-{}", std::process::id()));
    let _ = std::fs::remove_file(&kp);
    rmd_session::identity::known_peers::trust_paired(
        &kp,
        &peer.device_id,
        &hex::encode(peer.public_key),
        peer.post_quantum,
        peer.kem.map(Kem::name),
    )
    .unwrap();
    assert!(rmd_session::identity::known_peers::is_classical(
        &kp,
        &peer.device_id
    ));
    let _ = std::fs::remove_file(&kp);
    let _ = std::fs::remove_file(&db_path);
}

/// A device running 0.9.x: protocol v2 (SPAKE2 + ML-KEM-768), Hello `v: 2` and no
/// version list, the v2 transcript without lists. Returns the peer's public key
/// once the confirmation matched.
async fn pair_as_v2_device(
    ws_base: &str,
    code: &str,
    identity: &DeviceIdentity,
    name: &str,
) -> anyhow::Result<[u8; 32]> {
    use futures::{SinkExt, StreamExt};
    use tokio_tungstenite::tungstenite::Message;

    let (channel, secret) = pairing::split_code(code)?;
    let (ws, _) =
        tokio_tungstenite::connect_async(format!("{ws_base}/pair?code={channel}")).await?;
    let (mut sink, mut stream) = ws.split();
    let mut next_payload = async || -> anyhow::Result<serde_json::Value> {
        loop {
            let Some(msg) = stream.next().await else {
                anyhow::bail!("socket closed");
            };
            let Message::Text(text) = msg? else { continue };
            let v: serde_json::Value = serde_json::from_str(&text)?;
            if v.get("peer").and_then(|p| p.as_str()) == Some("joined") {
                return Ok(serde_json::json!({"t": "joined"}));
            }
            if let Some(p) = v.get("payload") {
                return Ok(p.clone());
            }
        }
    };
    let wrap = |p: serde_json::Value| {
        Message::Text(serde_json::json!({ "payload": p }).to_string().into())
    };
    while next_payload().await?["t"] != "joined" {}

    let (exchange, msg) = pairing::pake_start(&secret);
    let our_pubkey = identity.public_key_bytes();
    sink.send(wrap(serde_json::json!({
        "t": "Hello", "m": hex::encode(&msg), "pubkey": hex::encode(our_pubkey),
        "name": name, "v": 2,
    })))
    .await?;
    let (peer_msg, peer_pubkey, peer_name) = loop {
        let p = next_payload().await?;
        if p["t"] == "Hello" {
            let pk: [u8; 32] = hex::decode(p["pubkey"].as_str().unwrap())?
                .try_into()
                .unwrap();
            let v = p["v"].as_u64().unwrap_or(1);
            anyhow::ensure!(v >= 2, "the 0.9.x client refuses v1 by default");
            break (
                hex::decode(p["m"].as_str().unwrap())?,
                pk,
                p["name"].as_str().unwrap().to_string(),
            );
        }
    };
    let kem = Kem::MlKem768;
    let spake = pairing::pake_finish_raw(exchange, &peer_msg)?;
    let mac_key = pairing::ek_mac_key(kem, &spake, &our_pubkey, &peer_pubkey);
    let we_initiate = our_pubkey < peer_pubkey;
    let (ek, ct, ss) = if we_initiate {
        let offer = pairing::KemOffer::generate(kem)?;
        let ek = offer.encapsulation_key().to_vec();
        let mac = pairing::ek_mac(&mac_key, &ek);
        sink.send(wrap(serde_json::json!({
            "t": "Ek", "ek": hex::encode(&ek), "mac": hex::encode(mac),
        })))
        .await?;
        let ct = loop {
            let p = next_payload().await?;
            if p["t"] == "Ct" {
                break hex::decode(p["ct"].as_str().unwrap())?;
            }
        };
        let ss = offer.decapsulate(&ct)?;
        (ek, ct, ss)
    } else {
        let (ek, mac) = loop {
            let p = next_payload().await?;
            if p["t"] == "Ek" {
                break (
                    hex::decode(p["ek"].as_str().unwrap())?,
                    hex::decode(p["mac"].as_str().unwrap())?,
                );
            }
        };
        anyhow::ensure!(pairing::ek_mac_verify(&mac_key, &ek, &mac), "v2 ek MAC");
        let (ct, ss) = pairing::kem_encapsulate(kem, &ek)?;
        sink.send(wrap(
            serde_json::json!({ "t": "Ct", "ct": hex::encode(&ct) }),
        ))
        .await?;
        (ek, ct, ss)
    };
    let (ip, rp, iname, rname, im, rm) = if we_initiate {
        (
            &our_pubkey,
            &peer_pubkey,
            name,
            peer_name.as_str(),
            &msg[..],
            &peer_msg[..],
        )
    } else {
        (
            &peer_pubkey,
            &our_pubkey,
            peer_name.as_str(),
            name,
            &peer_msg[..],
            &msg[..],
        )
    };
    // 0.9.x's transcript: no version lists.
    let th = pairing::transcript_hash(&pairing::Transcript {
        version: 2,
        offered_versions: None,
        initiator_pubkey: ip,
        responder_pubkey: rp,
        initiator_name: iname,
        responder_name: rname,
        initiator_spake_msg: im,
        responder_spake_msg: rm,
        ek: &ek,
        ct: &ct,
    });
    let key = pairing::derive_key_pq(kem, &spake, &ss, &our_pubkey, &peer_pubkey, &th);
    let (our_role, peer_role) = pairing::role_labels(&our_pubkey, &peer_pubkey);
    sink.send(wrap(serde_json::json!({
        "t": "Confirm", "tag": hex::encode(pairing::confirmation(&key, our_role)),
    })))
    .await?;
    loop {
        let p = next_payload().await?;
        if p["t"] == "Confirm" {
            let tag = hex::decode(p["tag"].as_str().unwrap())?;
            anyhow::ensure!(
                pairing::tags_equal(&tag, &pairing::confirmation(&key, peer_role)),
                "v2 confirmation mismatch"
            );
            return Ok(peer_pubkey);
        }
    }
}

#[test]
fn v3_pairs_with_a_0_9_device_as_v2() {
    let (ws_base, db_path) = start_relay("v3-v2");
    let code = generate_pairing_code().unwrap();
    let id_new = DeviceIdentity::generate().unwrap();
    let id_old = DeviceIdentity::generate().unwrap();

    let rt = tokio::runtime::Runtime::new().unwrap();
    let (ours, theirs) = rt.block_on(async {
        tokio::time::timeout(Duration::from_secs(15), async {
            let ours = pair_pake(&ws_base, &code, &id_new, "new");
            let theirs = pair_as_v2_device(&ws_base, &code, &id_old, "old");
            tokio::join!(ours, theirs)
        })
        .await
        .expect("v3 <-> v2 pairing timed out")
    });
    // v2 is post-quantum (ML-KEM-768) and not refused: no setting needed.
    let peer = ours.expect("a 0.9.x peer must pair as v2");
    assert_eq!(peer.device_id, id_old.device_id());
    assert!(peer.post_quantum);
    assert_eq!(peer.version, 2);
    assert_eq!(peer.kem, Some(Kem::MlKem768));
    assert_eq!(
        theirs.expect("the 0.9.x side failed"),
        id_new.public_key_bytes()
    );
    let _ = std::fs::remove_file(&db_path);
}

/// What a tampering relay does to each Hello it forwards.
type HelloTamper = fn(&mut serde_json::Value);

/// A malicious pairing mailbox: accepts two WebSocket clients on any path, tells
/// both the peer joined, and forwards frames between them, passing each `Hello`
/// payload through `tamper`. Returns its `ws://` base.
fn start_tampering_relay(tamper: HelloTamper) -> String {
    use futures::{SinkExt, StreamExt};
    use tokio_tungstenite::tungstenite::Message;

    let (addr_tx, addr_rx) = std::sync::mpsc::channel();
    std::thread::spawn(move || {
        let rt = tokio::runtime::Runtime::new().unwrap();
        rt.block_on(async move {
            let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
            addr_tx.send(listener.local_addr().unwrap()).unwrap();
            let (a, _) = listener.accept().await.unwrap();
            let a = tokio_tungstenite::accept_async(a).await.unwrap();
            let (b, _) = listener.accept().await.unwrap();
            let b = tokio_tungstenite::accept_async(b).await.unwrap();
            let (mut a_tx, mut a_rx) = a.split();
            let (mut b_tx, mut b_rx) = b.split();
            let joined = || Message::Text(r#"{"peer":"joined"}"#.into());
            a_tx.send(joined()).await.unwrap();
            b_tx.send(joined()).await.unwrap();
            let edit = move |text: &str| -> String {
                let mut v: serde_json::Value = serde_json::from_str(text).unwrap();
                if v["payload"]["t"] == "Hello" {
                    tamper(&mut v["payload"]);
                }
                v.to_string()
            };
            let a_to_b = async {
                while let Some(Ok(Message::Text(t))) = a_rx.next().await {
                    if b_tx.send(Message::Text(edit(&t).into())).await.is_err() {
                        break;
                    }
                }
                let _ = b_tx.close().await;
            };
            let b_to_a = async {
                while let Some(Ok(Message::Text(t))) = b_rx.next().await {
                    if a_tx.send(Message::Text(edit(&t).into())).await.is_err() {
                        break;
                    }
                }
                let _ = a_tx.close().await;
            };
            tokio::join!(a_to_b, b_to_a);
        });
    });
    let addr = addr_rx.recv_timeout(Duration::from_secs(5)).unwrap();
    format!("ws://{addr}")
}

/// Pair two current devices through a tampering relay, bounded in time.
fn pair_through(
    tamper: HelloTamper,
) -> (
    anyhow::Result<rmd_session::pairing_client::PairedPeer>,
    anyhow::Result<rmd_session::pairing_client::PairedPeer>,
) {
    let ws_base = start_tampering_relay(tamper);
    let code = generate_pairing_code().unwrap();
    let id_a = DeviceIdentity::generate().unwrap();
    let id_b = DeviceIdentity::generate().unwrap();
    let rt = tokio::runtime::Runtime::new().unwrap();
    rt.block_on(async {
        tokio::time::timeout(Duration::from_secs(15), async {
            let a = pair_pake(&ws_base, &code, &id_a, "a");
            let b = pair_pake(&ws_base, &code, &id_b, "b");
            tokio::join!(a, b)
        })
        .await
        .expect("pairing through the relay timed out")
    })
}

#[test]
fn an_honest_forwarding_relay_pairs_v3() {
    // The control for the downgrade test: the same mailbox, no edits.
    let (a, b) = pair_through(|_| {});
    let (a, b) = (a.expect("A"), b.expect("B"));
    assert_eq!((a.version, b.version), (3, 3));
    assert_eq!(a.kem, Some(Kem::MlKem1024));
}

#[test]
fn relay_stripping_v3_from_the_offer_fails_the_confirmation() {
    // The relay removes 3 from both version lists (and lowers `v`), so each device
    // sees a peer that speaks only v2 and both run v2. Each bound the list it sent
    // ([3, 2]) and the one it received ([2]) into the transcript, so the two keys
    // differ and the confirmation fails on both sides: no v2 pairing results.
    let (a, b) = pair_through(|hello| {
        hello["v"] = serde_json::json!(2);
        hello["vs"] = serde_json::json!([2]);
    });
    for (side, r) in [("A", &a), ("B", &b)] {
        match r {
            Ok(p) => panic!(
                "{side}: a relay downgraded the pairing to v{} ({:?}) undetected",
                p.version, p.kem
            ),
            Err(e) => assert!(
                e.to_string().contains("pairing confirmation failed"),
                "{side}: expected a confirmation failure, got: {e}"
            ),
        }
    }
}

#[test]
fn relay_posing_both_sides_as_0_9_gets_a_recorded_v2_pairing() {
    // The residual the version lists cannot close: a relay that deletes the whole
    // list (and sets `v: 2`) makes each device look exactly like a 0.9.x device,
    // whose v2 transcript has no list to bind. v2 is not refused, so this pairs as
    // v2 — still post-quantum (ML-KEM-768) — and the KEM is recorded and shown.
    let (a, b) = pair_through(|hello| {
        hello["v"] = serde_json::json!(2);
        hello.as_object_mut().unwrap().remove("vs");
    });
    let (a, b) = (a.expect("A"), b.expect("B"));
    assert!(a.post_quantum && b.post_quantum);
    assert_eq!((a.version, b.version), (2, 2));
    assert_eq!(a.kem, Some(Kem::MlKem768));
    assert_eq!(b.kem, Some(Kem::MlKem768));
}
