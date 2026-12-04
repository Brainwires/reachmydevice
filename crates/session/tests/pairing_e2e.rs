//! End-to-end direct-pairing test: start the real rendezvous, then pair two
//! fresh device identities over the stateless `/pair` mailbox using a shared
//! code — SPAKE2, key confirmation, and identity exchange, all through the relay
//! (which only forwards opaque frames). Proves pairing.rs + the mailbox + the
//! pairing client work together with no accounts.
//!
//! Pairing is post-quantum (protocol v2: SPAKE2 + ML-KEM-768) by default; a v1
//! device (emulated below with the classical primitives) is refused unless the
//! policy allows a classical pairing, which is then reported as such.

use rmd_rendezvous::{Config, init_state, serve};
use rmd_session::DeviceIdentity;
use rmd_session::pairing;
use rmd_session::pairing::generate_pairing_code;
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
    // Both ran protocol v2: the pairing key is post-quantum (SPAKE2 + ML-KEM-768).
    assert!(a_view.post_quantum && b_view.post_quantum);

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
    )
    .unwrap();
    assert!(rmd_session::identity::known_peers::is_classical(
        &kp,
        &peer.device_id
    ));
    let _ = std::fs::remove_file(&kp);
    let _ = std::fs::remove_file(&db_path);
}
