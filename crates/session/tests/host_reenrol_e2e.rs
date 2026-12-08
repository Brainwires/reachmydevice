//! Host re-enrolment (0.10.4) against the real rendezvous server, through the
//! client `rmdd register` uses ([`AccountClient`]).
//!
//! A host whose device token is bound to a record other than its identity's is
//! listed under a `device_id` it cannot prove, and viewers refuse it. This drives
//! the whole repair: the server refuses a keyless host record (the old console's
//! "Register a host"); `GET /api/device` names the record a token is bound to; the
//! host registers its own identity; the console re-issuing a token keeps the
//! bound key; the stale record is removed within the account only; and a token
//! alone never moves a record to another key.

use rmd_rendezvous::{Config, init_state, serve};
use rmd_session::{AccountClient, DeviceIdentity};
use std::net::SocketAddr;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

/// Start the real rendezvous in-process (open registration) and return its address.
fn start_server(tag: &str) -> (SocketAddr, std::path::PathBuf) {
    let db_path = std::env::temp_dir().join(format!("rmd-reenrol-{tag}-{}.db", std::process::id()));
    let _ = std::fs::remove_file(&db_path);
    let db_url = format!("sqlite:{}?mode=rwc", db_path.display());
    let (addr_tx, addr_rx) = std::sync::mpsc::channel();
    std::thread::spawn(move || {
        let rt = tokio::runtime::Runtime::new().unwrap();
        rt.block_on(async move {
            let cfg = Config {
                bind_addr: "127.0.0.1:0".parse().unwrap(),
                database_url: db_url,
                allow_open_registration: true,
                admin_token: None,
                bootstrap_token: None,
                trusted_proxy_header: None,
                token_ttl_secs: None,
                turn: None,
            };
            // Bind before migrating (see rendezvous_e2e.rs): a client that connects
            // early waits in the accept backlog.
            let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
            addr_tx.send(listener.local_addr().unwrap()).unwrap();
            let state = init_state(cfg).await.unwrap();
            serve(state, listener).await.unwrap();
        });
    });
    (
        addr_rx.recv_timeout(Duration::from_secs(5)).unwrap(),
        db_path,
    )
}

fn now() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs() as i64
}

const USER: &str = "owner";
const PASS: &str = "password123";

#[test]
fn host_re_registers_its_identity_and_the_stale_record_goes() {
    let (addr, db_path) = start_server("main");
    let client = AccountClient::new(&format!("http://{addr}"));
    client.register(USER, PASS).unwrap();

    // The old console's "Register a host": a random id and no key. Refused, with
    // the fix named, for both host roles; a keyless viewer record is still fine.
    for role in ["host", "both"] {
        let err = client
            .register_device(
                USER,
                PASS,
                "0123456789abcdef0123456789abcdef",
                "Office Mac",
                "browser",
                role,
            )
            .unwrap_err()
            .to_string();
        assert!(err.contains("rmdd register"), "{role}: {err}");
    }
    client
        .register_device(
            USER,
            PASS,
            "fedcba9876543210fedcba9876543210",
            "browser tab",
            "browser",
            "viewer",
        )
        .unwrap();

    // The host's token is bound to a record under a key it no longer holds (the
    // "identity changed" case): `GET /api/device` names that record.
    let old = DeviceIdentity::generate().unwrap();
    let old_token = client
        .register_device(
            USER,
            PASS,
            &old.device_id(),
            "Office Mac",
            &old.public_key_hex(),
            "host",
        )
        .unwrap();
    let host = DeviceIdentity::generate().unwrap();
    let bound = client.token_device(&old_token).unwrap().unwrap();
    assert_eq!(bound.device_id, old.device_id());
    assert_ne!(bound.device_id, host.device_id());
    assert_eq!(bound.name, "Office Mac");
    assert!(bound.key_bound);

    // A token alone cannot move the record to the host's key: the key-proven
    // refresh only re-mints a token for the key's own, registered record.
    assert!(client.refresh_token(&host, now()).is_err());

    // `rmdd register`: the host registers its own identity with the account.
    let token = client
        .register_device(
            USER,
            PASS,
            &host.device_id(),
            "Office Mac",
            &host.public_key_hex(),
            "host",
        )
        .unwrap();
    let bound = client.token_device(&token).unwrap().unwrap();
    assert_eq!(bound.device_id, host.device_id());
    assert!(bound.key_bound);
    assert_eq!(bound.role, "host");

    // The console re-issues the host's token with a placeholder key: the record
    // keeps the host's key.
    client
        .register_device(
            USER,
            PASS,
            &host.device_id(),
            "Office Mac",
            "browser",
            "host",
        )
        .unwrap();
    let devices = client.list_devices(USER, PASS).unwrap();
    let rec = devices
        .iter()
        .find(|d| d.device_id == host.device_id())
        .unwrap();
    assert_eq!(rec.public_key, host.public_key_hex());
    assert_eq!(rec.key_bound, Some(true));
    let viewer_rec = devices
        .iter()
        .find(|d| d.device_id == "fedcba9876543210fedcba9876543210")
        .unwrap();
    assert_eq!(viewer_rec.key_bound, Some(false));

    // Another account cannot remove the host's records.
    client.register("someone-else", PASS).unwrap();
    assert!(
        client
            .delete_device("someone-else", PASS, &old.device_id())
            .is_err()
    );
    assert!(client.token_device(&old_token).unwrap().is_some());

    // The owner removes the stale record; its token stops working with it.
    client.delete_device(USER, PASS, &old.device_id()).unwrap();
    assert!(client.token_device(&old_token).is_err());
    let devices = client.list_devices(USER, PASS).unwrap();
    assert!(devices.iter().all(|d| d.device_id != old.device_id()));

    // The host now recovers its token by its key alone.
    let refreshed = client.refresh_token(&host, now()).unwrap();
    assert_eq!(
        client.token_device(&refreshed).unwrap().unwrap().device_id,
        host.device_id()
    );

    // `GET /api/device` takes only a device token.
    assert!(client.token_device("not-a-token").is_err());

    let _ = std::fs::remove_file(&db_path);
}
