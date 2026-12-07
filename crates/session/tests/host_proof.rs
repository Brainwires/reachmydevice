//! H1 regression: the native viewer must not treat a `HelloAck` without a host
//! identity proof as a verified host, and must never send the connection
//! password to a host that has not proved itself.
//!
//! A fake host (a raw host-role [`Transport`] on loopback, no `run_host`) answers
//! the real [`ViewerSession`]'s `Hello` the way an impersonating rendezvous would:
//! with a proof-less `password_required`, or a proof-less `accepted` ack. The
//! third test is the honest flow (signed acks), which must still prompt for and
//! deliver the password.

use rmd_protocol as proto;
use rmd_protocol::pb::envelope::Payload;
use rmd_session::identity::DeviceIdentity;
use rmd_session::{Signaling, ViewerConfig, ViewerSession, ViewerUpdate};
use rmd_transport::{SignalMsg, Transport, TransportConfig, TransportEvent, TransportRole};
use std::sync::mpsc;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

/// Two channels standing in for the rendezvous between the fake host and the
/// viewer session.
struct ChanSignaling {
    to_peer: mpsc::Sender<SignalMsg>,
    from_peer: mpsc::Receiver<SignalMsg>,
}

impl Signaling for ChanSignaling {
    fn send(&self, msg: &SignalMsg) -> anyhow::Result<()> {
        self.to_peer.send(msg.clone())?;
        Ok(())
    }
    fn try_recv(&self) -> Option<SignalMsg> {
        self.from_peer.try_recv().ok()
    }
}

/// How the fake host answers each viewer `Hello`. Gets the Hello and the
/// session's channel binding (from the fingerprints the transport reported on
/// `Connected`; what the proofs are bound to), returns the envelopes to send back.
type OnHello = Arc<dyn Fn(&proto::Hello, &[u8; 32]) -> Vec<proto::Envelope> + Send + Sync>;

/// What the fake host observed.
#[derive(Default)]
struct Seen {
    hellos: Vec<proto::Hello>,
}

/// Start the fake host and the viewer session wired together over loopback.
fn start(on_hello: OnHello) -> (ViewerSession, Arc<Mutex<Seen>>) {
    let host = Transport::spawn(TransportConfig {
        role: TransportRole::Host,
        ice_servers: Vec::new(),
        bind_addr: "127.0.0.1:0".parse().unwrap(),
        video_bitrate_bps: 1_000_000,
        video_codec: Default::default(),
        require_post_quantum: false,
    })
    .expect("host transport");

    let (host_to_viewer_tx, host_to_viewer_rx) = mpsc::channel();
    let (viewer_to_host_tx, viewer_to_host_rx) = mpsc::channel::<SignalMsg>();
    let seen = Arc::new(Mutex::new(Seen::default()));

    {
        let seen = seen.clone();
        std::thread::Builder::new()
            .name("fake-host".into())
            .spawn(move || {
                let mut binding = [0u8; 32];
                loop {
                    while let Ok(msg) = viewer_to_host_rx.try_recv() {
                        host.feed_signal(msg);
                    }
                    let Some(ev) = host.recv_event_timeout(Duration::from_millis(4)) else {
                        continue;
                    };
                    match ev {
                        TransportEvent::LocalSignal(msg) => {
                            if host_to_viewer_tx.send(msg).is_err() {
                                return;
                            }
                        }
                        TransportEvent::Connected {
                            local_fingerprint,
                            remote_fingerprint,
                        } => {
                            // Host side: the viewer is the remote.
                            binding = rmd_session::identity::session_binding(
                                &remote_fingerprint,
                                &local_fingerprint,
                            );
                        }
                        TransportEvent::Data(bytes) => {
                            if let Ok(env) = proto::decode(&bytes)
                                && let Some(Payload::Hello(h)) = env.payload
                            {
                                seen.lock().unwrap().hellos.push(h.clone());
                                for reply in on_hello(&h, &binding) {
                                    host.send_data(bytes::Bytes::from(proto::encode(&reply)));
                                }
                            }
                        }
                        _ => {}
                    }
                }
            })
            .expect("fake host thread");
    }

    let viewer = ViewerSession::start(
        ViewerConfig {
            device_name: "viewer".into(),
            ice_servers: Vec::new(),
            bind_addr: "127.0.0.1:0".into(),
            enable_audio: false,
            identity: Some(Arc::new(DeviceIdentity::generate().unwrap())),
            require_post_quantum: true,
        },
        Box::new(ChanSignaling {
            to_peer: viewer_to_host_tx,
            from_peer: host_to_viewer_rx,
        }),
    )
    .expect("viewer session");
    (viewer, seen)
}

/// Drain viewer updates for up to `within`, returning them (frames dropped).
fn collect(viewer: &ViewerSession, within: Duration) -> Vec<ViewerUpdate> {
    let deadline = Instant::now() + within;
    let mut out = Vec::new();
    while Instant::now() < deadline {
        match viewer.poll_update() {
            Some(ViewerUpdate::Frame(_)) => {}
            Some(u) => out.push(u),
            None => std::thread::sleep(Duration::from_millis(5)),
        }
    }
    out
}

/// Wait until `pred` holds for some collected update, or the deadline passes.
fn wait_for(
    viewer: &ViewerSession,
    within: Duration,
    pred: impl Fn(&ViewerUpdate) -> bool,
) -> Vec<ViewerUpdate> {
    let deadline = Instant::now() + within;
    let mut out = Vec::new();
    while Instant::now() < deadline {
        match viewer.poll_update() {
            Some(ViewerUpdate::Frame(_)) => {}
            Some(u) => {
                let hit = pred(&u);
                out.push(u);
                if hit {
                    return out;
                }
            }
            None => std::thread::sleep(Duration::from_millis(5)),
        }
    }
    out
}

fn connect_timeout() -> Duration {
    Duration::from_secs(20)
}

fn is_unverified_identity(u: &ViewerUpdate) -> bool {
    matches!(
        u,
        ViewerUpdate::HostIdentity {
            verified: false,
            ..
        }
    )
}

/// An impersonating host that answers the viewer's Hello with a proof-less
/// `password_required` (how an attacker would collect the connection password):
/// the session reports an unverified host, is not paired, does not ask the UI for
/// a password, and refuses to send one even when told to.
#[test]
fn password_required_without_host_proof_is_refused_and_no_password_leaves() {
    let (viewer, seen) = start(Arc::new(|_h, _binding| {
        vec![proto::hello_ack_password_required(
            "connection password required",
        )]
    }));

    let updates = wait_for(&viewer, connect_timeout(), is_unverified_identity);
    assert!(
        updates.iter().any(is_unverified_identity),
        "viewer must report the host as unverified; got {}",
        describe(&updates)
    );
    let later = collect(&viewer, Duration::from_secs(1));
    let all: Vec<&ViewerUpdate> = updates.iter().chain(later.iter()).collect();
    assert!(
        all.iter().any(|u| matches!(u, ViewerUpdate::Paired(false))),
        "viewer must not be paired: {}",
        describe_refs(&all)
    );
    assert!(
        !all.iter()
            .any(|u| matches!(u, ViewerUpdate::PasswordRequired { .. })),
        "viewer must not prompt for a password for an unproven host: {}",
        describe_refs(&all)
    );

    // Even if a UI did prompt and the user typed one, the session refuses to send it.
    viewer.submit_password("hunter2");
    std::thread::sleep(Duration::from_secs(2));
    let hellos = seen.lock().unwrap().hellos.clone();
    assert!(!hellos.is_empty(), "the fake host saw the viewer's Hello");
    assert!(
        hellos.iter().all(|h| h.password.is_empty()),
        "no password-bearing Hello may reach an unproven host"
    );
}

/// A proof-less `accepted` ack (a relay stripping the proof, or a host with no key
/// for the pinned device) must not yield `Paired(true)`.
#[test]
fn accepted_ack_without_host_proof_is_not_paired() {
    let (viewer, _seen) = start(Arc::new(|_h, _binding| {
        vec![proto::hello_ack_ok("imposter", 0, proto::VideoCodec::H264)]
    }));
    let updates = wait_for(&viewer, connect_timeout(), |u| {
        matches!(u, ViewerUpdate::Paired(_))
    });
    assert!(
        updates.iter().any(is_unverified_identity),
        "unverified host reported: {}",
        describe(&updates)
    );
    assert!(
        updates
            .iter()
            .any(|u| matches!(u, ViewerUpdate::Paired(false))),
        "not paired: {}",
        describe(&updates)
    );
    assert!(
        !updates
            .iter()
            .any(|u| matches!(u, ViewerUpdate::Paired(true))),
        "never Paired(true): {}",
        describe(&updates)
    );
}

/// The honest flow still works: a host that signs its `password_required` ack is
/// reported verified, the UI is prompted, the password is sent, and the signed
/// `accepted` ack pairs the session.
#[test]
fn signed_acks_prompt_for_the_password_and_pair() {
    let host_id = Arc::new(DeviceIdentity::generate().unwrap());
    let expected_id = host_id.device_id();
    let hid = host_id.clone();
    let (viewer, seen) = start(Arc::new(move |h, binding| {
        let sign = |env: proto::Envelope| {
            proto::with_host_proof(
                env,
                hid.public_key_bytes().to_vec(),
                hid.access_proof(rmd_session::identity::ProofRole::Host, binding)
                    .to_vec(),
            )
        };
        if h.password == "hunter2" {
            vec![sign(proto::hello_ack_ok(
                "host",
                0,
                proto::VideoCodec::H264,
            ))]
        } else {
            vec![sign(proto::hello_ack_password_required(
                "connection password required",
            ))]
        }
    }));

    let updates = wait_for(&viewer, connect_timeout(), |u| {
        matches!(u, ViewerUpdate::PasswordRequired { .. })
    });
    assert!(
        updates.iter().any(|u| matches!(
            u,
            ViewerUpdate::HostIdentity { verified: true, device_id, .. } if *device_id == expected_id
        )),
        "verified identity before the prompt: {}",
        describe(&updates)
    );
    assert!(
        updates
            .iter()
            .any(|u| matches!(u, ViewerUpdate::PasswordRequired { .. })),
        "prompted: {}",
        describe(&updates)
    );

    viewer.submit_password("hunter2");
    let updates = wait_for(&viewer, Duration::from_secs(10), |u| {
        matches!(u, ViewerUpdate::Paired(true))
    });
    assert!(
        updates
            .iter()
            .any(|u| matches!(u, ViewerUpdate::Paired(true))),
        "paired after the password: {}",
        describe(&updates)
    );
    let hellos = seen.lock().unwrap().hellos.clone();
    assert!(hellos.iter().any(|h| h.password == "hunter2"));
}

/// H3 (viewer side): a host proof signed over a binding that is not this
/// session's — the host's own fingerprint replaced, as a replayed `HelloAck` from
/// another session would carry — is refused even though the key would verify.
#[test]
fn host_proof_over_another_sessions_binding_is_refused() {
    let host_id = Arc::new(DeviceIdentity::generate().unwrap());
    let hid = host_id.clone();
    let (viewer, _seen) = start(Arc::new(move |_h, _binding| {
        let other = rmd_session::identity::session_binding("SHA-256 00:11", "SHA-256 22:33");
        vec![proto::with_host_proof(
            proto::hello_ack_ok("host", 0, proto::VideoCodec::H264),
            hid.public_key_bytes().to_vec(),
            hid.access_proof(rmd_session::identity::ProofRole::Host, &other)
                .to_vec(),
        )]
    }));
    let updates = wait_for(&viewer, connect_timeout(), |u| {
        matches!(u, ViewerUpdate::Paired(_))
    });
    assert!(
        updates.iter().any(is_unverified_identity),
        "unverified: {}",
        describe(&updates)
    );
    assert!(
        !updates
            .iter()
            .any(|u| matches!(u, ViewerUpdate::Paired(true))),
        "never paired: {}",
        describe(&updates)
    );
}

fn describe(updates: &[ViewerUpdate]) -> String {
    describe_refs(&updates.iter().collect::<Vec<_>>())
}

fn describe_refs(updates: &[&ViewerUpdate]) -> String {
    updates
        .iter()
        .map(|u| match u {
            ViewerUpdate::Connected => "Connected".to_string(),
            ViewerUpdate::Disconnected => "Disconnected".to_string(),
            ViewerUpdate::Frame(_) => "Frame".to_string(),
            ViewerUpdate::Paired(p) => format!("Paired({p})"),
            ViewerUpdate::PasswordRequired { reason } => format!("PasswordRequired({reason})"),
            ViewerUpdate::Latency(_) => "Latency".to_string(),
            ViewerUpdate::File(_) => "File".to_string(),
            ViewerUpdate::Displays(_) => "Displays".to_string(),
            ViewerUpdate::HostIdentity { verified, .. } => format!("HostIdentity({verified})"),
        })
        .collect::<Vec<_>>()
        .join(", ")
}
