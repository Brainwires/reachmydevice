//! Viewer session: transport (receive) → decode, and input → transport.
//!
//! UI-agnostic. Owns the transport (WebRTC answerer / video receiver), the
//! signaling client, a control/event pump thread, and a decode thread. The
//! viewer *app* drives winit/wgpu and simply polls [`ViewerSession::poll_update`]
//! for decoded frames and connection state, and calls [`ViewerSession::send_input`].

use crate::clipboard::ClipboardSync;
use crate::filexfer::{FileEvent, FileTransferConfig, FileTransfers};
use crate::signal::Signaling;
use bytes::Bytes;
use rmd_codec as codec;
use rmd_protocol as proto;
use rmd_protocol::pb::envelope::Payload;
use rmd_transport::{
    IceServer, Transport, TransportConfig, TransportEvent, TransportRole, TransportSender,
};
use std::path::PathBuf;
use std::sync::Arc;
use std::sync::mpsc::{self, Receiver, Sender};
use std::time::Duration;

/// Viewer configuration.
#[derive(Clone, Debug)]
pub struct ViewerConfig {
    pub device_name: String,
    /// ICE server URLs (STUN/TURN); empty for LAN/loopback.
    pub ice_servers: Vec<IceServer>,
    /// Local UDP bind address (`0.0.0.0:0`, or `127.0.0.1:0` for loopback).
    pub bind_addr: String,
    /// Play host audio if the host streams it. Off by default.
    pub enable_audio: bool,
    /// This device's identity. When present, the viewer proves possession of it
    /// to hosts that enforce unattended access — the proof is signed at connect
    /// time and bound to this session's DTLS fingerprint. `None` for anonymous
    /// (LAN/dev) connections.
    pub identity: Option<Arc<crate::identity::DeviceIdentity>>,
    /// Accept only a post-quantum hybrid DTLS key exchange from the host
    /// (`rmd_transport::TransportConfig::require_post_quantum`). On by default;
    /// the viewer app turns it off with `allow_classical_key_exchange`.
    pub require_post_quantum: bool,
}

impl Default for ViewerConfig {
    fn default() -> Self {
        Self {
            device_name: "rmd-viewer".to_string(),
            ice_servers: Vec::new(),
            bind_addr: "0.0.0.0:0".to_string(),
            enable_audio: false,
            identity: None,
            require_post_quantum: true,
        }
    }
}

/// An update surfaced to the viewer UI.
pub enum ViewerUpdate {
    Connected,
    Disconnected,
    /// A decoded RGBA frame ready to upload to a texture.
    Frame(codec::DecodedFrame),
    /// The host accepted (`true`) or rejected the pairing (version handshake).
    Paired(bool),
    /// The host needs a connection password (or the one we sent was wrong). The
    /// UI should prompt the user and call [`ViewerSession::submit_password`]; the
    /// session then re-sends its Hello with the password (no reconnect).
    PasswordRequired {
        reason: String,
    },
    /// Round-trip latency measured from a data-channel `Ping`/`Pong` exchange.
    Latency(Duration),
    /// A file-transfer event (incoming offer, progress, completion, failure).
    File(FileEvent),
    /// The host's available displays (for the multi-monitor picker).
    Displays(Vec<proto::DisplayDescriptor>),
    /// The host's cryptographically-proven identity for this session (bound to the
    /// DTLS fingerprint). `verified=false` means the proof failed — treat as a
    /// possible MITM. Use this key (not the registry's) for TOFU/SAS.
    HostIdentity {
        public_key: Vec<u8>,
        device_id: String,
        verified: bool,
    },
}

/// What the viewer concluded about the host's identity proof in a `HelloAck`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum HostProofCheck {
    /// A valid proof under `host_public_key`, bound to this session; the proven
    /// `device_id` is inside. The UI still has to match it against the dialed
    /// device and the pinned key.
    Verified(String),
    /// The ack carried no proof and this viewer has no identity of its own (an
    /// anonymous LAN/dev viewer talking to a host without identity).
    NotRequired,
    /// The ack carried no proof although this viewer holds an identity. Hosts
    /// always prove themselves once their identity loads, so a missing proof is
    /// a stripped or impersonated host: fail closed (H1).
    Missing,
    /// The proof did not verify (wrong key, wrong session binding, malformed).
    Invalid(String),
}

impl HostProofCheck {
    /// Whether the session may proceed with this host.
    pub fn accepts(&self) -> bool {
        matches!(self, Self::Verified(_) | Self::NotRequired)
    }
}

/// The one place that decides whether a `HelloAck`'s host proof is acceptable.
/// `binding` is this session's channel binding
/// ([`crate::identity::session_binding`] over our own certificate fingerprint
/// and the host's, both from the transport's `Connected` event);
/// `viewer_has_identity` says whether this viewer is an identified device (then a
/// proof is mandatory).
pub fn check_host_proof(
    ack: &proto::HelloAck,
    binding: Option<&[u8; 32]>,
    viewer_has_identity: bool,
) -> HostProofCheck {
    if ack.host_public_key.is_empty() && ack.host_proof.is_empty() {
        return if viewer_has_identity {
            HostProofCheck::Missing
        } else {
            HostProofCheck::NotRequired
        };
    }
    let Some(binding) = binding else {
        return HostProofCheck::Invalid("no DTLS session binding".into());
    };
    match crate::identity::verify_access_proof(
        &ack.host_public_key,
        &ack.host_proof,
        ack.host_proof_alg,
        crate::identity::ProofRole::Host,
        binding,
    ) {
        Ok(device_id) => HostProofCheck::Verified(device_id),
        Err(e) => HostProofCheck::Invalid(e.to_string()),
    }
}

/// Build the viewer's `Hello`: authenticated (identity proof bound to this
/// session's channel binding) when we have an identity and a session, else
/// anonymous — optionally carrying a connection `password`. Called on connect (no
/// password) and again when the host asks for a password.
fn build_viewer_hello(
    device_name: &str,
    identity: Option<&Arc<crate::identity::DeviceIdentity>>,
    binding: Option<&[u8; 32]>,
    password: Option<&str>,
) -> proto::Envelope {
    let base = if let (Some(id), Some(binding)) = (identity, binding) {
        let proof = id.access_proof(crate::identity::ProofRole::Viewer, binding);
        proto::hello_authenticated(
            device_name,
            proto::Role::Viewer,
            0,
            id.public_key_bytes().to_vec(),
            proof.to_vec(),
        )
    } else {
        proto::hello(device_name, proto::Role::Viewer, 0)
    };
    match password {
        Some(pw) if !pw.is_empty() => proto::with_password(base, pw),
        _ => base,
    }
}

/// A file-transfer command from the UI thread to the pump.
enum FileCmd {
    Send(PathBuf),
    Accept(String),
    Reject(String),
}

/// Running viewer session.
pub struct ViewerSession {
    sender: TransportSender,
    updates: Receiver<ViewerUpdate>,
    /// Queue a local file to send to the host, or answer an incoming offer.
    file_cmd: Sender<FileCmd>,
    /// Submit a connection password (re-sends the Hello with it).
    pass_cmd: Sender<String>,
    /// Count of audio frames received from the host over the data channel
    /// (incremented regardless of whether playback is enabled).
    audio_rx: Arc<std::sync::atomic::AtomicU64>,
}

impl ViewerSession {
    /// Spawn the transport + pump + decode threads with the given signaling backend.
    pub fn start(cfg: ViewerConfig, signal: Box<dyn Signaling>) -> anyhow::Result<Self> {
        let bind_addr = cfg
            .bind_addr
            .parse()
            .map_err(|e| anyhow::anyhow!("invalid bind_addr {:?}: {e}", cfg.bind_addr))?;
        let transport = Transport::spawn(TransportConfig {
            role: TransportRole::Viewer,
            ice_servers: cfg.ice_servers.clone(),
            bind_addr,
            video_bitrate_bps: 8_000_000, // viewer doesn't encode; nominal
            // A native viewer always receives H.264 (AV1 has no pure-Rust decoder;
            // the browser WASM viewer is the AV1 consumer).
            video_codec: rmd_transport::VideoCodec::H264,
            require_post_quantum: cfg.require_post_quantum,
        })?;
        let sender = transport.sender();

        let (updates_tx, updates) = mpsc::channel();
        let (annexb_tx, annexb_rx) = mpsc::channel::<(Bytes, u64)>();

        // Decode thread: Annex-B access units -> RGBA frames.
        {
            let updates_tx = updates_tx.clone();
            std::thread::Builder::new()
                .name("rmd-decode".into())
                .spawn(move || {
                    // Native decode is H.264 only (AV1 is browser-decoded).
                    let mut decoder = match codec::new_decoder(codec::VideoCodec::H264) {
                        Ok(d) => d,
                        Err(e) => {
                            tracing::error!(error=%e, "decoder init failed");
                            return;
                        }
                    };
                    while let Ok((annexb, _ts)) = annexb_rx.recv() {
                        match decoder.decode(&annexb) {
                            Ok(Some(frame)) => {
                                if updates_tx.send(ViewerUpdate::Frame(frame)).is_err() {
                                    break;
                                }
                            }
                            Ok(None) => {}
                            Err(e) => tracing::trace!(error=%e, "decode error"),
                        }
                    }
                })?;
        }

        // Set once the host has proved its identity for this session (or no proof
        // is required of it, see `check_host_proof`); cleared on disconnect. Nothing
        // of ours — the connection password, clipboard contents — leaves before it.
        let host_proven = Arc::new(std::sync::atomic::AtomicBool::new(false));

        // Clipboard sync: forward local clipboard changes to the host and apply
        // the host's. The handle moves into the pump thread so inbound updates
        // can be applied there. Local changes are forwarded only to a proven host.
        let clipboard = {
            let sender = transport.sender();
            let proven = host_proven.clone();
            ClipboardSync::spawn(move |env| {
                if proven.load(std::sync::atomic::Ordering::Relaxed) {
                    sender.send_data(Bytes::from(proto::encode(&env)))
                } else {
                    tracing::debug!("clipboard change not sent: host not verified yet");
                }
            })
        };

        // File transfer: manager lives in the pump thread. Sends are queued from
        // the UI thread via `file_cmd`; events surface as `ViewerUpdate::File`.
        let (file_cmd_tx, file_cmd_rx) = mpsc::channel::<FileCmd>();
        let (file_ev_tx, file_ev_rx) = mpsc::channel::<FileEvent>();
        // Password submissions from the UI (reject-then-retry connection password).
        let (pass_cmd_tx, pass_cmd_rx) = mpsc::channel::<String>();
        let mut files = {
            let sender = transport.sender();
            let out = Arc::new(move |env: proto::Envelope| {
                sender.send_data(Bytes::from(proto::encode(&env)))
            });
            FileTransfers::new(out, file_ev_tx, FileTransferConfig::default())
        };

        let audio_rx = Arc::new(std::sync::atomic::AtomicU64::new(0));

        // Pump thread: owns the transport, bridges signaling, routes media to decode.
        {
            let device_name = cfg.device_name.clone();
            let enable_audio = cfg.enable_audio;
            let identity = cfg.identity.clone();
            let audio_rx = audio_rx.clone();
            let host_proven = host_proven.clone();
            std::thread::Builder::new()
                .name("rmd-viewer-pump".into())
                .spawn(move || {
                    // Audio playback lives on this thread (cpal stream is !Send).
                    // Only compiled into builds with the `audio` feature.
                    #[cfg(feature = "audio")]
                    let mut audio = if enable_audio {
                        match crate::audio::AudioPlayback::start() {
                            Ok(p) => {
                                tracing::info!("audio playback enabled");
                                Some(p)
                            }
                            Err(e) => {
                                tracing::warn!(error=%e, "audio playback unavailable");
                                None
                            }
                        }
                    } else {
                        None
                    };
                    #[cfg(not(feature = "audio"))]
                    if enable_audio {
                        tracing::warn!(
                            "audio requested but this build has no `audio` feature; \
                             rebuild with `--features audio` to hear host audio"
                        );
                    }
                    // The channel binding of the current DTLS session: a hash over
                    // our own certificate fingerprint and the host's (the one our
                    // DTLS handshake verified), both from the transport's
                    // `Connected` event — never from the host's SDP, which a relay
                    // rewrites at will (H3). Our access proof is signed over it and
                    // the host's identity proof must be. `None` between sessions.
                    let mut binding: Option<[u8; 32]> = None;
                    loop {
                        while let Some(msg) = signal.try_recv() {
                            transport.feed_signal(msg);
                        }
                        while let Ok(cmd) = file_cmd_rx.try_recv() {
                            match cmd {
                                FileCmd::Send(path) => {
                                    if let Err(e) = files.send_file(path) {
                                        tracing::warn!(error=%e, "failed to start file send");
                                    }
                                }
                                FileCmd::Accept(id) => files.accept(&id),
                                FileCmd::Reject(id) => files.reject(&id),
                            }
                        }
                        // A password the user just entered → re-send the Hello with
                        // it over the still-open transport (no reconnect). Never to
                        // a host that has not proved its identity (H1): the password
                        // is the host's secret and an impersonator must not learn it.
                        while let Ok(pw) = pass_cmd_rx.try_recv() {
                            if !host_proven.load(std::sync::atomic::Ordering::Relaxed) {
                                tracing::error!(
                                    "refusing to send the connection password: the host has not \
                                     proved its identity for this session"
                                );
                                continue;
                            }
                            let hello = build_viewer_hello(
                                &device_name,
                                identity.as_ref(),
                                binding.as_ref(),
                                Some(&pw),
                            );
                            transport.send_data(Bytes::from(proto::encode(&hello)));
                        }
                        while let Ok(ev) = file_ev_rx.try_recv() {
                            let _ = updates_tx.send(ViewerUpdate::File(ev));
                        }
                        let Some(ev) = transport.recv_event_timeout(Duration::from_millis(4)) else {
                            continue;
                        };
                        match ev {
                            TransportEvent::LocalSignal(msg) => {
                                let _ = signal.send(&msg);
                            }
                            TransportEvent::Connected {
                                local_fingerprint,
                                remote_fingerprint,
                            } => {
                                binding = Some(crate::identity::session_binding(
                                    &local_fingerprint,
                                    &remote_fingerprint,
                                ));
                                // Introduce ourselves; host validates our version and
                                // (if it enforces unattended access) our identity proof,
                                // which is bound to this session's channel binding. No
                                // password yet — if the host wants one it replies with
                                // password_required and we re-send below.
                                let hello = build_viewer_hello(
                                    &device_name,
                                    identity.as_ref(),
                                    binding.as_ref(),
                                    None,
                                );
                                transport.send_data(Bytes::from(proto::encode(&hello)));
                                let _ = updates_tx.send(ViewerUpdate::Connected);
                            }
                            TransportEvent::Disconnected => {
                                host_proven.store(false, std::sync::atomic::Ordering::Relaxed);
                                binding = None;
                                let _ = updates_tx.send(ViewerUpdate::Disconnected);
                            }
                            TransportEvent::Video { annexb, ts_hint } => {
                                let _ = annexb_tx.send((annexb, ts_hint));
                            }
                            TransportEvent::Data(bytes) => {
                                if let Ok(env) = proto::decode(&bytes) {
                                    match env.payload {
                                        Some(Payload::HelloAck(ack)) => {
                                            // Verify the host's identity proof on EVERY ack,
                                            // the `password_required` one included: the host
                                            // must prove who it is before we send it the
                                            // connection password or treat the session as
                                            // paired. A missing proof (with an identified
                                            // viewer) or an invalid one is an imposter/MITM
                                            // host: refuse the session (H1).
                                            let check = check_host_proof(
                                                &ack,
                                                binding.as_ref(),
                                                identity.is_some(),
                                            );
                                            match &check {
                                                HostProofCheck::Verified(device_id) => {
                                                    host_proven.store(true, std::sync::atomic::Ordering::Relaxed);
                                                    let _ = updates_tx.send(ViewerUpdate::HostIdentity {
                                                        public_key: ack.host_public_key.clone(),
                                                        device_id: device_id.clone(),
                                                        verified: true,
                                                    });
                                                }
                                                HostProofCheck::NotRequired => {
                                                    host_proven.store(true, std::sync::atomic::Ordering::Relaxed);
                                                }
                                                HostProofCheck::Missing => {
                                                    host_proven.store(false, std::sync::atomic::Ordering::Relaxed);
                                                    tracing::error!("host presented NO identity proof — refusing session (stripped or impersonated host)");
                                                    let _ = updates_tx.send(ViewerUpdate::HostIdentity {
                                                        public_key: Vec::new(),
                                                        device_id: String::new(),
                                                        verified: false,
                                                    });
                                                }
                                                HostProofCheck::Invalid(e) => {
                                                    host_proven.store(false, std::sync::atomic::Ordering::Relaxed);
                                                    tracing::error!(error=%e, "host identity proof INVALID — refusing session (possible MITM)");
                                                    let _ = updates_tx.send(ViewerUpdate::HostIdentity {
                                                        public_key: ack.host_public_key.clone(),
                                                        device_id: String::new(),
                                                        verified: false,
                                                    });
                                                }
                                            }
                                            if !check.accepts() {
                                                // Fail closed: no password prompt, not paired.
                                                let _ = updates_tx.send(ViewerUpdate::Paired(false));
                                            } else if ack.password_required {
                                                // Host needs a connection password (or ours
                                                // was wrong). Ask the UI to prompt; we resend
                                                // the Hello when it calls submit_password.
                                                tracing::info!(reason=%ack.reason, "host requires a connection password");
                                                let _ = updates_tx.send(ViewerUpdate::PasswordRequired {
                                                    reason: ack.reason.clone(),
                                                });
                                            } else {
                                                if !ack.accepted {
                                                    tracing::warn!(reason=%ack.reason, "host rejected pairing");
                                                }
                                                // Only proceed when the host both accepted us
                                                // AND proved its identity.
                                                let _ = updates_tx.send(ViewerUpdate::Paired(ack.accepted));
                                            }
                                        }
                                        // Pong echoes the timestamp we stamped into our Ping;
                                        // the elapsed monotonic time is the data-channel RTT.
                                        Some(Payload::Pong(p)) => {
                                            let now = proto::monotonic_micros();
                                            let rtt = now.saturating_sub(p.t_micros);
                                            let _ = updates_tx
                                                .send(ViewerUpdate::Latency(Duration::from_micros(rtt)));
                                        }
                                        Some(Payload::Clipboard(update)) => {
                                            clipboard.apply_remote(update);
                                        }
                                        Some(Payload::DisplayList(list)) => {
                                            let _ = updates_tx
                                                .send(ViewerUpdate::Displays(list.displays));
                                        }
                                        Some(Payload::Audio(frame)) => {
                                            audio_rx.fetch_add(
                                                1,
                                                std::sync::atomic::Ordering::Relaxed,
                                            );
                                            #[cfg(feature = "audio")]
                                            if let Some(a) = audio.as_mut() {
                                                a.push_packet(&frame.opus, frame.seq);
                                            }
                                            #[cfg(not(feature = "audio"))]
                                            let _ = &frame;
                                        }
                                        Some(p) => {
                                            // File-transfer payloads route to the manager.
                                            files.handle(&p);
                                        }
                                        None => {}
                                    }
                                }
                            }
                            // Host-only event: the viewer is the media receiver, so it
                            // never sees a keyframe request of its own.
                            TransportEvent::KeyframeRequested => {}
                        }
                    }
                })?;
        }

        Ok(Self {
            sender,
            updates,
            file_cmd: file_cmd_tx,
            pass_cmd: pass_cmd_tx,
            audio_rx,
        })
    }

    /// Submit a connection password in response to
    /// [`ViewerUpdate::PasswordRequired`]. The session re-sends its Hello carrying
    /// the password over the existing transport (no reconnect); a wrong password
    /// yields another `PasswordRequired`.
    pub fn submit_password(&self, password: impl Into<String>) {
        let _ = self.pass_cmd.send(password.into());
    }

    /// Number of audio frames received from the host so far (over the real data
    /// channel). Used to confirm cross-machine audio delivery.
    pub fn audio_frames_received(&self) -> u64 {
        self.audio_rx.load(std::sync::atomic::Ordering::Relaxed)
    }

    /// Non-blocking poll for the next UI update.
    pub fn poll_update(&self) -> Option<ViewerUpdate> {
        self.updates.try_recv().ok()
    }

    /// Queue a local file to send to the host. Progress and completion arrive as
    /// [`ViewerUpdate::File`].
    pub fn send_file(&self, path: PathBuf) {
        let _ = self.file_cmd.send(FileCmd::Send(path));
    }

    /// Accept an incoming file offered as [`FileEvent::Offered`] (the viewer never
    /// writes a received file before this).
    pub fn accept_file(&self, transfer_id: impl Into<String>) {
        let _ = self.file_cmd.send(FileCmd::Accept(transfer_id.into()));
    }

    /// Decline an incoming file offered as [`FileEvent::Offered`].
    pub fn reject_file(&self, transfer_id: impl Into<String>) {
        let _ = self.file_cmd.send(FileCmd::Reject(transfer_id.into()));
    }

    /// Ask the host to switch the captured display (multi-monitor).
    pub fn select_display(&self, id: u32) {
        let env = proto::select_display(id);
        self.sender.send_data(Bytes::from(proto::encode(&env)));
    }

    /// Ask the host for a fresh keyframe (e.g. after switching displays).
    pub fn request_keyframe(&self) {
        let env = proto::request_keyframe();
        self.sender.send_data(Bytes::from(proto::encode(&env)));
    }

    /// Send an input event to the host over the control channel.
    pub fn send_input(&self, event: proto::input_event::Event) {
        let env = proto::input(event);
        self.sender.send_data(Bytes::from(proto::encode(&env)));
    }

    /// Send a latency probe: a `Ping` stamped with the current monotonic clock.
    ///
    /// The host answers with a `Pong` echoing the timestamp; the pump thread then
    /// surfaces the round-trip time as [`ViewerUpdate::Latency`]. Call this on a
    /// timer (e.g. once per second) from the UI loop.
    pub fn send_ping(&self) {
        let env = proto::ping(proto::monotonic_micros());
        self.sender.send_data(Bytes::from(proto::encode(&env)));
    }
}

#[cfg(test)]
mod tests {
    use super::{HostProofCheck, check_host_proof};
    use crate::identity::{DeviceIdentity, ProofRole, session_binding};
    use rmd_protocol as proto;

    const FP_V: &str = "SHA-256 AA:BB:CC";
    const FP_H: &str = "SHA-256 11:22:33";

    fn ack_of(env: proto::Envelope) -> proto::HelloAck {
        match env.payload.unwrap() {
            proto::pb::envelope::Payload::HelloAck(a) => a,
            _ => unreachable!(),
        }
    }

    /// H1: an identified viewer must not accept a `HelloAck` without a host proof
    /// (a relay that strips the proof, or an impersonating host that has no key for
    /// the pinned device, would otherwise be shown as "paired"). Only an anonymous
    /// viewer (no identity of its own) may talk to a proof-less host.
    #[test]
    fn missing_host_proof_fails_closed_for_an_identified_viewer() {
        let binding = Some(&session_binding(FP_V, FP_H));
        let bare = ack_of(proto::hello_ack_ok("h", 0, proto::VideoCodec::H264));
        assert_eq!(
            check_host_proof(&bare, binding, true),
            HostProofCheck::Missing
        );
        assert!(!check_host_proof(&bare, binding, true).accepts());
        // The password prompt is gated the same way.
        let pw = ack_of(proto::hello_ack_password_required("pw"));
        assert_eq!(
            check_host_proof(&pw, binding, true),
            HostProofCheck::Missing
        );
        // An anonymous viewer has nothing to require.
        assert_eq!(
            check_host_proof(&bare, binding, false),
            HostProofCheck::NotRequired
        );
        assert!(check_host_proof(&bare, binding, false).accepts());
    }

    /// A proof must verify under the presented key AND over this session's
    /// binding; the proven device id is the key's fingerprint.
    #[test]
    fn host_proof_verifies_only_under_its_key_and_binding() {
        let host = DeviceIdentity::generate().unwrap();
        let b = session_binding(FP_V, FP_H);
        let binding = Some(&b);
        let signed = ack_of(proto::hello_ack_ok_signed(
            "h",
            0,
            host.public_key_bytes().to_vec(),
            host.access_proof(ProofRole::Host, &b).to_vec(),
            proto::VideoCodec::H264,
        ));
        assert_eq!(
            check_host_proof(&signed, binding, true),
            HostProofCheck::Verified(host.device_id())
        );
        // Same proof, different session binding: the host's certificate differs
        // (a relay re-terminating DTLS towards us) …
        let relay_host = session_binding(FP_V, "SHA-256 99:88");
        assert!(matches!(
            check_host_proof(&signed, Some(&relay_host), true),
            HostProofCheck::Invalid(_)
        ));
        // … or ours does (the proof was made towards another viewer: H3).
        let other_viewer = session_binding("SHA-256 99:88", FP_H);
        assert!(matches!(
            check_host_proof(&signed, Some(&other_viewer), true),
            HostProofCheck::Invalid(_)
        ));
        // No session binding at all.
        assert!(matches!(
            check_host_proof(&signed, None, true),
            HostProofCheck::Invalid(_)
        ));
        // A viewer-role proof presented as the host's.
        let wrong_role = ack_of(proto::hello_ack_ok_signed(
            "h",
            0,
            host.public_key_bytes().to_vec(),
            host.access_proof(ProofRole::Viewer, &b).to_vec(),
            proto::VideoCodec::H264,
        ));
        assert!(matches!(
            check_host_proof(&wrong_role, binding, true),
            HostProofCheck::Invalid(_)
        ));
        // An unversioned (v2) proof is refused.
        let mut unversioned = signed.clone();
        unversioned.host_proof_alg = proto::ProofAlg::Unspecified as i32;
        assert!(matches!(
            check_host_proof(&unversioned, binding, true),
            HostProofCheck::Invalid(_)
        ));
        // Someone else's key under a real proof.
        let other = DeviceIdentity::generate().unwrap();
        let swapped = ack_of(proto::hello_ack_ok_signed(
            "h",
            0,
            other.public_key_bytes().to_vec(),
            host.access_proof(ProofRole::Host, &b).to_vec(),
            proto::VideoCodec::H264,
        ));
        assert!(matches!(
            check_host_proof(&swapped, binding, true),
            HostProofCheck::Invalid(_)
        ));
        // A key without a proof is as bad as no proof at all.
        let keyonly = ack_of(proto::hello_ack_ok_signed(
            "h",
            0,
            host.public_key_bytes().to_vec(),
            Vec::new(),
            proto::VideoCodec::H264,
        ));
        assert!(!check_host_proof(&keyonly, binding, true).accepts());
    }
}
