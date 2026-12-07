//! Resumable file transfer over the (reliable, ordered) control channel.
//!
//! Either peer may send a file. The flow is:
//!
//! 1. Sender emits [`FileOffer`](proto::FileOffer) (`transfer_id`, name, size).
//! 2. Receiver opens `<download_dir>/<name>.part`, and replies with
//!    [`FileAck`](proto::FileAck) at the byte offset it already has — `0` for a
//!    fresh transfer, or the length of an existing `.part` to **resume**.
//! 3. Sender streams [`FileChunk`](proto::FileChunk)s from that offset, keeping a
//!    bounded window of unacked bytes in flight; the receiver appends each chunk
//!    and periodically acks its new length (flow control + resume checkpoint).
//! 4. Sender emits [`FileComplete`](proto::FileComplete) with a SHA-256 prefix.
//!    The receiver verifies its own digest, renames `.part` → final, and reports
//!    [`FileEvent::Completed`].
//!
//! The data channel is reliable and ordered (SCTP), so chunks arrive in sequence
//! with no gaps — the receiver writes sequentially and the window is pure flow
//! control, not loss recovery.
//!
//! [`FileTransfers`] is single-threaded (lives on the session's control loop);
//! each outbound transfer runs on its own thread, paced by acks.

use rmd_protocol as proto;
use sha2::{Digest, Sha256};
use std::collections::HashMap;
use std::fs::{File, OpenOptions};
use std::io::{Read, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::mpsc::Sender;
use std::time::Duration;

/// Bytes per chunk. Kept well under the SCTP message ceiling.
const CHUNK: usize = 16 * 1024;
/// Max unacked bytes in flight (sender window).
const WINDOW: u64 = 1024 * 1024;
/// Receiver acks at least this often (bytes) to advance the window / checkpoint.
const ACK_EVERY: u64 = 256 * 1024;

/// Largest incoming file accepted by default (M1: a peer must not be able to
/// fill the disk).
pub const DEFAULT_MAX_INCOMING_BYTES: u64 = 4 * 1024 * 1024 * 1024;
/// Longest `transfer_id` / file name a peer may send.
const MAX_ID_LEN: usize = 128;
const MAX_NAME_LEN: usize = 255;
/// Largest single chunk (the sender uses [`CHUNK`]; a peer that sends more is
/// not ours).
const MAX_CHUNK_BYTES: usize = 1024 * 1024;

/// Configuration for received files.
#[derive(Clone, Debug)]
pub struct FileTransferConfig {
    /// Directory incoming files are written to.
    pub download_dir: PathBuf,
    /// Start writing an offered file at once (`true`) or hold the offer as a
    /// request until [`FileTransfers::accept`] / [`FileTransfers::reject`]
    /// (`false`, the default: a peer — a compromised or impersonated host
    /// included — must not be able to drop files into the download directory
    /// without consent). The headless host, whose peer is an authorized operator,
    /// sets `true`.
    pub auto_accept: bool,
    /// Largest file accepted; an offer above it is refused before anything is
    /// written. Default [`DEFAULT_MAX_INCOMING_BYTES`].
    pub max_size: u64,
}

impl Default for FileTransferConfig {
    fn default() -> Self {
        let dir = dirs_download_dir().unwrap_or_else(std::env::temp_dir);
        Self {
            download_dir: dir,
            auto_accept: false,
            max_size: DEFAULT_MAX_INCOMING_BYTES,
        }
    }
}

/// An event surfaced to the UI about a transfer.
#[derive(Clone, Debug)]
pub enum FileEvent {
    /// An incoming transfer was offered. With `auto_accept` it has started;
    /// otherwise it is a **request** the UI answers with
    /// [`FileTransfers::accept`] or [`FileTransfers::reject`] (nothing is written
    /// until then).
    Offered {
        transfer_id: String,
        name: String,
        size: u64,
    },
    /// Progress update (`transferred` of `total` bytes), either direction.
    Progress {
        transfer_id: String,
        transferred: u64,
        total: u64,
    },
    /// A transfer finished; `path` is set for received files.
    Completed {
        transfer_id: String,
        path: Option<PathBuf>,
    },
    /// A transfer failed or was cancelled.
    Failed { transfer_id: String, reason: String },
}

/// Shared state between the manager and an outbound send thread.
struct SendShared {
    /// Highest contiguous byte offset the receiver has acked.
    acked: AtomicU64,
    /// Set once the first ack (resume offset) has arrived.
    started: AtomicBool,
    /// Cancel signal.
    cancel: AtomicBool,
}

/// Receiver-side state for one active incoming transfer.
struct RecvState {
    file: File,
    part_path: PathBuf,
    final_path: PathBuf,
    written: u64,
    size: u64,
    last_ack: u64,
    hasher: Sha256,
}

type OutFn = Arc<dyn Fn(proto::Envelope) + Send + Sync>;

/// An offer held for the UI's decision (no file open yet).
#[derive(Clone, Debug)]
struct PendingOffer {
    name: String,
    size: u64,
}

/// Manages inbound and outbound file transfers for one session.
pub struct FileTransfers {
    out: OutFn,
    events: Sender<FileEvent>,
    cfg: FileTransferConfig,
    recvs: HashMap<String, RecvState>,
    /// Offers awaiting [`accept`](Self::accept) / [`reject`](Self::reject).
    pending: HashMap<String, PendingOffer>,
    sends: HashMap<String, Arc<SendShared>>,
    seq: u64,
}

/// Why an offered file name is not acceptable.
fn validate_name(name: &str) -> Result<(), String> {
    if name.is_empty() || name.len() > MAX_NAME_LEN {
        return Err("file name empty or too long".into());
    }
    if name.chars().any(|c| {
        c.is_control()
            || c == ':'
            || c == '"'
            || c == '<'
            || c == '>'
            || c == '|'
            || c == '?'
            || c == '*'
    }) {
        return Err("file name contains a control or reserved character".into());
    }
    // Windows reserved device names (any extension; case-insensitive).
    let stem = name.split('.').next().unwrap_or("").to_ascii_uppercase();
    const RESERVED: [&str; 4] = ["CON", "PRN", "AUX", "NUL"];
    let dev = RESERVED.contains(&stem.as_str())
        || ((stem.starts_with("COM") || stem.starts_with("LPT"))
            && stem.len() == 4
            && stem.as_bytes()[3].is_ascii_digit());
    if dev {
        return Err("file name is a reserved device name".into());
    }
    Ok(())
}

/// `dir/name`, or `dir/name (1).ext`, `(2)`, … — the first path that does not
/// exist (neither as the final file nor as a `.part`), so a received file never
/// overwrites one already there (M1).
fn unique_path(dir: &Path, name: &str) -> PathBuf {
    let candidate = dir.join(name);
    if !candidate.exists() && !with_ext(&candidate, "part").exists() {
        return candidate;
    }
    let (stem, ext) = match name.rfind('.') {
        Some(i) if i > 0 => (&name[..i], &name[i..]),
        _ => (name, ""),
    };
    for n in 1..10_000u32 {
        let c = dir.join(format!("{stem} ({n}){ext}"));
        if !c.exists() && !with_ext(&c, "part").exists() {
            return c;
        }
    }
    dir.join(format!("{stem} ({}){ext}", std::process::id()))
}

impl FileTransfers {
    /// Create a manager. `out` transmits an envelope to the peer; `events`
    /// receives progress/completion notifications for the UI.
    pub fn new(out: OutFn, events: Sender<FileEvent>, cfg: FileTransferConfig) -> Self {
        Self {
            out,
            events,
            cfg,
            recvs: HashMap::new(),
            pending: HashMap::new(),
            sends: HashMap::new(),
            seq: 0,
        }
    }

    /// Offers waiting for a decision: `(transfer_id, name, size)`.
    pub fn pending_offers(&self) -> Vec<(String, String, u64)> {
        self.pending
            .iter()
            .map(|(id, o)| (id.clone(), o.name.clone(), o.size))
            .collect()
    }

    /// Accept a held offer: open the `.part` and ack the sender. A no-op for an
    /// unknown id.
    pub fn accept(&mut self, transfer_id: &str) {
        let Some(offer) = self.pending.remove(transfer_id) else {
            return;
        };
        self.start_receiving(transfer_id, &offer.name, offer.size);
    }

    /// Decline a held offer: tell the sender and report `Failed` to the UI.
    pub fn reject(&mut self, transfer_id: &str) {
        if self.pending.remove(transfer_id).is_some() {
            (self.out)(proto::file_cancel(transfer_id, "declined by the receiver"));
            self.fail(transfer_id, "declined".into());
        }
    }

    /// Begin sending a local file. Returns the new `transfer_id`.
    pub fn send_file(&mut self, path: PathBuf) -> anyhow::Result<String> {
        let meta = std::fs::metadata(&path)?;
        let size = meta.len();
        let name = path
            .file_name()
            .map(|n| n.to_string_lossy().into_owned())
            .unwrap_or_else(|| "file".into());
        self.seq += 1;
        // transfer_id is unique without a clock: session-local counter + name.
        let transfer_id = format!("tx-{}-{}", self.seq, name);
        let mime = mime_for(&path);

        let shared = Arc::new(SendShared {
            acked: AtomicU64::new(0),
            started: AtomicBool::new(false),
            cancel: AtomicBool::new(false),
        });
        self.sends.insert(transfer_id.clone(), shared.clone());

        // Offer first; the receiver's FileAck unblocks the stream thread.
        (self.out)(proto::file_offer(&transfer_id, &name, size, mime));

        let out = self.out.clone();
        let events = self.events.clone();
        let tid = transfer_id.clone();
        std::thread::Builder::new()
            .name("rmd-filesend".into())
            .spawn(move || send_loop(path, tid, size, out, events, shared))
            .ok();

        Ok(transfer_id)
    }

    /// Handle an inbound file-transfer envelope. Returns `true` if it was one.
    pub fn handle(&mut self, payload: &proto::pb::envelope::Payload) -> bool {
        use proto::pb::envelope::Payload;
        match payload {
            Payload::FileOffer(o) => {
                self.on_offer(o);
                true
            }
            Payload::FileChunk(c) => {
                self.on_chunk(c);
                true
            }
            Payload::FileAck(a) => {
                self.on_ack(a);
                true
            }
            Payload::FileComplete(c) => {
                self.on_complete(c);
                true
            }
            Payload::FileCancel(c) => {
                self.on_cancel(c);
                true
            }
            _ => false,
        }
    }

    fn on_offer(&mut self, o: &proto::FileOffer) {
        // Bounds and name checks before anything touches the disk.
        if o.transfer_id.is_empty() || o.transfer_id.len() > MAX_ID_LEN {
            tracing::warn!("file offer with an empty or oversized transfer id; ignored");
            return;
        }
        if self.recvs.contains_key(&o.transfer_id) || self.pending.contains_key(&o.transfer_id) {
            tracing::warn!(transfer_id = ?o.transfer_id, "duplicate file offer; ignored");
            return;
        }
        let name = sanitize(&o.name);
        if let Err(why) = validate_name(&name) {
            (self.out)(proto::file_cancel(&o.transfer_id, &why));
            self.fail(&o.transfer_id, why);
            return;
        }
        if o.size > self.cfg.max_size {
            let why = format!(
                "file too large ({} bytes; this receiver accepts up to {})",
                o.size, self.cfg.max_size
            );
            (self.out)(proto::file_cancel(&o.transfer_id, &why));
            self.fail(&o.transfer_id, why);
            return;
        }
        if self.cfg.auto_accept {
            self.start_receiving(&o.transfer_id, &name, o.size);
        } else {
            // Hold it: nothing is created until the UI accepts.
            self.pending.insert(
                o.transfer_id.clone(),
                PendingOffer {
                    name: name.clone(),
                    size: o.size,
                },
            );
            let _ = self.events.send(FileEvent::Offered {
                transfer_id: o.transfer_id.clone(),
                name,
                size: o.size,
            });
        }
    }

    /// Open the `.part` for an accepted offer (resuming an existing one), record
    /// the receive state and ack the sender with the resume offset.
    fn start_receiving(&mut self, transfer_id: &str, name: &str, size: u64) {
        if let Err(e) = std::fs::create_dir_all(&self.cfg.download_dir) {
            self.fail(transfer_id, format!("mkdir: {e}"));
            return;
        }
        // Never overwrite: an existing final file pushes this one to `name (1)`.
        // A lone `.part` of the same name is a transfer to resume, so it is kept
        // as the target.
        let plain = self.cfg.download_dir.join(name);
        let final_path = if !plain.exists() && with_ext(&plain, "part").exists() {
            plain
        } else {
            unique_path(&self.cfg.download_dir, name)
        };
        let part_path = with_ext(&final_path, "part");
        let o_size = size;
        let o_transfer_id = transfer_id.to_string();
        let o_name = name.to_string();

        // Resume: if a .part exists, adopt its length as the start offset and
        // re-hash its contents so the final integrity check is correct.
        let mut hasher = Sha256::new();
        let existing = std::fs::metadata(&part_path).map(|m| m.len()).unwrap_or(0);
        let resume = existing.min(o_size);
        if resume > 0 {
            if let Ok(mut f) = File::open(&part_path) {
                let mut buf = vec![0u8; CHUNK];
                let mut left = resume;
                while left > 0 {
                    let want = (left as usize).min(buf.len());
                    match f.read(&mut buf[..want]) {
                        Ok(0) => break,
                        Ok(n) => {
                            hasher.update(&buf[..n]);
                            left -= n as u64;
                        }
                        Err(_) => break,
                    }
                }
            }
        }

        let file = match OpenOptions::new()
            .create(true)
            .read(true)
            .write(true)
            .truncate(false)
            .open(&part_path)
        {
            Ok(f) => f,
            Err(e) => {
                self.fail(&o_transfer_id, format!("open .part: {e}"));
                return;
            }
        };
        // Truncate any bytes past the resume point (partial/garbage tail).
        let _ = file.set_len(resume);
        let mut file = file;
        let _ = file.seek(SeekFrom::Start(resume));

        self.recvs.insert(
            o_transfer_id.clone(),
            RecvState {
                file,
                part_path,
                final_path,
                written: resume,
                size: o_size,
                last_ack: resume,
                hasher,
            },
        );
        if self.cfg.auto_accept {
            let _ = self.events.send(FileEvent::Offered {
                transfer_id: o_transfer_id.clone(),
                name: o_name,
                size: o_size,
            });
        }
        // Tell the sender where to start.
        (self.out)(proto::file_ack(&o_transfer_id, resume));
    }

    fn on_chunk(&mut self, c: &proto::FileChunk) {
        let Some(st) = self.recvs.get_mut(&c.transfer_id) else {
            return;
        };
        // Ordered channel: a chunk at our exact write cursor is expected. Ignore
        // duplicates (offset < written) and refuse gaps (offset > written).
        if c.offset != st.written {
            if c.offset < st.written {
                return; // duplicate/replayed after a resume ack
            }
            self.fail(&c.transfer_id, "chunk gap".into());
            return;
        }
        // Never write past the declared size (and never a chunk bigger than ours):
        // the offer's `size` is the cap the receiver agreed to.
        if c.data.len() > MAX_CHUNK_BYTES
            || st.written.saturating_add(c.data.len() as u64) > st.size
        {
            let part = st.part_path.clone();
            self.recvs.remove(&c.transfer_id);
            let _ = std::fs::remove_file(&part);
            (self.out)(proto::file_cancel(
                &c.transfer_id,
                "chunk exceeds the offered size",
            ));
            self.fail(&c.transfer_id, "chunk exceeds the offered size".into());
            return;
        }
        if st.file.write_all(&c.data).is_err() {
            self.fail(&c.transfer_id, "write".into());
            return;
        }
        st.hasher.update(&c.data);
        st.written += c.data.len() as u64;
        let (written, size, last_ack) = (st.written, st.size, st.last_ack);
        let _ = self.events.send(FileEvent::Progress {
            transfer_id: c.transfer_id.clone(),
            transferred: written,
            total: size,
        });
        if written - last_ack >= ACK_EVERY || written == size {
            if let Some(st) = self.recvs.get_mut(&c.transfer_id) {
                st.last_ack = written;
            }
            (self.out)(proto::file_ack(&c.transfer_id, written));
        }
    }

    fn on_complete(&mut self, c: &proto::FileComplete) {
        let Some(st) = self.recvs.remove(&c.transfer_id) else {
            return;
        };
        let _ = st.file.sync_all();
        if st.written != st.size {
            self.fail(&c.transfer_id, "short transfer".into());
            let _ = std::fs::remove_file(&st.part_path);
            return;
        }
        let digest: [u8; 32] = st.hasher.finalize().into();
        // Full 32-byte SHA-256 (a public integrity digest, not a MAC).
        if digest.as_slice() != c.sha256.as_slice() {
            self.fail(&c.transfer_id, "integrity check failed".into());
            let _ = std::fs::remove_file(&st.part_path);
            return;
        }
        // The final name was chosen free at offer time; if something appeared
        // there meanwhile, pick the next free name rather than overwrite it.
        let final_path = if st.final_path.exists() {
            let dir = st.final_path.parent().unwrap_or(Path::new("."));
            let name = st
                .final_path
                .file_name()
                .map(|n| n.to_string_lossy().into_owned())
                .unwrap_or_else(|| "file".into());
            unique_path(dir, &name)
        } else {
            st.final_path.clone()
        };
        if let Err(e) = std::fs::rename(&st.part_path, &final_path) {
            self.fail(&c.transfer_id, format!("finalize: {e}"));
            return;
        }
        let _ = self.events.send(FileEvent::Completed {
            transfer_id: c.transfer_id.clone(),
            path: Some(final_path),
        });
    }

    fn on_ack(&mut self, a: &proto::FileAck) {
        if let Some(shared) = self.sends.get(&a.transfer_id) {
            shared.acked.store(a.offset, Ordering::Release);
            shared.started.store(true, Ordering::Release);
        }
    }

    fn on_cancel(&mut self, c: &proto::FileCancel) {
        if let Some(shared) = self.sends.remove(&c.transfer_id) {
            shared.cancel.store(true, Ordering::Release);
        }
        // Keep any .part for a future resume rather than deleting it.
        self.recvs.remove(&c.transfer_id);
        self.pending.remove(&c.transfer_id);
        self.fail(&c.transfer_id, c.reason.clone());
    }

    /// Cancel an in-flight transfer we initiated or are receiving.
    pub fn cancel(&mut self, transfer_id: &str, reason: &str) {
        if let Some(shared) = self.sends.remove(transfer_id) {
            shared.cancel.store(true, Ordering::Release);
        }
        self.recvs.remove(transfer_id);
        self.pending.remove(transfer_id);
        (self.out)(proto::file_cancel(transfer_id, reason));
    }

    fn fail(&self, transfer_id: &str, reason: String) {
        tracing::warn!(%transfer_id, %reason, "file transfer failed");
        let _ = self.events.send(FileEvent::Failed {
            transfer_id: transfer_id.to_string(),
            reason,
        });
    }
}

/// Outbound stream loop: waits for the resume ack, then sends chunks within the
/// window until the whole file is acked, and finishes with `FileComplete`.
fn send_loop(
    path: PathBuf,
    transfer_id: String,
    size: u64,
    out: OutFn,
    events: Sender<FileEvent>,
    shared: Arc<SendShared>,
) {
    // Compute the whole-file digest up front (a single extra read) so the
    // completion prefix is correct even when the receiver resumes mid-file.
    let digest = match hash_file(&path) {
        Ok(d) => d,
        Err(e) => {
            tracing::warn!(error=%e, "hash file for transfer failed");
            return;
        }
    };

    let mut file = match File::open(&path) {
        Ok(f) => f,
        Err(e) => {
            tracing::warn!(error=%e, "open file for transfer failed");
            return;
        }
    };

    // Wait for the receiver's first ack (the resume offset).
    while !shared.started.load(Ordering::Acquire) {
        if shared.cancel.load(Ordering::Acquire) {
            return;
        }
        std::thread::sleep(Duration::from_millis(5));
    }
    let mut next = shared.acked.load(Ordering::Acquire);
    if file.seek(SeekFrom::Start(next)).is_err() {
        return;
    }

    let mut buf = vec![0u8; CHUNK];
    loop {
        if shared.cancel.load(Ordering::Acquire) {
            return;
        }
        let acked = shared.acked.load(Ordering::Acquire);

        if next >= size {
            // All bytes sent; wait for the final ack, then complete.
            if acked >= size {
                (out)(proto::file_complete(&transfer_id, digest));
                let _ = events.send(FileEvent::Completed {
                    transfer_id: transfer_id.clone(),
                    path: None,
                });
                return;
            }
            std::thread::sleep(Duration::from_millis(4));
            continue;
        }

        // Respect the receiver's window.
        if next.saturating_sub(acked) >= WINDOW {
            std::thread::sleep(Duration::from_millis(2));
            continue;
        }

        let want = ((size - next) as usize).min(CHUNK);
        match file.read(&mut buf[..want]) {
            Ok(0) => return,
            Ok(n) => {
                (out)(proto::file_chunk(&transfer_id, next, buf[..n].to_vec()));
                next += n as u64;
                let _ = events.send(FileEvent::Progress {
                    transfer_id: transfer_id.clone(),
                    transferred: next,
                    total: size,
                });
            }
            Err(e) => {
                tracing::warn!(error=%e, "read during transfer failed");
                return;
            }
        }
    }
}

fn hash_file(path: &Path) -> std::io::Result<[u8; 32]> {
    let mut f = File::open(path)?;
    let mut hasher = Sha256::new();
    let mut buf = vec![0u8; CHUNK];
    loop {
        let n = f.read(&mut buf)?;
        if n == 0 {
            break;
        }
        hasher.update(&buf[..n]);
    }
    Ok(hasher.finalize().into())
}

fn mime_for(path: &Path) -> String {
    match path.extension().and_then(|e| e.to_str()) {
        Some("txt") => "text/plain",
        Some("png") => "image/png",
        Some("jpg") | Some("jpeg") => "image/jpeg",
        Some("pdf") => "application/pdf",
        Some("zip") => "application/zip",
        _ => "application/octet-stream",
    }
    .to_string()
}

/// Strip path separators from an offered filename so a peer can't write outside
/// the download directory.
fn sanitize(name: &str) -> String {
    let base = name.rsplit(['/', '\\']).next().unwrap_or(name);
    let base = base.trim_matches('.');
    if base.is_empty() {
        "file".into()
    } else {
        base.to_string()
    }
}

fn with_ext(path: &Path, ext: &str) -> PathBuf {
    let mut s = path.to_path_buf().into_os_string();
    s.push(".");
    s.push(ext);
    PathBuf::from(s)
}

/// Best-effort `~/Downloads` (or `$HOME/Downloads`) without pulling in the
/// `dirs` crate.
fn dirs_download_dir() -> Option<PathBuf> {
    let home = std::env::var_os("HOME").map(PathBuf::from)?;
    let dl = home.join("Downloads");
    if dl.is_dir() { Some(dl) } else { Some(home) }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::mpsc;

    fn payload(len: usize) -> Vec<u8> {
        (0..len as u32)
            .map(|i| (i.wrapping_mul(31).wrapping_add(7)) as u8)
            .collect()
    }

    /// Drive a full send→receive between two managers wired to each other by a
    /// pair of envelope queues, and verify the received file matches byte-for-byte.
    #[test]
    fn transfer_roundtrip() {
        let dir = std::env::temp_dir().join(format!("rmd-xfer-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let src = dir.join("payload.bin");
        let content = payload(700_000); // ~700 KiB spans many chunks + windows
        std::fs::write(&src, &content).unwrap();
        let recv_dir = dir.join("downloads");

        let (to_recv_tx, to_recv_rx) = mpsc::channel::<proto::Envelope>();
        let (to_send_tx, to_send_rx) = mpsc::channel::<proto::Envelope>();
        let (ev_send_tx, _ev_send_rx) = mpsc::channel();
        let (ev_recv_tx, ev_recv_rx) = mpsc::channel();

        let sender_out: OutFn = Arc::new(move |e| {
            let _ = to_recv_tx.send(e);
        });
        let receiver_out: OutFn = Arc::new(move |e| {
            let _ = to_send_tx.send(e);
        });

        let mut sender = FileTransfers::new(sender_out, ev_send_tx, FileTransferConfig::default());
        let mut receiver = FileTransfers::new(
            receiver_out,
            ev_recv_tx,
            FileTransferConfig {
                download_dir: recv_dir.clone(),
                auto_accept: true,
                ..Default::default()
            },
        );

        let tid = sender.send_file(src.clone()).unwrap();
        assert!(tid.contains("payload.bin"));

        let mut completed_path = None;
        for _ in 0..500_000 {
            let mut progressed = false;
            while let Ok(env) = to_recv_rx.try_recv() {
                if let Some(p) = env.payload {
                    receiver.handle(&p);
                    progressed = true;
                }
            }
            while let Ok(env) = to_send_rx.try_recv() {
                if let Some(p) = env.payload {
                    sender.handle(&p);
                    progressed = true;
                }
            }
            while let Ok(ev) = ev_recv_rx.try_recv() {
                match ev {
                    FileEvent::Completed { path, .. } => completed_path = path,
                    FileEvent::Failed { reason, .. } => panic!("transfer failed: {reason}"),
                    _ => {}
                }
            }
            if completed_path.is_some() {
                break;
            }
            if !progressed {
                std::thread::sleep(Duration::from_millis(1));
            }
        }

        let path = completed_path.expect("transfer did not complete");
        assert_eq!(std::fs::read(&path).unwrap(), content, "content mismatch");
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// A receiver dropped mid-transfer leaves a `.part`; a fresh receiver given
    /// the same offer must ack at the partial length and finish correctly.
    #[test]
    fn resume_from_partial() {
        let dir = std::env::temp_dir().join(format!("rmd-resume-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let recv_dir = dir.join("downloads");
        let content = payload(400_000);
        let size = content.len() as u64;
        let digest: [u8; 32] = Sha256::digest(&content).into();
        let tid = "tx-1-file.bin";
        let name = "file.bin";

        let feed_chunks = |mgr: &mut FileTransfers, from: u64, to: u64| {
            let mut off = from;
            while off < to {
                let n = ((to - off) as usize).min(CHUNK);
                let end = off as usize + n;
                let env = proto::file_chunk(tid, off, content[off as usize..end].to_vec());
                mgr.handle(&env.payload.unwrap());
                off += n as u64;
            }
            off
        };

        // Receiver #1: accept the offer, take the first ~150 KiB, then drop.
        let stop = (size / 3 / CHUNK as u64) * CHUNK as u64; // chunk-aligned
        let partial;
        {
            let (out_tx, _out_rx) = mpsc::channel::<proto::Envelope>();
            let (ev_tx, _ev_rx) = mpsc::channel();
            let out: OutFn = Arc::new(move |e| {
                let _ = out_tx.send(e);
            });
            let mut r1 = FileTransfers::new(
                out,
                ev_tx,
                FileTransferConfig {
                    download_dir: recv_dir.clone(),
                    auto_accept: true,
                    ..Default::default()
                },
            );
            let offer = proto::file_offer(tid, name, size, "application/octet-stream");
            r1.handle(&offer.payload.unwrap());
            partial = feed_chunks(&mut r1, 0, stop);
        }
        let part = recv_dir.join("file.bin.part");
        assert_eq!(std::fs::metadata(&part).unwrap().len(), partial);

        // Receiver #2: same offer must resume at `partial`.
        let (out_tx, out_rx) = mpsc::channel::<proto::Envelope>();
        let (ev_tx, ev_rx) = mpsc::channel();
        let out: OutFn = Arc::new(move |e| {
            let _ = out_tx.send(e);
        });
        let mut r2 = FileTransfers::new(
            out,
            ev_tx,
            FileTransferConfig {
                download_dir: recv_dir.clone(),
                auto_accept: true,
                ..Default::default()
            },
        );
        let offer = proto::file_offer(tid, name, size, "application/octet-stream");
        r2.handle(&offer.payload.unwrap());

        // Its first outgoing envelope is the resume ack at `partial`.
        let ack = out_rx.recv().unwrap();
        match ack.payload.unwrap() {
            proto::pb::envelope::Payload::FileAck(a) => {
                assert_eq!(a.offset, partial, "did not resume at partial length")
            }
            other => panic!("expected FileAck, got {other:?}"),
        }

        feed_chunks(&mut r2, partial, size);
        let complete = proto::file_complete(tid, digest);
        r2.handle(&complete.payload.unwrap());

        let mut final_path = None;
        while let Ok(ev) = ev_rx.try_recv() {
            match ev {
                FileEvent::Completed { path, .. } => final_path = path,
                FileEvent::Failed { reason, .. } => panic!("resume failed: {reason}"),
                _ => {}
            }
        }
        let path = final_path.expect("resume did not complete");
        assert_eq!(
            std::fs::read(&path).unwrap(),
            content,
            "resumed content mismatch"
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// A receiver with its own output queue and event channel in `dir`.
    fn receiver(
        dir: &Path,
        auto_accept: bool,
        max_size: u64,
    ) -> (
        FileTransfers,
        mpsc::Receiver<proto::Envelope>,
        mpsc::Receiver<FileEvent>,
    ) {
        let (out_tx, out_rx) = mpsc::channel::<proto::Envelope>();
        let (ev_tx, ev_rx) = mpsc::channel();
        let out: OutFn = Arc::new(move |e| {
            let _ = out_tx.send(e);
        });
        let r = FileTransfers::new(
            out,
            ev_tx,
            FileTransferConfig {
                download_dir: dir.to_path_buf(),
                auto_accept,
                max_size,
            },
        );
        (r, out_rx, ev_rx)
    }

    fn payload_of(env: proto::Envelope) -> proto::pb::envelope::Payload {
        env.payload.unwrap()
    }

    fn fresh_dir(tag: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!("rmd-xfer-{tag}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        dir
    }

    /// M1: a chunk that would run past the offered size is refused before it is
    /// written, the `.part` is removed and the sender is told.
    #[test]
    fn chunk_past_the_offered_size_is_refused_without_writing() {
        let dir = fresh_dir("overrun");
        let (mut r, out_rx, ev_rx) = receiver(&dir, true, u64::MAX);
        r.handle(&payload_of(proto::file_offer(
            "t1",
            "small.bin",
            1,
            "application/octet-stream",
        )));
        let _ack = out_rx.recv().unwrap();
        // 1 MiB at offset 0 for a 1-byte file.
        r.handle(&payload_of(proto::file_chunk(
            "t1",
            0,
            vec![7u8; 1024 * 1024],
        )));
        let failed = std::iter::from_fn(|| ev_rx.try_recv().ok())
            .any(|e| matches!(e, FileEvent::Failed { reason, .. } if reason.contains("exceeds")));
        assert!(failed, "the transfer fails");
        assert!(matches!(
            payload_of(out_rx.recv().unwrap()),
            proto::pb::envelope::Payload::FileCancel(_)
        ));
        assert!(!dir.join("small.bin.part").exists(), ".part removed");
        assert!(!dir.join("small.bin").exists());
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// M1: an offer above the configured maximum is refused before anything is
    /// created; one with a hostile name likewise.
    #[test]
    fn oversized_or_badly_named_offers_are_refused_before_any_write() {
        let dir = fresh_dir("refuse");
        let (mut r, out_rx, ev_rx) = receiver(&dir, true, 1024);
        r.handle(&payload_of(proto::file_offer(
            "big",
            "big.bin",
            2048,
            "application/octet-stream",
        )));
        for name in [
            "a:b.txt", "con.txt", "COM1", "x\u{7}y", "LPT9.log", "a|b", "a?b", "a*b",
        ] {
            r.handle(&payload_of(proto::file_offer(
                name,
                name,
                10,
                "application/octet-stream",
            )));
        }
        // Too-long transfer id / name.
        r.handle(&payload_of(proto::file_offer(
            "i".repeat(200),
            "ok.txt",
            10,
            "x",
        )));
        r.handle(&payload_of(proto::file_offer(
            "longname",
            "n".repeat(300),
            10,
            "x",
        )));
        let entries: Vec<_> = std::fs::read_dir(&dir).unwrap().collect();
        assert!(entries.is_empty(), "nothing written: {entries:?}");
        let mut cancels = 0;
        while let Ok(env) = out_rx.try_recv() {
            if matches!(
                env.payload,
                Some(proto::pb::envelope::Payload::FileCancel(_))
            ) {
                cancels += 1;
            }
        }
        assert!(
            cancels >= 10,
            "each refused offer cancels the sender: {cancels}"
        );
        let fails = std::iter::from_fn(|| ev_rx.try_recv().ok())
            .filter(|e| matches!(e, FileEvent::Failed { .. }))
            .count();
        assert!(fails >= 10);
        // The valid names still pass validation.
        for name in [
            "report.pdf",
            "photo (1).jpg",
            "console.txt",
            "comm.txt",
            "lptx",
        ] {
            assert!(validate_name(name).is_ok(), "{name}");
        }
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// M1: without `auto_accept` an offer is held — no `.part`, no ack — until the
    /// UI accepts (ack, file opened) or rejects (cancel to the sender).
    #[test]
    fn offers_wait_for_consent_unless_auto_accept() {
        let dir = fresh_dir("consent");
        let (mut r, out_rx, ev_rx) = receiver(&dir, false, u64::MAX);
        r.handle(&payload_of(proto::file_offer(
            "t1",
            "doc.txt",
            3,
            "text/plain",
        )));
        assert!(matches!(ev_rx.try_recv(), Ok(FileEvent::Offered { .. })));
        assert!(out_rx.try_recv().is_err(), "no ack before consent");
        assert!(
            !dir.join("doc.txt.part").exists(),
            "nothing opened before consent"
        );
        assert_eq!(r.pending_offers().len(), 1);
        // A chunk before consent is ignored (no receive state).
        r.handle(&payload_of(proto::file_chunk("t1", 0, b"abc".to_vec())));
        assert!(!dir.join("doc.txt.part").exists());

        r.accept("t1");
        assert!(matches!(
            payload_of(out_rx.recv().unwrap()),
            proto::pb::envelope::Payload::FileAck(a) if a.offset == 0
        ));
        assert!(dir.join("doc.txt.part").exists());

        // A second offer, declined.
        r.handle(&payload_of(proto::file_offer(
            "t2",
            "nope.txt",
            3,
            "text/plain",
        )));
        r.reject("t2");
        assert!(matches!(
            payload_of(out_rx.recv().unwrap()),
            proto::pb::envelope::Payload::FileCancel(c) if c.transfer_id == "t2"
        ));
        assert!(r.pending_offers().is_empty());
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// M1: a received file never overwrites an existing one; it lands beside it
    /// as `name (1).ext`.
    #[test]
    fn received_file_never_overwrites_an_existing_one() {
        let dir = fresh_dir("noclobber");
        std::fs::write(dir.join("installer.sh"), b"the real one").unwrap();
        let (mut r, out_rx, ev_rx) = receiver(&dir, true, u64::MAX);
        let data = b"malicious".to_vec();
        let digest: [u8; 32] = Sha256::digest(&data).into();
        r.handle(&payload_of(proto::file_offer(
            "t1",
            "installer.sh",
            data.len() as u64,
            "text/plain",
        )));
        let _ = out_rx.recv().unwrap();
        r.handle(&payload_of(proto::file_chunk("t1", 0, data.clone())));
        r.handle(&payload_of(proto::file_complete("t1", digest)));
        let completed = std::iter::from_fn(|| ev_rx.try_recv().ok()).find_map(|e| match e {
            FileEvent::Completed { path, .. } => path,
            _ => None,
        });
        let path = completed.expect("completed");
        assert_eq!(path, dir.join("installer (1).sh"));
        assert_eq!(
            std::fs::read(dir.join("installer.sh")).unwrap(),
            b"the real one"
        );
        assert_eq!(std::fs::read(&path).unwrap(), data);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn sanitize_blocks_traversal() {
        assert_eq!(sanitize("../../etc/passwd"), "passwd");
        assert_eq!(sanitize("/abs/evil"), "evil");
        assert_eq!(sanitize("plain.txt"), "plain.txt");
        assert_eq!(sanitize(".."), "file");
    }
}
