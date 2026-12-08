# `unsafe` audit — ReachMyDevice

Inventory of every `unsafe` block in the workspace (the `grep -rn unsafe crates apps`
of 2026-12-07) with the reason each is sound. The network-facing transport, the
protocol parsers and the rendezvous contain **no** `unsafe`; the sites are OS and
FFI calls at the edges. Counts are `unsafe` tokens per file, SAFETY comments included.

| File | Sites | What | Status |
|---|---|---|---|
| `crates/capture/src/mac.rs` | 44 | ScreenCaptureKit FFI (section 1 below) | reviewed, length-guarded |
| `crates/input/src/x11_session.rs` | 2 | `export_to_env`: `std::env::set_var` of the discovered `DISPLAY` / `XAUTHORITY` (an `unsafe fn` plus its block) | sound: called only before any thread exists (see 2) |
| `apps/host/src/main.rs` | 1 | the call to `export_to_env` at the top of `main` | single-threaded at that point (see 2) |
| `apps/host/src/register.rs` | 4 | `rmdd register`'s echo-off password prompt: a zeroed `libc::termios`, `tcgetattr` / `tcsetattr` on the open `/dev/tty` descriptor, and the restoring `tcsetattr` in the guard's `Drop` | trivially bounded: plain-old-data out-parameter, descriptor outlives the guard |
| `crates/session/src/power.rs` | 7 | IOKit `IOPMAssertion*` + `CFString` FFI (macOS), `SetThreadExecutionState` (Windows) | trivially bounded |
| `crates/session/src/agent.rs` | 4 | `libc::getuid` (×3) and the agent's process-setup libc call | trivially bounded |
| `crates/session/src/rendezvous.rs` | 7 | `getrlimit` + `fcntl(F_GETFD/F_SETFD)` loop before the self-exec, and its test's `pipe`/`fcntl`/`write`/`read`/`close` | bounded; replaced `close()` (see 3) |
| `crates/session/src/settings.rs` | 1 | `libc::flock` on the settings lock file | trivially bounded |
| `crates/session/src/broker.rs` | 1 | `libc::getpwnam` to resolve greeter uids at startup | reads one field of a static buffer, single-threaded |

Every other crate and file — `transport`, `protocol`, `codec`, `ipc`, `entitlement`,
`capture/src/linux.rs`, the rest of `input`, the rendezvous and the other apps —
contains **zero** `unsafe` (input uses safe
`core-graphics`/`x11rb` wrappers; codec's C interop lives inside `openh264`/`audiopus`;
audio playback uses `cpal`).

## 1. `crates/capture/src/mac.rs` (ScreenCaptureKit)

### objc2 class plumbing (majority of the lines)
`define_class!` for `StreamOutput` (video) and `AudioStreamOutput` (audio):
`unsafe impl NSObjectProtocol/SCStreamOutput/SCStreamDelegate`, the
`#[unsafe(method(...))]` selectors, and `msg_send![super(this), init]`. These are
ABI-correctness declarations, not memory operations. Low risk; correctness rests on
matching the ScreenCaptureKit protocol signatures, which the `objc2-screen-capture-kit`
bindings type-check.

### `unsafe impl Send for SendContent`
Transfers a `Retained<SCShareableContent>` from the completion-handler thread to the
caller over a channel. **Sound because** `SCShareableContent` is an immutable snapshot
that ScreenCaptureKit permits reading (`displays`/`windows`) from any thread; the value
is only read after transfer. Documented at the definition.

### Raw-pointer buffer extraction — the highest-value spots (hardened)
Two `slice::from_raw_parts` over OS-owned memory. Both **guard the length derived
from OS-supplied values** before constructing the slice, and copy out immediately so
the slice never outlives the lock/retain:

- **Video** (`handle_sample_buffer`): after `CVPixelBufferLockBaseAddress`, the length
  is `bytes_per_row.checked_mul(height)` and the frame is dropped unless the base is
  non-null, dimensions are non-zero, and `len ∈ (0, MAX_FRAME_BYTES]` (512 MiB). The
  matching `CVPixelBufferUnlockBaseAddress` runs on every path.
- **Audio** (`handle_audio`): `CMSampleBufferGetAudioBufferListWithRetainedBlockBuffer`
  hands back a +1-retained `CMBlockBuffer`, taken with `Retained::from_raw` so it's
  released on drop. `mData` is read as `byte_size / 4` `f32`s only after checking the
  pointer is non-null and `byte_size ∈ (0, MAX_AUDIO_BYTES]` (8 MiB); the samples are
  copied into an owned `Vec` while `_block` is alive.

### Other FFI
`SCShareableContent`/`SCStream` setup, `Retained::retain`,
`startCaptureWithCompletionHandler`, `error.as_ref()`: standard ScreenCaptureKit
lifecycle calls with null-checks where the API may return null. No raw slice/pointer
arithmetic.

## 2. X session discovery: environment mutation only before threads (L6, fixed)
`std::env::set_var` / `remove_var` are `unsafe` in edition 2024 because `getenv` on
another thread races them (undefined behaviour per the Rust docs). The X11 capture
backend used to `set_var` candidate `DISPLAY` / `XAUTHORITY` values while probing for the
session — at capture start, long after the runtime, TLS, DNS and `tracing` threads exist
(security review L6). Now `rmd_input::x11_session` probes without touching the
environment: it passes the display string to x11rb's parser and the
`MIT-MAGIC-COOKIE-1` it reads from the candidate Xauthority file to
`RustConnection::connect_to_stream_with_auth_info`; capture and the XTEST injector both
dial through it. The one remaining `set_var` is `export_to_env`, an `unsafe fn` whose
contract is "before any thread exists", called once at the top of `rmdd`'s `main` (after
argument parsing, before any runtime or thread) so libraries that read the variables
themselves (arboard's X11 clipboard) find the session too. Test:
`x11_session::tests::probing_a_session_does_not_touch_the_environment`.

## 3. `crates/session/src/rendezvous.rs`: preparing the self-exec
`mark_inherited_fds_cloexec` iterates `3..RLIMIT_NOFILE` (capped) calling
`fcntl(F_GETFD)` / `fcntl(F_SETFD, flags | FD_CLOEXEC)`: EBADF on an unused slot is
ignored, and `F_SETFD` changes only the descriptor flag, never the open file, so the
running threads (tokio drivers, signal self-pipes, libdispatch) are untouched. Its
predecessor `close_inherited_fds` **closed** those descriptors under live threads: an
`EXC_GUARD` crash on macOS on every TURN refresh and watchdog trip (readiness audit
1.2), fixed in this version. The test opens a pipe, marks, and checks the pipe and a
tokio runtime still work.

## Fuzzing
The untrusted-input parsers are fuzzed (libFuzzer targets under `fuzz/`:
`protocol_decode`, `filexfer_handle`, `relay_frame`) and guarded by stable
`fuzz_smoke` / `*_fuzz_smoke` tests that run in normal CI. See `.github/workflows/ci.yml`.

## Residual
The `mac.rs` FFI is the primary target for the external audit (Workstream G). The one
soundness problem is item 2. No `unsafe` exists in the network-facing transport or the
parsers themselves. The C code that *does* process remote input is OpenH264 (the native
viewer's decoder, see the threat model A6) and, behind the opt-in `audio` feature,
libopus.
