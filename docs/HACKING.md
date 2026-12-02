# HACKING — ReachMyDevice developer guide

## Prerequisites
- Rust (pinned in `rust-toolchain.toml`). **No `protoc` needed** — the default build is pure
  Rust (the protobuf schema compiles with `protox`; see README.md).
- macOS 13+ for the spike. Grant **Screen Recording** + **Accessibility** (see `macos-permissions.md`).

## Clone
A plain `git clone` is enough: there are no submodules. The WebRTC engine is the
[`rtci`](https://crates.io/crates/rtci) crate from crates.io, locked by `Cargo.lock`
(it replaced the vendored `third_party/webrtc-rs-rtc` submodule). An old checkout may
still have an untracked `third_party/` directory left over; it can be deleted.

## Layout
- `crates/` — shared libraries (`protocol`, `transport`, `capture`, `codec`, `input`, `session`).
- `apps/` — binaries: `host`, `viewer`, `signal-dev`, `rendezvous`, `web-viewer`.
- `docs/` — architecture, decisions (ADRs), permissions, threat model, deployment.

## Common commands
```sh
cargo build                       # build everything
cargo test -p rmd-protocol  # test one crate
cargo clippy --all-targets --all-features
cargo fmt --all
# Fuzzing (needs nightly + `cargo install cargo-fuzz`):
cd fuzz && cargo +nightly fuzz run protocol_decode   # or filexfer_handle / relay_frame
RUST_LOG=debug cargo run -p rmd-host    # run host with debug logs
```

## Transport (sans-IO `rtci`)
`crates/transport` is built on [`rtci`](https://github.com/Brainwires/rtci) (sans-IO, crates.io), the
successor of the `Brainwires/webrtc-rs-rtc` fork. Sockets, timers and STUN/TURN gathering are
`rtci-stream-driver`'s `PeerDriver`, run on a current-thread tokio runtime on the transport thread; all
rtci use is in `crates/transport/src/driver.rs`, whose tests run whole sessions on the driver's
`MockRuntime` (virtual time, in-memory network). See `docs/decisions.md`
ADR-0003. Reference examples live in the rtci repository under `examples/`.

## Spike run (two LAN machines)
1. On both machines: `cargo build --release`.
2. Start `signal-dev` on one machine (rendezvous stand-in).
3. Start `rmd-host` on machine A; `rmd-viewer` on machine B; they exchange SDP/ICE via signal-dev.
4. Grant macOS permissions when prompted. Confirm live screen + remote control; read latency logs.

## Logging & debug bundles
Structured logging via `tracing`. `RUST_LOG` controls verbosity. Debug-bundle export: Phase 5.
