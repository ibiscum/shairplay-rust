# Shairplay-Rust Purpose and Flow

This repository contains the shairplay-rust codebase: a pure Rust AirPlay receiver library that supports classic AirPlay (AP1) and AirPlay 2 (AP2), including audio and optional video/HLS feature paths.

## Purpose

Primary goals of this repository:

- Provide a clean-room AirPlay receiver implementation in safe Rust.
- Expose a library-first API so applications can embed AirPlay receive capabilities.
- Support AP1 and AP2 protocol paths, with audio output exposed as `f32` interleaved PCM.
- Keep protocol, crypto, codec, transport, and app-facing APIs modular and testable.

## Repository Layout

Top-level areas and why they exist:

- `src/`: Core library code.
- `docs/`: Protocol notes and release process documentation.
- `tests/`: Integration and unit coverage for end-to-end protocol behavior and core primitives.
- `examples/`: Runnable sample applications (for example, local audio output player).
- `fuzz/`: Fuzz targets for parser and transport robustness.
- `scripts/`: Release verification and repo guardrail scripts.
- `AP1-STATUS.md` / `AP2-STATUS.md`: top-level implementation status references.

Key source modules under `src/`:

- `lib.rs`: Public API exports and crate-level docs.
- `raop/`: AirPlay server lifecycle, RTSP handlers, RTP stream handling, AP1/AP2 connection logic.
- `net/`: TCP/HTTP server plumbing, mDNS registration, and protocol diagnostics.
- `proto/`: HTTP/RTSP parsing, SDP, Digest auth, and protocol data formats.
- `crypto/`: RSA, pairing, FairPlay-related cryptography, transport ciphers, and TLV utilities.
- `codec/`: ALAC/AAC decode and optional resample support.
- `error.rs`: Error types mapped across protocol and server layers.

## Runtime Flow (High-Level)

Typical startup and stream lifecycle:

1. Application builds a `RaopServer` through `RaopServer::builder()` and provides an `AudioHandler`.
2. Server starts listeners and publishes discovery records (AirPlay/RAOP mDNS).
3. Sender discovers receiver and opens RTSP control connection.
4. Handlers negotiate authentication and session setup (AP1/AP2-specific path).
5. Stream transport starts:
	- AP1: classic RTP (ALAC/L16, optional encryption).
	- AP2: buffered/realtime channels with AP2 crypto and timing behavior.
6. Audio is decoded and converted to library output format (`f32` interleaved PCM).
7. `AudioHandler::audio_init` creates a session; `AudioSession::audio_process` receives sample frames.
8. Teardown/flush/metadata/control events flow through the same RAOP connection state.

## AP1 and AP2 Path Split

- AP1 mode focuses on classic RAOP negotiation and transport formats.
- AP2 mode adds pairing, encrypted RTSP transport, buffered audio behavior, and AP2 state.
- Both paths converge to the same application-facing audio callback model.

## Feature Flags and Gated Modules

Feature definitions live in `[features]` in `Cargo.toml`:

- `default = ["fairplay"]`
- `fairplay`
- `pipewire-auth-setup-compat`
- `diagnostic-headers`
- `dangerous-raw-headers` (implies `diagnostic-headers`)
- `resample`
- `ap2` (implies `resample`)
- `video` (implies `ap2`)
- `hls` (implies `video`)

Primary module gating in `src/`:

- `fairplay`:
  - Default-on path for FairPlay crypto in `src/crypto/fairplay.rs` (wired by build feature and runtime capability surface).
- `pipewire-auth-setup-compat`:
  - `src/raop/auth_setup.rs`
  - integration compatibility matrix under `tests/integration/auth_setup/enabled.rs`
- `diagnostic-headers`:
  - `src/net/protocol_diagnostics.rs`
  - `HeaderDiagnostics` re-export in `src/lib.rs`
- `dangerous-raw-headers`:
  - extends diagnostics behavior in `src/net/protocol_diagnostics.rs` (debug/assertion-focused raw header visibility)
- `resample`:
  - `src/codec/resample.rs`
- `ap2`:
  - `src/raop/audio_pipeline.rs`
  - `src/raop/buffered_audio.rs`
  - `src/raop/handlers_ap2.rs`
  - `src/raop/realtime_audio.rs`
  - `src/net/features.rs`
  - `src/net/ptp.rs`
  - `src/crypto/chacha_transport.rs`
  - `src/crypto/pairing_homekit.rs`
  - `src/crypto/tlv.rs`
- `video`:
  - `src/raop/video.rs`
  - `src/raop/video_stream.rs`
  - `src/crypto/video_cipher.rs`
  - `src/crypto/video_key.rs`
- `hls`:
  - `src/raop/hls.rs`
  - `src/raop/handlers_hls.rs`

## Developer Workflow

Expected day-to-day flow in this repository:

1. Implement or modify code in `src/`.
2. Add or update tests in `tests/` (and module tests where appropriate).
3. Run `cargo test` to validate behavior.
4. Run targeted example(s) when changing integration behavior (for example `examples/player`).
5. Update `docs/` and status notes when protocol behavior or feature support changes.

## Testing and Quality Structure

Quality is enforced through multiple layers:

- Unit tests for low-level protocol, crypto, and codec behavior.
- Integration tests for server/session and protocol interaction behavior.
- Parser and transport fuzz targets under `fuzz/` for hardening.
- CI/release scripts and policy configuration for dependency and release checks.

### Running Fuzz Targets Locally

Fuzzing in this repository uses `cargo-fuzz`, which requires a nightly Rust
toolchain because sanitizer instrumentation uses unstable `-Z` flags.

From the repository root:

1. Install once: `cargo install cargo-fuzz`
2. Run a target from the fuzz workspace:
   - `cd fuzz`
   - `cargo +nightly fuzz run fuzz_rtp -- -max_total_time=60`

You can replace `fuzz_rtp` with `fuzz_http`, `fuzz_sdp`, or `fuzz_plist`.

### Minimal Profiling Workflow (RTSP/RTP/Decode)

Use this repeatable loop when you want to find CPU bottlenecks in protocol and
audio paths:

1. Install profiling tool once:
   - `cargo install flamegraph`
2. Profile the runnable example entrypoint (library code is exercised through this `main`):
   - `CARGO_BUILD_JOBS=1 RUST_TEST_THREADS=1 cargo flamegraph --manifest-path /opt/data/shairplay-rust/Cargo.toml --package shairplay --example player --features ap2`
3. Drive one scenario at a time from a sender and collect separate flamegraphs:
   - RTSP control-heavy scenario (setup/teardown loops)
   - RTP buffering scenario (steady streaming with packet jitter/loss if available)
   - Decode-heavy scenario (ALAC stream at sustained bitrate)
4. Optimize only top hot frames in the generated flamegraph.
5. Re-run the same scenario command and confirm the hotspot shrinks before moving on.

Notes:

- Keep inputs comparable between runs (same test filter and features).
- Use `CARGO_BUILD_JOBS=1` and `RUST_TEST_THREADS=1` for more stable measurements on constrained hosts.
- On Linux, ensure `perf` is installed and available in `PATH` before running `cargo flamegraph`.

If `cargo flamegraph` reports `perf is not installed or not present in $PATH`,
install Linux perf tools and verify availability:

- Debian/Ubuntu:
  - `sudo apt update`
  - `sudo apt install linux-perf`
  - `perf --version`

If perf is installed but collection is denied, relax perf restrictions temporarily:

- `sudo sysctl kernel.perf_event_paranoid=1`

Use `0` only when needed by your environment policy.

## How to Read the Codebase Quickly

Suggested entry sequence for new contributors:

1. Read `src/lib.rs` for exported API surface.
2. Read `src/raop/server.rs` and `src/raop/connection.rs` for lifecycle and session control.
3. Read `src/raop/handlers_ap1.rs` and `src/raop/handlers_ap2.rs` for protocol branching.
4. Read `src/net/server.rs` and `src/proto/http.rs` for request parsing and dispatch details.
5. Read `tests/integration.rs` to see validated real-world interaction patterns.

## Scope Boundaries

- This repository is a receiver library, not a standalone product UI.
- Consumer applications are responsible for final audio/video rendering, UX, and persistent app state.
- AP2/video behavior evolves behind feature flags; status details are tracked in `AP1-STATUS.md`, `AP2-STATUS.md`, and `docs/protocol/`.
