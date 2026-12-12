# AP2 Packet-Handling Parity Notes (shairplay-rust vs shairport-sync)

This note compares AP2 audio packet handling in this repository against the
local reference clone at `/opt/data/shairport-sync` (commit `fb7775f7de5d`).

Scope of comparison:

- stream-type dispatch (`96` realtime, `103` buffered)
- per-packet checks before ChaCha20-Poly1305 decrypt
- sequence/timestamp handling around decode/playout

## 1) Stream-type routing parity

Both codebases route AP2 streams by SETUP `type` and run different receivers:

- `96` → realtime path
- `103` → buffered path

In shairplay-rust:

- `setup_streams` dispatch: `96` and `103` in `src/raop/handlers_ap2.rs`.

In shairport-sync:

- SETUP switch handling in `rtsp.c` (`case 96`, `case 103`).

## 2) Realtime path (type 96) parity

### Common behavior

- Both perform a minimum-size gate before decrypt.
- Both decrypt with nonce layout `[0;4] + trailing 8-byte nonce`.
- Both use RTP bytes `4..11` as AAD.

### Important gap (same in both)

Before decrypt, neither path enforces RTP payload-type semantics and neither
enforces hard sequence-order checks:

- shairplay-rust realtime decrypt call directly after size guard in
  `src/raop/realtime_audio.rs`.
- shairport-sync realtime path decrypts via `decipher_player_put_packet(...)`
  in `rtp.c`; sequence tracking exists but out-of-order warning logic is
  currently commented and not enforcing drops.

## 3) Buffered path (type 103) parity

### Common behavior

- Both parse timestamp/SSRC from RTP-like header and use timing/anchor-based
  playout logic.
- Both length-gate before decrypt and skip invalid/failed decrypt packets.
- Both can continue across packet anomalies instead of tearing down stream.

### Behavioral difference

- shairport-sync buffered path has stronger in-loop diagnostics and continuity
  checks around sequence and expected timestamp deltas before/around decrypt and
  playout decisions (e.g. expected seq/timestamp logging, late/early/drop
  heuristics).
- shairplay-rust buffered path currently uses timestamp-centric buffering and
  playout controls, but does not enforce explicit sequence continuity checks
  before decrypt.

## 4) Practical parity summary

- **Equivalent**: stream-type dispatch and cryptographic framing assumptions for
  AP2 audio decrypt.
- **Equivalent gap**: no strict pre-decrypt RTP payload-type/sequence
  enforcement in realtime path.
- **Reference is stricter operationally**: buffered path in shairport-sync has
  more continuity diagnostics/heuristics around sequence/timestamp behavior.

## 5) Suggested follow-up for shairplay-rust

If protocol-hardening parity is desired, add optional (diagnostic-first)
pre-decrypt checks in AP2 receivers:

1. Validate RTP payload type for each stream class.
2. Track sequence continuity counters (drop/gap/reorder stats) per stream.
3. Keep behavior non-fatal initially (log + metrics), then consider policy
   gating if interoperability remains stable.
