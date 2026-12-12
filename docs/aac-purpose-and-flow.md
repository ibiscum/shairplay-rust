# AAC Decoder (`src/codec/aac.rs`) — Purpose and Flow

This document explains the role and runtime flow of [aac.rs](/opt/data/shairplay-rust/src/codec/aac.rs).

## Purpose

[aac.rs](/opt/data/shairplay-rust/src/codec/aac.rs) provides AP2 AAC decode support for the library’s audio pipeline.

Its responsibilities are:

1. Map AirPlay/AP2 SSRC “magic” values to known audio format variants.
2. Derive format properties from that mapping (sample rate, channel count, ADTS config).
3. Build valid ADTS headers for raw AAC access units.
4. Wrap raw AAC payloads with ADTS framing.
5. Decode framed AAC into interleaved `f32` PCM using Symphonia.

In short: it converts AirPlay raw AAC packets into PCM in a robust, validated way.

## Main Components

### `AudioSsrc`

`AudioSsrc` is the format classifier for SSRC values seen in AP2 streams.

- `from_u32` maps known constants into enum variants.
- `sample_rate` and `channels` expose playback-relevant properties.
- `adts_channel_config` gives the ADTS channel configuration index used when framing AAC.
- `is_aac`, `is_alac`, and `bit_depth` support format introspection and test coverage.

This keeps protocol-specific constants centralized and avoids scattering format logic through stream code.

### ADTS helpers

- `adts_header(packet_len, rate, channels)` builds a 7-byte ADTS header.
- `wrap_adts(raw_aac, rate, channels)` prepends that header to raw AAC data.

`adts_header` performs strict validation:

- total frame length must include the 7-byte header,
- length must fit ADTS 13-bit frame-size limits,
- channel configuration must be valid,
- sample rate must map to a supported ADTS frequency index.

These checks fail fast with explicit error messages instead of producing malformed frames.

### `AacDecoder`

`AacDecoder` is a persistent decoder wrapper around Symphonia:

- `new(sample_rate, channels)`:
  - validates channel count,
  - builds the correct channel layout,
  - configures `CODEC_ID_AAC`,
  - stores the ADTS channel config for later framing.
- `decode(raw_aac)`:
  - wraps payload with ADTS,
  - decodes one AAC frame,
  - returns interleaved `Vec<f32>` PCM.

Keeping decoder state in one struct avoids reinitialization overhead per packet and makes call sites simpler.

## Runtime Flow

Typical per-stream/per-packet flow:

1. **Stream setup** decides format from AP2 metadata/SSRC using `AudioSsrc::from_u32`.
2. **Decoder init** creates `AacDecoder` with resolved sample rate and channel count.
3. For each raw AAC frame:
   - ADTS header is generated from decoder settings and frame length,
   - raw bytes are ADTS-wrapped,
   - Symphonia decodes to PCM,
   - interleaved `f32` samples are returned to the caller.

If any step is invalid (unsupported rate/channels, malformed frame size, decode failure), the function returns a descriptive error.

```mermaid
flowchart TD
    A[AP2 stream SSRC] --> B[AudioSsrc::from_u32]
    B --> C[sample_rate + channels]
    C --> D[AacDecoder::new]
    D --> E[raw AAC frame]
    E --> F[adts_header]
    F --> G[wrap_adts]
    G --> H[Symphonia decode_ref]
    H --> I[interleaved Vec<f32> PCM]
```

```mermaid
sequenceDiagram
    participant Stream as AP2 stream handler
    participant Map as AudioSsrc
    participant Dec as AacDecoder
    participant ADTS as ADTS helpers
    participant Sym as Symphonia

    Stream->>Map: from_u32(ssrc)
    Map-->>Stream: sample_rate, channels
    Stream->>Dec: new(sample_rate, channels)
    loop each raw AAC packet
        Stream->>Dec: decode(raw_aac)
        Dec->>ADTS: wrap_adts(raw_aac, rate, cfg)
        ADTS-->>Dec: framed packet
        Dec->>Sym: decode_ref(packet)
        Sym-->>Dec: decoded audio buffer
        Dec-->>Stream: Vec<f32> interleaved PCM
    end
```

## Test Coverage Intent

The file includes focused unit tests that validate:

- exact ADTS bytes against known vectors,
- boundary conditions for ADTS frame sizing and validation,
- SSRC mapping and derived format properties,
- accepted/rejected channel configurations in `AacDecoder::new`.

This test set protects both protocol compatibility and error-path correctness.
