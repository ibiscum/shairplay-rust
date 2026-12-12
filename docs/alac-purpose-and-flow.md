# ALAC Decoder (`src/codec/alac.rs`) — Purpose and Flow

This document explains the role and runtime flow of [alac.rs](/opt/data/shairplay-rust/src/codec/alac.rs).

## Purpose

[alac.rs](/opt/data/shairplay-rust/src/codec/alac.rs) implements Apple Lossless (ALAC) decoding used by AirPlay audio paths.

Its responsibilities are:

1. Parse and store ALAC stream configuration (`set_info`).
2. Read ALAC bitstreams safely (`BitReader`).
3. Decode entropy-coded residuals (Rice coding).
4. Reconstruct PCM samples with adaptive FIR prediction.
5. Handle mono/stereo channel layouts and interlacing.
6. Emit decoded PCM as little-endian 16/24-bit bytes or normalized `f32`.

In short: it converts ALAC frames from AirPlay into application-consumable PCM while enforcing AirPlay profile constraints.

## Main Components

### `AlacConfig` and `AlacFormat`

- `AlacConfig` models decoded ALAC configuration fields.
- `AlacFormat::from_audio_format` maps AP2 `audioFormat` bit values to `(sample_rate, bit_depth, channels)`.

### `BitReader`

`BitReader` is the low-level bitstream reader:

- `readbits` / `readbit` consume input safely.
- `unreadbits` supports entropy decode edge cases.
- Out-of-bounds reads resolve to zero instead of panicking.

### Entropy + Predictor path

Compressed ALAC decode pipeline:

1. `entropy_rice_decode` reconstructs residual values.
2. `predictor_decompress_fir_adapt` applies adaptive FIR prediction.
3. Channel buffers are reconstructed to signed PCM sample values.

### Channel output path

- `decode_mono` handles mono ALAC elements.
- `decode_stereo` handles stereo elements and deinterlacing.
- `deinterlace_16` / `deinterlace_24` write little-endian PCM output layout.

### Public decoder API

- `AlacDecoder::new(sample_size, num_channels)` initializes decoder state.
- `set_info(config)` validates and installs ALAC specific config.
- `decode_frame(input, output)` decodes one frame into PCM bytes.
- `decode_frame_f32(input)` decodes and converts to interleaved normalized floats.

## Runtime Flow

Typical flow per stream:

1. Caller creates decoder with expected sample size/channel count.
2. Caller applies 48-byte ALAC config using `set_info`.
3. For each frame, `decode_frame`:
   - reads ALAC element type (mono/stereo),
   - parses subframe header,
   - takes compressed or uncompressed path,
   - reconstructs channel samples,
   - writes interleaved PCM bytes.
4. Optional `decode_frame_f32` wraps byte decode and scales output to float.

```mermaid
flowchart TD
    A[Caller receives ALAC stream config] --> B[AlacDecoder::new]
    B --> C[set_info 48-byte cookie]
    C --> D{Frame input}
    D --> E[decode_frame]
    E --> F{Mono or Stereo element}
    F -->|Mono| G[decode_mono]
    F -->|Stereo| H[decode_stereo]
    G --> I[Entropy + Predictor or Uncompressed path]
    H --> I
    I --> J[deinterlace_16 / deinterlace_24]
    J --> K[PCM bytes output]
    K --> L[optional decode_frame_f32 normalization]
```

```mermaid
sequenceDiagram
    participant Caller
    participant Dec as AlacDecoder
    participant BR as BitReader
    participant Ent as entropy_rice_decode
    participant Pred as predictor_decompress_fir_adapt

    Caller->>Dec: new(sample_size, channels)
    Caller->>Dec: set_info(cookie)
    loop each ALAC frame
        Caller->>Dec: decode_frame(input, out)
        Dec->>BR: parse element + subframe header
        alt compressed
            Dec->>Ent: decode residuals
            Ent-->>Dec: residual buffers
            Dec->>Pred: adaptive FIR reconstruction
            Pred-->>Dec: reconstructed samples
        else uncompressed
            Dec->>BR: read direct sample values
        end
        Dec-->>Caller: interleaved PCM bytes
    end
```

## Error/Guard Behavior

The decoder is defensive by design:

- Invalid/unsupported config disables decode (`set_info` leaves decoder inactive).
- Output buffer too small returns `0` bytes decoded.
- Channel element mismatch (mono/stereo vs config) is rejected.
- Explicit frame sizes beyond configured limits are rejected.
- Invalid compressed mono width edge cases are rejected safely.

## Test Coverage Intent

The file includes broad unit coverage for:

- config parsing and profile gating,
- mono/stereo uncompressed round-trips,
- 24-bit conversion to `f32`,
- invalid frame/header rejection paths,
- golden Apple-encoded compressed ALAC vectors for correctness.

These tests pin both nominal decode behavior and edge-case safety.
