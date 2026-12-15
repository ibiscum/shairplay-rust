# Player example

The `player` example receives AirPlay audio and plays it through the system's
default output device. It is an example application, not a separately installed
command-line tool. Run the following commands from the repository root.

## Requirements

- A working system audio output device.
- On Debian/Ubuntu, the ALSA development headers and `pkg-config` are needed to
  build the example:

  ```sh
  sudo apt-get install libasound2-dev pkg-config
  ```

- The optional HLS feature requires `mpv` to be installed and available on
  `PATH`.
- The optional screen-mirroring display compiles `minifb` and `openh264`; it
  also requires a graphical desktop session.

## Start the player

```sh
cargo run --example player
```

The default Cargo feature is `ap2`, so this starts an AirPlay 2 audio receiver.
Select the receiver as the AirPlay output on your phone or computer. To build
the classic AirPlay 1 receiver instead, disable default features:

```sh
cargo run --example player --no-default-features
```

AP1 challenge signing and RSA key decryption require a PKCS#1 PEM key. The
player loads a `.env` file from the current directory before starting; set
`SHAIRPLAY_RSA_KEY_PEM` or `SHAIRPLAY_RSA_KEY_PATH` there when needed. See
[RSA key configuration](../README.md#rsa-key-configuration) for details. AP2
does not require an RSA key.

## Command-line options

Pass player options after Cargo's `--` separator. For example:

```sh
cargo run --example player -- --name "Kitchen" --bind 192.168.1.100
```

| Option | Description |
|---|---|
| `--name NAME` | Advertise this AirPlay receiver name. Default: `Shairplay Rust`. |
| `--bind IP` | Bind to a local IP address. Repeat the option to bind to multiple IPv4 or IPv6 addresses. |
| `--persist PATH` | Load and save receiver state as JSON. Without this option, the MAC address is randomly generated on each run. With AP2 enabled, the file also stores the accessory identity seed and paired client keys. Protect this file because it contains private identity material. |
| `--pin CODE` | Set the AP2 HomeKit setup PIN. Default: `3939`. Use a different PIN outside local testing. |
| `--transient` | Use AP2 transient, PIN-less pairing. This takes precedence over `--pin`. |
| `--resample` | Resample audio to the output device's rate when the incoming stream rate differs. Without this option, audio remains at the source rate. |

The example uses simple argument parsing and does not provide a generated
`--help` screen. The `--resample` option is a player runtime option; it is
separate from the library's Cargo feature named `resample`.

## Cargo features

Features go before Cargo's `--` separator. The default player is audio-only;
screen mirroring and HLS playback are opt-in.

| Feature | Effect in the player |
|---|---|
| `ap2` (default) | Enables AirPlay 2 audio, HomeKit pairing, and the FairPlay `/fp-setup` route requested by AP2 senders. |
| `player-video-display` | Enables the H.264 screen-mirroring handler and display window. Implies `video` and AP2; compiles the optional `minifb` and `openh264` dependencies. |
| `video` | Enables the library's screen-mirroring protocol support, but does not by itself attach the example's display handler. Use `player-video-display` to show a window. |
| `hls` | Enables the example's HLS handler, which launches `mpv` to play the received URL. Implies `video`. |
| `resample` | Enables library-level sample-rate conversion. The example's `--resample` option is separate. |
| `fairplay` | Enables the FairPlay implementation and `/fp-setup` route. `ap2` includes it for AP2 senders; enable it explicitly for AP1 FairPlay streams. |
| `pipewire-auth-setup-compat` | Enables the library's experimental classic-RAOP probe compatibility behavior. |
| `diagnostic-headers` | Enables redacted RTSP header diagnostics. |
| `dangerous-raw-headers` | Enables raw RTSP header diagnostics in debug builds; implies `diagnostic-headers`. |

Examples:

```sh
# AirPlay 2 audio with a screen-mirroring window
cargo run --example player --features player-video-display

# AirPlay 2 audio with HLS playback through mpv
cargo run --example player --features hls

# Enable both HLS playback and the screen-mirroring window
cargo run --example player --features "hls,player-video-display"
```

## Audio and logging

The player uses the host's default output device. If no device is available, it
logs a warning and discards received PCM samples. By default, logging uses the
`shairplay=info` filter. Set `RUST_LOG` to change it, for example:

```sh
RUST_LOG=debug cargo run --example player
```

The example also loads `.env` from the current directory, which is useful for
the AP1 RSA key environment variables described above.
