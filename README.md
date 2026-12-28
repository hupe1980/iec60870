# iec60870

A Rust library and CLI for IEC 60870-5-104 and -101 telecontrol. Build a SCADA client that reads and commands remote points, or an outstation that serves them, over TCP, mutual TLS or serial. Blocking, Tokio and `no_std`.

[Getting started](https://hupe1980.github.io/iec60870/docs/getting-started/) · [Outstation](https://hupe1980.github.io/iec60870/docs/outstation/) · [API](https://docs.rs/iec60870) · [CLI guide](https://hupe1980.github.io/iec60870/docs/cli/) · [Interoperability statement](https://hupe1980.github.io/iec60870/docs/pics/)

## Status

Usable in both roles over IEC 104 and IEC 101, and tested in CI against lib60870-C and Wireshark. Before 1.0 a minor release may break the API; see the [changelog](CHANGELOG.md). It is not laboratory-certified and does not implement IEC 62351-5 application authentication. Report vulnerabilities through [SECURITY.md](SECURITY.md).

## Install the CLI with Homebrew

On Apple Silicon Macs and Linux (x86-64 or ARM64), install the CLI and decode your first IEC 104 frame:

```sh
brew install hupe1980/tap/iec60870
iec60870 decode 680407000000
```

The decoder prints `STARTDT act`, a request to start data transfer. The Homebrew package includes TLS and serial support.

## Run a station

From a source checkout with Rust 1.88 or newer, run a client and outstation together on loopback.

```sh
cargo run --locked --example client
```

A general interrogation asks the outstation for its current values. In the response `CA 1 IOA 200 = 21.5`, common address 1 identifies the station and information object address 200 identifies the point.

## Stay connected with Tokio

```rust
let (session, mut events) = iec60870::Session::builder("10.0.0.5:2404")
    .interrogate(CommonAddress(1))
    .spawn();
while let Some(event) = events.next().await {
    println!("{event}");
}
```

The session interrogates on every connect and reconnects with jittered backoff, so masters behind a restarted gateway spread out. Any clone of `session` can send reads and commands; `.listen()` instead of `.spawn()` gives a monitor that cannot. See [Stay connected with Tokio](https://hupe1980.github.io/iec60870/docs/getting-started/#stay-connected-with-tokio).

## Encode and decode a measurement

```rust
use iec60870::prelude::*;

let now = SystemClock.now();
let asdu = Asdu::new(CommonAddress(1), Cot::SPONTANEOUS, [
    InformationObject::new(Ioa(4001), MeasuredFloat::new(21.5)).at(now),
]);

let mut buf = [0u8; 249];
let n = asdu.encode(&Profile::IEC104, &mut buf)?;
let decoded = Asdu::decode(&buf[..n], &Profile::IEC104)?;
println!("{decoded}"); // M_ME_TF_1 (36) spontaneous (3), CA 1, 1 object, IOA 4001
```

The codec preserves received values, including out-of-range time fields. Decode errors identify the field and octet offset. Encoding uses the caller’s buffer and checks the selected profile.

## Query the simulator

```sh
iec60870 sim --demo
```

With the simulator running, open another terminal and run `iec60870 client 127.0.0.1:2404 read 110`. The demo’s initial reading is `step 5`. The [CLI guide](https://hupe1980.github.io/iec60870/docs/cli/) covers packet captures, JSON output, station files and serial monitoring.

## Choose Cargo features

| Feature | Capability |
| --- | --- |
| `std`, `cs104` (defaults) | System clock, IEC 104 link and blocking TCP stations |
| `cs101` | Balanced and unbalanced FT 1.2 serial link state machines |
| `serial` | Blocking serial port adapter for IEC 101 |
| `tokio` | Tokio clients, servers and the reconnecting `Session` |
| `tls-aws-lc-rs` | IEC 104 with [mutual TLS](https://hupe1980.github.io/iec60870/docs/tls/), post-quantum key exchange first, FIPS with `rustls/fips` |
| `tls-ring`, `tls` | The same over ring, or over the provider the application installs (no provider linked) |
| `serde` | `TimeZone` as text in configuration files (`no_std`) |
| `file-transfer` | Station file listings, downloads and an in-memory record store |
| `file-store-fs` | Directory-backed [file store](https://hupe1980.github.io/iec60870/docs/file-stores/) |
| `cli` | Decoder, capture reader, simulator and IEC 104 client |

For bare metal, disable default features and enable the links you need. The [embedded example](examples/embedded/README.md) serves a temperature point and includes a host-side read test.

## Development and verification

Run `just` to list recipes. Use `just check` for formatting, Clippy and tests, `just docs` to build the all-features Rust API reference, and `just serve` to preview the Zola site in `site/`.

The [conformance report](https://hupe1980.github.io/iec60870/docs/conformance/) maps protocol procedures to tests and independent peers. Run `just interop` with Docker and tshark 4.6 or newer for peer and dissector checks. After an intentional behavior change, run `just refresh-conformance` and review the generated changes.

## License

Available under the [MIT](LICENSE-MIT) or [Apache-2.0](LICENSE-APACHE) license, at your option.
