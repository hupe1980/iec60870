+++
title = "Get started with an IEC 104 client in Rust"
description = "Interrogate an IEC 60870-5-104 outstation from Rust, keep a Tokio session connected through outages, and convert CP56Time2a time tags."
weight = 1
[extra]
nav_title = "Getting started"
+++

A controlling station (client) asks an outstation (server) for its current points. IEC 104 carries these messages over TCP. Each application service data unit (ASDU) identifies the station, the type of data and why it was sent.

To inspect a frame or run the simulator with Homebrew, follow the [CLI installation guide](@/docs/cli.md#install-the-cli).

## Run a loopback interrogation

From a source checkout with Rust 1.88 or newer, run the codec example and then the station example.

```sh
cargo run --example asdu
cargo run --example client
```

With no address argument, the client starts an outstation on loopback, starts data transfer and prints the points returned by a general interrogation. To inspect the public API and examples for every feature locally, run `cargo doc --all-features --no-deps --open`.

The demo reports these points among its events:

```text
CA 1 IOA 100 = ON, interrogated by station (20)
CA 1 IOA 101 = OFF, interrogated by station (20)
CA 1 IOA 200 = 21.5, interrogated by station (20)
```

Print a station event with `println!("{event}")`. A value such as `21.5 [NT IV]` carries both the not-topical and invalid flags. A nonzero originator, test or negative indication, and a time tag appear on the same point line when present. This point carries all three cause indicators and a station time tag.

```text
CA 1 IOA 200 = 21.5 [NT IV], interrogated by station (20), negative, test, originator 3 at 2026-11-18 09:46:40.000
CA 1 station interrogation complete
```

Use the typed event fields for filtering, storage and serialization.

Enable `tokio` for async stations. To serve points, [build an outstation](@/docs/outstation.md); for a serial line, see [IEC 101](@/docs/serial.md).

## Send a command

```rust
use iec60870::{Client, prelude::*};

let (ca, breaker, close) = (CommonAddress(1), Ioa(5000), Command::single(true));
let mut client = Client::connect("10.0.0.5:2404")?;
client.start()?;
client.select_and_execute(ca, breaker, close)?; // or in steps:

client.select(ca, breaker, close)?;
client.command(ca, breaker, close)?;            // or client.cancel_select(ca, breaker, close)?
```

Each call returns when the outstation has terminated the command, and fails otherwise. The error says what is known about the process:

| Error | The command |
|---|---|
| `Timeout(Transmission)`, `Cancelled(Transmission)` | never left the station and never will |
| `Negative { cot }` | was refused with this cause of transmission |
| any other `Timeout`, `Cancelled` or `Disconnected` | may have been executed: read the point back |

A command is never repeated by the library, and the same command is `Busy` until a late answer to it can no longer be mistaken for the new one. `Client`, `AsyncClient` and `Session` share these methods. Dropping an async call gives the command up: what has not left is not sent, and a select the outstation holds is deactivated.

To watch the steps of a command or send an ASDU of your own, use `client.with_station(|station, now| …)` and read `Event::Request` from `next_event`.

## Stay connected with Tokio

A `Session` connects, starts data transfer and interrogates on every (re)connect. After a loss it reconnects with exponential backoff: 1 s doubling to 60 s, each wait shortened by a random part of up to half, so masters that lost the same outstation spread out. Link state and points arrive in order on one stream.

```rust
use iec60870::{prelude::*, Session, SessionEvent};
use std::time::Duration;

let (session, mut events) = Session::builder("10.0.0.5:2404")
    .interrogate(CommonAddress(1))
    .interrogation_period(Duration::from_secs(900))
    .spawn();
while let Some(event) = events.next().await {
    println!("{event}"); // connected to …, points, disconnected: … retrying in 734ms
}
```

`SessionEvents` also implements `futures_core::Stream`. Clones of `session` send every client procedure from any task, and each resolves with its outcome. A request fails at once while the session is disconnected, and fails with the disconnect if the connection drops mid-request. Requests are never sent again on a later connection. `cargo run --features tokio --example session` runs a complete monitor.

The event queue is bounded (`event_capacity`, default 1024). A consumer that stops reading pauses the outstation instead of growing memory; one that stalls past the outstation’s t1 loses the connection. A plain `Client` keeps up to 65,536 events that arrive during its calls (`Client::builder().backlog(n)`) and counts what it drops.

`.backoff(Backoff::new(initial, max))` changes the delays; `.with_jitter(0.0)` makes them exact, `1.0` gives full jitter. `Disconnected { retry_in }` reports the wait actually used.

A monitoring master that must never send a command calls `.listen()` instead of `.spawn()`: it gets only the events, and dropping them ends the session.

For a non-default link, station configuration, clock or TLS, start from `Client::builder()`. The same builder ends in `connect` (blocking), `connect_async` (one Tokio connection) or `session(addr)`.

## Time tags and time zones

`handle.update` sends spontaneous events with a CP56Time2a time tag, so a short float goes out as `M_ME_TF_1`. Insert the point with `.time_format(TimeFormat::None)` to send `M_ME_NC_1` instead. CP56Time2a carries no offset. If the stations agree on local time, `TimeZone::CentralEurope` reads the summer-time (SU) flag to choose between UTC+1 and UTC+2, and sets the flag by the EU rule:

```rust
let zone: TimeZone = "cet-cest".parse()?; // or utc, +05:30; serde with feature `serde`
let utc_millis = point.time.and_then(|t| t.to_unix_millis_strict_in(zone));
let clock = zone.clock(SystemClock); // a station that publishes local time
```

`to_unix_millis_strict_in` gives no instant when SU contradicts the calendar. `to_unix_millis_in` trusts SU, for stations whose flag is wrong. `TimeZone::Fixed(minutes)` covers zones without summer time.
