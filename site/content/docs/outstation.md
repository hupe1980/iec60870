+++
title = "Build an IEC 104 outstation in Rust"
description = "Serve points as an IEC 60870-5-104 controlled station: interrogation, spontaneous events, select-before-operate commands, interlocks and connection limits."
weight = 2
[extra]
nav_title = "Outstation"
+++

An outstation (controlled station, server) answers interrogations from its point database, sends changes on its own and decides on commands.

## Serve points

```rust
use iec60870::{Server, prelude::*};

let ca = CommonAddress(1);
let mut db = Database::new();
db.insert(ca, Ioa(200), 21.5_f32);
db.command(ca, Ioa(5000), CommandKind::Single);

let handle = Server::bind("0.0.0.0:2404", db)?
    .spawn(|request: &CommandRequest| Decision::from(request.ioa == Ioa(5000)))?;
handle.update(ca, Ioa(200), 22.0_f32)?; // sent as a spontaneous event
```

`AsyncServer` offers the same over Tokio. Events are kept while no master is connected and until it acknowledges them. When the buffer overflows, `ServerEvent::EventsLost` reports how many were dropped.

## Decide on commands

A handler receives the request and the station's current points, so an interlock can read other points before it accepts. `execute` is the only method to implement; a closure is a handler too. Process reset and parameters are refused unless you implement them.

```rust
struct Bay;

impl CommandHandler for Bay {
    fn execute(&mut self, request: &CommandRequest, points: &dyn PointSource) -> Decision {
        let earthed = points.value(request.common_address, Ioa(100)) == Some(true.into());
        Decision::from(!earthed)
    }
}
```

With clocks synchronised, `ServerConfig { max_command_age: Some(Duration::from_secs(10)), .. }` discards time-tagged commands that are too old and reports them as `ServerEvent::StaleCommand`. Commands with the test bit are confirmed and never reach the handler.

## Long-running commands

A handler that answers `Decision::Pending` gets ACTCON sent at once. The station sends ACTTERM when the application calls `terminate(request.operation, success)` on the server handle, or on `ControlledStation` without I/O. Pass `false` to send a negative termination. A successful termination asks the handler's `feedback` first.

```rust
use iec60870::{Server, prelude::*};
use std::sync::mpsc;

let mut db = Database::new();
db.command(CommonAddress(1), Ioa(5000), CommandKind::Double);
let (tx, operations) = mpsc::channel();
let handle = Server::bind("127.0.0.1:0", db)?.spawn(move |r: &CommandRequest| {
    let _ = tx.send(r.operation);
    Decision::Pending
})?;
for operation in operations {
    // ... the breaker reports its end position ...
    handle.terminate(operation, true)?;
}
```

Each operation terminates once. If its connection closes first, the station emits `ServerEvent::CommandAbandoned`, and a later `terminate` fails with `TerminateError::Abandoned` without sending anything. A connection can have at most `MAX_PENDING_COMMANDS` (16) pending executes. The station refuses further executes on that connection without calling the handler.

## Limit connections

A server holds at most 256 connections, 64 from one address. `Server::builder().max_connections(8, 2)` changes both. Further connections are closed at once and counted by `handle.refused_connections()`. A peer that stops reading is disconnected.

## Identify the peer

A server command handler can use `handle.peer(request.connection)` to include the remote socket address in its audit log. Blocking and Tokio handles both return `Option<SocketAddr>`. Use `next_event_with_peer` when an event consumer also needs the address after disconnection. Over TLS, `handle.peer_certificate(request.connection)` returns the verified certificate.

## Bring your own point source

Both blocking and Tokio servers accept a `PointSource`. A map is enough for a monitoring gateway.

```rust
use iec60870::{Server, prelude::*};
use std::collections::BTreeMap;

let ca = CommonAddress(1);
let points = BTreeMap::from([((ca, Ioa(200)), PointEntry::new(21.5_f32))]);
let server = Server::bind("127.0.0.1:0", points)?;
let handle = server.spawn(iec60870::station::RefuseCommands)?;
handle.update(ca, Ioa(200), 22.0_f32)?;
handle.shutdown();
```

Keep the point addresses and kinds fixed while serving. Fetch slow upstream data outside the station thread. Submit readings through the handle so the station timestamps each update and queues spontaneous events. For a custom source, implement ordered enumeration and lookup against the same local process image.

## Test a monitor-only client

Every command the outstation decided is a `ServerEvent::CommandDecision` on the server handle. A test asserts that none arrived:

```rust
while let Some(event) = handle.next_event(Duration::from_millis(100)).await {
    assert!(!matches!(event, ServerEvent::CommandDecision { .. }));
}
```

## Serve a point on an embedded board

The embedded example registers temperature at common address 1, information object address 200. From the checkout, cross-compile the library and run the same station logic on your development machine.

```sh
rustup target add thumbv7em-none-eabihf
cargo build --locked --manifest-path examples/embedded/Cargo.toml --target thumbv7em-none-eabihf
cargo test --locked --manifest-path examples/embedded/Cargo.toml
```

The host test starts data transfer, sends a read and verifies a 21.5 °C reply. In firmware, supply the allocator, panic handler, clock and transport. The board loop feeds received bytes to the station and drains its outputs. See `examples/embedded/README.md` in the checkout for the firmware integration steps.
