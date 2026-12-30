# Changelog

All notable changes to this crate are documented here. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and the crate adheres to
[Semantic Versioning](https://semver.org/spec/v2.0.0.html); before 1.0 a minor release may
break the API. A change to what goes on the wire is marked ⚠.

## 0.8.1 — 2026-12-30

A master takes back a command from the outstation it was queued for.

### Added

- `Cs101Link::withdraw_from` takes back a queued ASDU of one station. On a multi-drop line `withdraw` can take back an identical ASDU queued for another secondary ([#2](https://github.com/hupe1980/iec60870/pull/2)).

## 0.8.0 — 2026-12-29

A failed command stays failed, an operator can select and then decide, and an outstation's last value is its latest.

### Fixed

- A command reported as timed out could still be sent if octets from the outstation were handled before the timer: a queued command, or the execute after a late select confirmation. Everything due is now served first ([#1](https://github.com/hupe1980/iec60870/issues/1)). 0.7.0 is affected.
- ⚠ A cyclic or background value could arrive after a newer event of the same point. These values are now read when they are sent.
- ⚠ A command's confirmation no longer waits behind the data of an interrogation.
- ⚠ Resetting the event buffer cleared the events of every redundancy group. It clears the requester's, and the loss is reported.
- ⚠ A request that carries the negative bit is refused instead of acted on.
- A full event buffer on a silent 101 line dropped the newest event. The oldest goes.
- A NaN set point matches its own select.
- 101: silent addresses no longer slow the polling of live ones, a broadcast gets the time it needs to leave the line, and only a link reset brings a secondary up.
- TLS: a peer that trickles a record no longer holds its reader.
- A blocking server's `run` returns after its connections have written their last frames.

### Added

- `select` and `cancel_select` on `Client`, `AsyncClient`, `Session` and `ControllingStation`, so an operator can decide between select and execute.
- `ControllingStation::cancel` gives up any request. Dropping the future of an `AsyncClient` or `Session` call does the same: what has not left is not sent, and ⚠ a selection the outstation holds is deactivated.
- `LinkedStation`: an outstation with one link that `BlockingDriver` and `TokioDriver` run over a serial line. The site has a guide for IEC 101.
- `set_tls` on both server handles puts renewed certificates and revocation lists into force without a restart.
- `ServerEvent::FeedbackFailed`, `Error::Cancelled`, `Command::same_as`, `Cause::is_unknown`.
- `with_station` on both clients reaches the station core, for every step of a command or an ASDU of your own.
- The test suite replays the Industroyer2 captures published by ESET.

### Changed

- **Breaking:** `command` and `select_and_execute` on `Client` and `AsyncClient` run to completion and return `Result<(), Error>`. `CommandSteps` and `AsyncCommandSteps` are gone; use `with_station` to see each step.
- **Breaking:** `ClientBuilder::backlog(n)` replaces `set_event_buffering`. It bounds the events kept while a call waits (default 65 536); `dropped_events()` counts the rest.
- **Breaking:** `cancel` replaces `cancel_download`, and `Error::Cancelled` replaces `FileError::Cancelled`.
- **Breaking:** `poll_event` returns an error once the connection is closed and every event read, so a polling loop ends.
- ⚠ `CommandHandler::feedback` is sent as return information (cause 11) between confirmation and termination, not as a spontaneous event.
- ⚠ An execute carries the time it is sent, not the time of its select.
- A period of zero turns cyclic transmission or the background scan off.

## 0.7.0 — 2026-12-28

Replies matched exactly, commands never sent late, hostile peers contained.

### Added

- `ServerBuilder::max_connections(total, per_address)` (default 256 and 64) closes further connections before any handshake; `refused_connections()` on both server handles counts them.
- `peer_certificate(ConnectionId)` on both server handles returns the verified certificate of a TLS peer, so a command handler can decide by identity.
- `X509 CRL` sections beside the trust anchors in the PEM are enforced in both roles.
- `ServerConfig::max_command_age` discards time-tagged commands that are too old or carry an invalid tag, and reports `ServerEvent::StaleCommand`. Off by default.
- `Session` gains `test_command`, `reset_process`, `parameter`, `files` and `download`, and interrogates a configured station again when it reports its end of initialisation.
- `AsyncServerHandle::next_event_with_peer`; `ControllingStation::dropped_asdus` counts ASDUs that do not decode.
- `cs101::Config::for_baud_rate` derives the timeouts from the line speed.

### Changed

- **Breaking:** `CommandHandler::select`, `execute` and `feedback` receive the station's points, for interlocking.
- **Breaking:** `reset_process` and `parameter` are refused unless the handler implements them. `RefuseCommands` also refuses to freeze or reset counters.
- **Breaking:** `FileStore` has `open`, which returns an `OpenFile` that serves one transfer, instead of `select` and `read`. A file rewritten during its transfer fails the transfer instead of mixing two versions.
- **Breaking:** the 101 `Acknowledged` event no longer carries a count.
- **Breaking:** `cs101::Role` and `cs104::Role` are one type, as are `cs101::Class` and `station::Class`. `SeqNo` is no longer ordered, because it wraps. `Apdu::is_empty` and `TypeId::is_permitted_in` (use `Profile::permits`) are gone.
- The prelude exports `Error` and `RefuseCommands`.
- ⚠ Requests with the test bit are confirmed and never act.
- ⚠ A second execute for a point with one pending is refused, and a selection ends when data transfer stops.
- ⚠ TLS sessions are never resumed, so every connection checks the certificate.
- A request that timed out in the queue is never sent; its error is `Error::Timeout(Awaiting::Transmission)`. After a command timed out unconfirmed, the same command is `Busy` until its late answer or one more confirmation timeout.
- Each interrogation reply restarts the termination timeout.
- A server's `value` and `next_event` return `None` inside its own command handler.

### Fixed

- The controlling station completed a request on any reply with the right type and address. It now compares the mirrored element, qualifier, originator and test bit, and accepts a termination only after the confirmation.
- A `Session` sent requests whose caller had stopped waiting, and could lock up when the task that reads the events also awaited a request.
- A peer that stops reading blocked a client without limit and grew a server's memory. Writes now end after t1, and a server connection with 64 KiB unwritten is closed.
- A panicking command handler stopped its connection from being released; a handler that called `value` on its own server deadlocked.
- `shutdown` reports every closed connection and abandoned command, and dropping `AsyncServer::run` closes its connections.
- A failing `accept` no longer spins.
- An IPv4 peer of a dual-stack listener matches its redundancy group.
- The Tokio client gives each resolved address its own t0.
- 101: a late answer no longer confirms the next request, a secondary that restarted gets repeated user data once, a slow answer is not cut off by the timeout, and one silent address does not starve the others.

## 0.6.0 — 2026-12-05

Reconnects that spread out after a shared outage.

### Changed

- `Session` jitters its reconnect waits: each is the nominal delay shortened by a random part of up to `Backoff::jitter` (default 0.5), at least 1 ms, never above `max`. `SessionEvent::Disconnected::retry_in` is the wait actually used.
- **Breaking:** `Backoff` fields are private. Build it with `const fn Backoff::new(initial, max)` and `.with_jitter(ratio)`, which normalise their inputs; read it with `initial()`, `max()` and `jitter()`. `with_jitter(0.0)` restores the exact doubling sequence.

### Fixed

- On macOS, a peer that resets the connection is reported as a reset, not as `InvalidInput`: the blocking driver now hands it to the link as a disconnect, and a TLS handshake the peer completed before closing is no longer refused.

## 0.5.0 — 2026-12-03

The application chooses the TLS crypto provider; `tls` links none.

### Added

- Features `tls-aws-lc-rs` (post-quantum X25519MLKEM768 first; FIPS with the application's `rustls/fips`) and `tls-ring` compile in a provider for when the application installs none. Each enables `tls`.
- `TlsError::NoCryptoProvider`: a PEM configuration built with no installed provider and no provider feature fails before reading any file. The message names both fixes.

### Changed

- **Breaking:** `tls` no longer links ring. The PEM configurations use the process's installed provider, else aws-lc-rs, else ring. The crate never installs a provider. Replace `tls` with `tls-aws-lc-rs` for the previous out-of-the-box behaviour, or keep `tls` and install a provider at startup.
- The release CLI, `just run` and the `tls_client` example use `tls-aws-lc-rs`.

## 0.4.0 — 2026-12-03

Checked station time, listen-only sessions, and the application's crypto provider for IEC 62351-3.

### Added

- `Cp56Time2a::to_unix_millis_strict_in` returns no instant when the SU flag contradicts the calendar: SU clear in summer or set in winter, a local time skipped at the spring change, or SU set in a zone without summer time.
- `SessionBuilder::listen` starts a session and returns only its events. The application holds nothing that can send a command.
- `TimeZone` parses and prints `utc`, `cet-cest` and `±HH:MM`. With the new `no_std` feature `serde`, it (de)serializes as that text.
- `sim --tz ZONE` publishes station time in a zone with SU.
- `SecurityEvent::Established` names the negotiated `key_exchange` group, for example `X25519MLKEM768`.

### Changed

- The PEM TLS configurations use the process's installed rustls `CryptoProvider`, else `ring`. They keep only that provider's suites listed in `CIPHER_SUITES`, and its key exchange groups in its own order. Installing aws-lc-rs gives post-quantum X25519MLKEM768 first for TLS 1.3, or FIPS with its `fips` feature. A provider without any profile suite fails to build.
- `CIPHER_SUITES` is now `&[CipherSuite]` (suite identities) instead of ring's `SupportedCipherSuite` values.
- The CLI's `--utc` is replaced by `--tz ZONE` (`decode`, `pcap`, `serial-monitor`, `client`). JSON `time` is the UTC instant from the strict conversion. `client --tz ZONE clock` and time-tagged commands send station time in ZONE.

### Fixed

- `pin-project-lite` 0.2.18 (yanked) is updated to 0.2.19 in the lockfile.

## 0.3.0 — 2026-11-30

A reconnecting Tokio controlling station, long-running commands, the live command client and CP56Time2a time zones.

### Added

- `Session` (feature `tokio`) is a controlling station that stays connected. It interrogates on every start and optionally on a period, and reconnects with exponential `Backoff`. It reports link state and points on one bounded `SessionEvents` stream, which also implements `futures_core::Stream`. Cloneable handles send requests. A request fails while the session is disconnected and is never sent on a later connection.
- `TimeZone` converts CP56Time2a to and from UTC as UTC, a fixed offset, or CET/CEST, where the SU flag selects the offset. `TimeZone::clock` makes a station publish local time.
- ⚠ A command handler can answer `Decision::Pending`: the station sends ACTCON at once and ACTTERM, positive or negative, when the application calls `terminate(request.operation, success)`; a command whose connection closes first is reported as `ServerEvent::CommandAbandoned` and never terminated (at most 16 pending per connection).
- `client cmd IOA KIND VALUE [--direct] [--time]` sends one command, select-before-operate by default, announcing it on stderr and reporting each step; a refusal exits 3.

### Changed

- `Client::builder()` configures blocking, Tokio and supervised stations alike. Its terminals are `connect`, `connect_async` and `session`, and `.tls(server_name, config)` enables IEC 62351-3. Removed: `AsyncClient::connect_with`, `AsyncClient::connect_tls_with` and `ClientBuilder::connect_tls`. `ClientBuilder::clock` now requires `Sync`.
- `Decision` gains `Pending` and `CommandRequest` gains `operation`, which breaks exhaustive matches and struct literals.
- Double and step commands print their value like monitored points: `double ON`, `step HIGHER`.
- `PointOptions` and `CommandOptions` setters are no longer `#[must_use]`, so `db.insert(..).time_format(..);` compiles under `-D warnings`.

## 0.2.0 — 2026-11-23

First implementation release. It includes the shared ASDU codec, IEC 101 and 104 station support, and the command-line tools.

### Added

- The CLI accepts finite captures on stdin and monitors a serial tap or raw FT 1.2 stream with `serial-monitor`.
- Gateways can implement `PointSource` or supply an ordered point map to the station and server constructors. `ControlledStation::database` and the `CommandHandler::feedback` callback now expose `&dyn PointSource`.

- CLI record downloads check the local output directory before connecting and flush verified data before publishing the file.

- `client files` lists station file records. `client get IOA NAME --output PATH` verifies and saves a record without overwriting an existing path. `--max-bytes` sets the receive limit. Both actions support mutual TLS. They discard unrelated station events during file requests. Blocking library callers can opt into the same behavior with `Client::set_event_buffering(false)`.

- The CLI client supports mutual TLS with `--features cli,tls`. It verifies the station identity and presents the configured client chain. File-based client and server TLS configurations now require regular PEM files of at most 1 MiB each.

- Live watch filters points by station and displays per-point update counts, average update rate and the latest event in a terminal.
- `pcap --utc` and `client HOST --utc` follow the decoder’s timestamp contract. Client JSON now uses `time_text` for station readings and reserves `time` for explicitly qualified UTC timestamps. Untagged points omit both fields.

- `sim --preview IOA KIND VALUE` evaluates one local configuration and reports the decision and predicted status change. Simulator files now reject the broadcast address 65535 as an individual station.

- `iec60870 client HOST clock` synchronizes one station to host UTC and reports its confirmation in text or JSON.
- ⚠ Stations reject clock synchronization when either reading is invalid or outside the CP56 calendar. Rejected requests preserve the previous offset.

- `iec60870 client` supports station and counter interrogation, individual point reads, and a bounded live watch with terminal and JSON output.

- `iec60870 sim` serves the bundled demo or a TOML point file, with seeded walks, simulated status feedback and structured command and connection logs. Server observers receive command decisions and a loss count when their notification queue overflows.

- Blocking and Tokio server handles expose `peer(connection)` for logging the remote socket address while a connection is open, including TLS connections.

- `iec60870 sim --check` validates simulator TOML files offline and reports station, point and command counts. The packaged demo is also available as `examples/demo-bay.toml`.

- `iec60870 pcap` reads saved pcap and pcapng files, reassembles IEC 104 traffic and reports a timeline or connection summaries in text or JSON lines.

- The optional `iec60870 decode` command reads IEC 101 and 104 hex from arguments or stdin and reports frame fields, byte ranges and JSON lines.

- Station events and request progress implement `Display`. Point output includes the full cause, quality flags and time tag when present. Protection events display all four typed states and retain reserved bits.

- ⚠ File downloads can be cancelled by request ID. Dropping an in-progress Tokio download queues file deactivation and releases the local selection.

- ⚠ Blocking, Tokio and sans-I/O stations can retrieve file contents. Outstations serve bounded segments, and clients verify section and file checksums before returning bytes.

- ⚠ With `file-transfer`, servers can answer station directory calls from a configured file store. Blocking and Tokio clients can list a station’s records with `files(common_address)`.

- Optional local file-record catalogs with bounded reads by common address, IOA and name of file. The filesystem adapter reads regular files relative to an opened directory.

- A generated PICS/PIXIT page with per-profile station probes, link and station defaults, TLS deviations and procedure evidence. The all-features suite checks the published page for drift.

- A standalone embedded IEC 104 point-table example, cross-compiled for Cortex-M4F and exercised by a host-side temperature read.

- A pinned Wireshark CI check compares fields for all 54 typed IEC 104 ASDUs, including packed status, protection events and file-transfer payloads.

- Conformance coverage by procedure, including gaps and independent peer evidence, in the documentation and CI job summary. CI checks the feature matrix, minimum Rust version, embedded builds, simulations, dependency policy, and fuzz targets.

- ⚠ Optional mutual TLS (port 19998) for IEC 104 clients and servers, with blocking and Tokio adapters, handshake events, and a loopback interrogation example.

- ⚠ The ASDU wire format, encode and decode, for every standard type identification with a
  typed form: 1–21, 30–40, 45–51, 58–64, 70, 100–107, 110–113 and the file-transfer types
  120–127. Private (128–255), security (41, 81–87, 90–95) and reserved types, and types the
  profile does not permit, decode to `Raw` with the header parsed and the body byte for byte.
- `Profile`: the cause-of-transmission, common-address and information-object-address widths
  (`CotWidth`, `CaWidth`, `IoaWidth`), the maximum ASDU length and the permitted `TypeSet`;
  `Profile::IEC104` (2/2/3 octets, 249) and `Profile::IEC101` (1/1/2 octets, 253), and `const`
  builders for vendor dialects.
- `Asdu::new(common_address, cot, objects)`: one expression builds a typed ASDU, its type
  identification inferred from the objects (`InformationObject::new(ioa, element).at(time)`).
  `Asdu::decode`, `Asdu::encode` into a caller's buffer (octets written, or the size needed;
  nothing written past the buffer or on any error), `Asdu::to_vec`, `AsduHeader::decode`.
- Decoding is panic-free and structural: `DecodeError` names the field, the octet offset and
  the information object; values (reserved bits, out-of-range qualifiers, a minute of 61) are
  kept as received. Encoding refuses what the profile cannot carry with an `EncodeError` that
  names the field.
- `types`: `TypeId` with the standard mnemonics, `Cause` and `Cot` (P/N, test, originator),
  `CommonAddress`, `Ioa`, the quality descriptors (`Quality`, `ProtectionQuality`,
  `SingleEvent`, `StartEvents`, `OutputCircuits`), `Normalized`, `BinaryCounterReading`, the
  commands (`SingleCommand`, `DoubleCommand`, `StepCommand` with select/execute and
  `CommandQualifier`), `SetpointQualifier`, `ParameterQualifier`, and every information element.
- `time`: `Cp56Time2a`, `Cp24Time2a`, `Cp16Time2a` kept as received with validity accessors and
  civil/Unix conversions (no time-zone logic); the monotonic `Instant` with saturating
  arithmetic; the `Clock` trait and the UTC `SystemClock` (`std`).
- `prelude`, readable `Debug` and one-line `Display` for ASDUs, `examples/asdu.rs`.
- Fuzz targets for the decoder under the 104, the 101 and arbitrary profiles, with crash inputs
  replayed by `tests/regressions.rs`; a Wireshark (`tshark`) oracle over every 104-permitted
  type.
- ⚠ IEC 60870-5-104 link (feature `cs104`, default): the APCI codec (`Apdu`, `Apci`,
  `UFunction`, `SeqNo`) — I, S and U frames, start `0x68`, length 4–253, the six U functions,
  decoded exactly and panic-free with a `FrameError` naming the reason — and an
  allocation-free `FrameSplitter` for partial reads.
- ⚠ `Cs104Link`, the sans-IO link of one TCP connection in either `Role`: numbers ASDUs
  modulo 32768, enforces `k` and `w`, runs t1/t2/t3, sends and answers STARTDT, STOPDT and
  TESTFR, and closes with a named `CloseReason` on every violation (`T1Expired`,
  `BadAcknowledgment`, `SequenceError`, `NotStarted`, `UnexpectedFrame`, `Malformed`, …).
  `submit` refuses with back-pressure (`SubmitError::WindowFull`) instead of dropping;
  `Event::Acknowledged { count }` reports confirmed I-frames. STOPDT with frames outstanding
  follows lib60870-C: acknowledge what was received, confirm only once everything sent is
  acknowledged. `Config` defaults k = 12, w = 8, t0 = 30 s, t1 = 15 s, t2 = 10 s, t3 = 20 s,
  checked by `Config::validate`.
- `driver`: the `Protocol` trait every sans-IO core implements (`handle_input`,
  `handle_timeout`, `handle_disconnect`, `poll_output`, `is_closed`) and `Output`; the
  `BlockingDriver` runner over any `Transport` (`TcpStream` included, `std`) and the
  cancel-safe `TokioDriver` over any `AsyncRead + AsyncWrite` (new feature `tokio`).
  `cs104::connect` / `accept` and `connect_async` / `accept_async` put a link on TCP.
- `examples/cs104_link.rs`; a 1000-seed deterministic simulation over a lossy, reordering,
  reconnecting network; a tshark oracle for every APCI frame type; fuzz targets `apci` and
  `cs104_link`; interop with lib60870-C in both roles (Docker, `IEC60870_REQUIRE_INTEROP=1`).
- ⚠ IEC 60870-5-101 link (feature `cs101`, `no_std` + `alloc`): FT 1.2 frames (`Frame` —
  the single character `0xE5`, the fixed `0x10 C A CS 0x16` and the variable
  `0x68 L L 0x68 C A data CS 0x16` frame; `Control` with PRM, FCB/FCV, ACD/DFC, DIR and both
  function tables; link addresses of 0, 1 or 2 octets and the broadcast address), decoded
  exactly and panic-free with a `FrameError` naming the reason, and an allocation-free
  `FrameSplitter` that takes the arrival time of each read: it drops a frame interrupted for
  longer than the inter-character timeout and, after any framing error, waits for line idle
  before it accepts a new frame.
- ⚠ `Cs101Link`, the sans-IO link of one serial line in one of three modes —
  `Cs101Link::primary` (unbalanced controlling station: resets each secondary, polls class 1
  and class 2 round-robin, class 1 at once on ACD, sends user data with confirmation, repeats
  a frame byte for byte with the same FCB, gives up after `retries` and re-resets after
  `reset_interval` without stalling the other secondaries, broadcasts with no reply),
  `Cs101Link::secondary` (unbalanced controlled station: class 1 and class 2 queues, ACD,
  DFC via `set_busy`, the stored response repeated on an unchanged FCB so a lost answer never
  executes a command twice, FC 14 before a reset, FC 15 for what it does not implement) and
  `Cs101Link::balanced` (both directions, DIR by `Role`, a two-wire echo discarded, the test
  function when idle). Every ASDU it accepts ends in `Event::Acknowledged`,
  `Event::Unconfirmed` (given up on, delivery unknown, never re-sent) or `Event::Closed`;
  `submit` refuses with `SubmitError::QueueFull`. Malformed and misaddressed frames are
  discarded and counted in `Stats`, never fatal. `Config` defaults: 1-octet address, response
  timeout 500 ms × 3 retries, poll interval 100 ms, reset interval 5 s, test interval 5 s,
  inter-character timeout 300 ms, idle gap 10 ms, single-character ACK on, 64 ASDUs per queue.
  `Cs101Link` implements `Protocol`, so `BlockingDriver` and `TokioDriver` run it over any
  byte stream; it implements `station::StationLink`, so `ControllingStation` and
  `ControlledStation` run over 101 (balanced, or unbalanced with class 1/2 queues) unchanged.
- Feature `serial`: `cs101::open_serial(path, baud_rate, link)` opens a port 8E1 through the
  `serialport` crate (no default features) and returns a `BlockingDriver`;
  `cs101::SerialTransport` makes any `serialport` port a `Transport`.
- `examples/cs101_link.rs`; a 1000-seed deterministic simulation of both modes over a lossy,
  bit-flipping, truncating, noisy byte stream with timing; a tshark (Decode As) oracle for
  every fixed and variable frame; fuzz targets `ft12` and `cs101_link`; interop with
  lib60870-C's 101 master and slave, balanced and unbalanced, over TCP-as-serial in Docker.
- ⚠ The stations (`station`, `no_std` + `alloc`): the application layer of both roles as
  sans-IO cores over the new `StationLink` trait, which `Cs104Link` implements (a 101 link
  plugs in the same way, with class 1/2 queues for unbalanced operation).
  - `ControlledStation`: a point `Database` keyed by common address and IOA (value, quality,
    time, spontaneous/cyclic/background transmission, interrogation group, counter group);
    `update(ca, ioa, value)` time-tags from the `Clock`; general, group (1–16) and counter
    interrogation (read, freeze, freeze with reset, reset) answered from current state with
    ACTCON and ACTTERM; read; clock synchronisation handed to the handler and applied as an
    offset to the station's clock; test command (107; 104 where the profile permits it);
    reset process; delay acquisition (where permitted); parameter loading and activation
    (110–113); commands of every type (45–51, 58–64) direct and select-before-operate, with the
    station enforcing the select → execute order, the select timeout (10 s) and matching
    connection, CA, IOA, type, originator and value before the `CommandHandler` is asked;
    negative confirmations with COT 44, 45, 46 and 47; end of initialisation (M_EI_NA_1)
    first after start.
  - Spontaneous events in a bounded buffer per redundancy group (1024 by default): kept until
    the master acknowledges them, re-sent first and in order after a reconnection; on overflow
    the oldest unsent event is dropped and `ServerEvent::EventsLost` reports how many.
  - Redundancy groups: several connections share one buffer, one is started at a time; when
    another starts, the old one is closed and its unacknowledged events are re-sent on the new
    one. Delivery is at-least-once: nothing is lost, and an event is repeated only if it was
    sent and not acknowledged before the switch-over or the cut.
  - `ControllingStation` (implements `driver::Protocol`): one method per procedure
    (`interrogate`, `counter_interrogate`, `read`, `clock_sync`, `command`,
    `select_and_execute`, `test_command`, `reset_process`, `parameter`, `send`); each returns a
    `RequestId` whose `Progress` (`Selected`, `Confirmed`, `Completed`, `Failed`) arrives as an
    event; a negative confirmation is `Error::Negative { cot }`, a missing confirmation or
    termination `Error::Timeout(Awaiting::…)`; every monitor ASDU becomes typed `Event::Point`s.
- `Client` and `Server` (blocking, `std` + `cs104`) and `AsyncClient` and `AsyncServer`
  (`tokio` + `cs104`) at the crate root: the ten-line client (`Client::connect`, `start`,
  `for event in client.interrogate(ca)?`), interrogations as iterators, commands as
  `CommandSteps`, a `ServerHandle` for updates from any thread (also from inside the command
  handler), redundancy groups by peer address (`Server::builder().group(…)`).
- `examples/client.rs`, `examples/server.rs` and `examples/sbo.rs`, each runnable without a
  network (they serve themselves on loopback when no address is given).
- Tests: every acceptance scenario of both roles, a 1000-seed simulation of reconnection and
  of redundancy switch-over with events in flight, the `controlled_station` fuzz target, a
  tshark oracle over every APDU the stations emit, and interop with lib60870-C in both roles
  (its client running every procedure against `Server`; `Client` against its server).
- The `tokio` feature now enables Tokio's `rt` and `sync` (the async server spawns tasks).
- `LinkEvent::Unconfirmed { class }`: a link that gave up on an ASDU (101 after its retries)
  says so, and the controlled station sends the events it carried again instead of counting
  them delivered; `Cs101Link`'s `StationLink` impl now maps its `Unconfirmed` to it.

### Changed

- Cause and value text has changed. Applications that parse station output should use typed fields. The wire encoding is unchanged.
