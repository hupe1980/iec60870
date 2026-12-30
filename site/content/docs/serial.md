+++
title = "IEC 60870-5-101 over a serial line in Rust"
description = "Run an IEC 101 master or outstation on a serial port: balanced, unbalanced and multi-drop FT 1.2 links, baud rates and field widths."
weight = 4
[extra]
nav_title = "IEC 101"
+++

IEC 101 carries the same station messages as IEC 104 over a serial line. The stations are the same too; only the link and the profile change. Enable the features `cs101` and `serial`.

## Poll an outstation

On an unbalanced line one master (primary) polls its outstations by link address.

```rust
use iec60870::cs101::{self, Config, Cs101Link, LinkAddress};
use iec60870::driver::BlockingDriver;
use iec60870::prelude::*;
use iec60870::station::{ClientConfig, ControllingStation};

let link = Cs101Link::primary(&[LinkAddress(1)], Config::for_baud_rate(9600))?;
let (link, port) = cs101::open_serial("/dev/ttyUSB0", 9600, link)?.into_parts();
let config = ClientConfig { profile: Profile::IEC101, ..ClientConfig::default() };
let mut master = BlockingDriver::new(ControllingStation::new(link, config, SystemClock), port);

master.with(ControllingStation::start)?;
while let Some(event) = master.next_event()? {
    println!("{event}");
    if let Event::Started = event {
        master.with(|station, now| station.interrogate(CommonAddress(1), Interrogation::STATION, now))?;
    }
}
```

Requests are methods of the station; each returns an id, and `Event::Request { id, progress }` reports how it goes. `Error::Timeout(Awaiting::Transmission)` means a request never left, for example because the outstation did not answer its poll.

## Poll several outstations on one line

Give the primary every link address. It polls them in turn, and a silent one does not stall the others. A `ControllingStation` serves one outstation, so on a multi-drop line use the link directly and name the outstation in each call:

```rust
use iec60870::cs101::Class;

let (one, two) = (LinkAddress(1), LinkAddress(2));
let link = Cs101Link::primary(&[one, two], Config::for_baud_rate(9600))?;
let mut line = cs101::open_serial("/dev/ttyUSB0", 9600, link)?;

line.with(|link, now| link.submit_to(two, &asdu, Class::One, now))?;
line.with(|link, _| link.withdraw_from(two, &asdu)); // true if it had not left yet
```

`asdu` holds the encoded octets. Events name the `station` they came from. `withdraw` without an address takes back the first match for any outstation.

## Serve points on a line

`LinkedStation` joins one link, a point database and a command handler.

```rust
use iec60870::station::{LinkedStation, ServerConfig};

let link = Cs101Link::secondary(LinkAddress(1), Config::for_baud_rate(9600))?;
let (link, port) = cs101::open_serial("/dev/ttyUSB1", 9600, link)?.into_parts();
let config = ServerConfig { profile: Profile::IEC101, ..ServerConfig::default() };
let station = LinkedStation::new(link, db, config, SystemClock, |r: &CommandRequest| Decision::from(r.ioa == Ioa(5000)));
let mut outstation = BlockingDriver::new(station, port);

loop {
    while let Some(event) = outstation.poll_event(Duration::from_millis(100))? {
        println!("{event:?}");
    }
    outstation.with(|s, _| s.station_mut().update(ca, Ioa(200), read_sensor()))?;
}
```

Events wait as class 1 data until the master fetches them; cyclic and background values go as class 2. While the line is down the newest `event_capacity` events are kept.

## Balanced lines

On a point-to-point line both ends may start a transmission. Use `Cs101Link::balanced(Role::Controlling, own, peer, config)` at the master and `Role::Controlled` at the outstation. Everything else stays the same.

## Match the line

| Setting | Default | Change it with |
|---|---|---|
| Link address | 1 octet | `Config { address_width, .. }` (0, 1 or 2 octets) |
| Common address, cause, object address | 1, 1 and 2 octets | `Profile::IEC101.with_*` |
| Timeouts and polling | for 9600 baud and faster | `Config::for_baud_rate(baud)` |
| Character format | 8 data bits, even parity, 1 stop bit | open the port yourself and wrap it in `SerialTransport` |

`open_serial` refuses a response timeout shorter than the longest frame takes at the chosen rate. The [interoperability statement](@/docs/pics.md) lists the message types each station supports. To look at a line first, use the CLI’s [serial monitor](@/docs/cli.md#monitor-a-serial-tap).
