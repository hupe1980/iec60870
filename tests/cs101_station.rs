//! The stations over 101: the same `ControllingStation` and `ControlledStation` that run over
//! the 104 link run over `Cs101Link` — unbalanced (a polling master and an outstation with
//! class queues) and balanced — with `Profile::IEC101` and no 101-specific station code. A
//! general interrogation returns every point and completes; a spontaneous update arrives.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::indexing_slicing, clippy::panic, clippy::assert_is_empty)]

use std::time::Duration;

use iec60870::cs101::{Config, Cs101Link, LinkAddress, Role};
use iec60870::driver::{Output as LinkOutput, Protocol};
use iec60870::prelude::*;
use iec60870::station::{ClientConfig, ConnectionId, ControlledStation, ControllingStation, Database, Event, Output, RefuseCommands, ServerConfig};

const CA: CommonAddress = CommonAddress(1);

fn clock() -> Cp56Time2a {
    Cp56Time2a::from_unix_millis(1_795_000_000_000).unwrap()
}

struct Pair {
    master: ControllingStation<Cs101Link>,
    outstation: ControlledStation<Cs101Link>,
    connection: ConnectionId,
    events: Vec<Event>,
    now: Instant,
}

impl Pair {
    fn new(master_link: Cs101Link, outstation_link: Cs101Link) -> Pair {
        let mut db = Database::new();
        db.insert(CA, Ioa(100), true);
        db.insert(CA, Ioa(101), false);
        db.insert(CA, Ioa(200), 7i16);
        Pair::with(master_link, outstation_link, db, ServerConfig::default())
    }

    fn with(master_link: Cs101Link, outstation_link: Cs101Link, db: Database, config: ServerConfig) -> Pair {
        let config = ServerConfig { profile: Profile::IEC101, end_of_initialization: None, ..config };
        let mut outstation = ControlledStation::new(db, config, clock);
        let group = outstation.add_group();
        let connection = outstation.attach(outstation_link, group);
        let master = ControllingStation::new(master_link, ClientConfig { profile: Profile::IEC101, ..ClientConfig::default() }, clock);
        Pair { master, outstation, connection, events: Vec::new(), now: Instant::ZERO }
    }

    /// Moves frames both ways until the line is quiet.
    fn settle(&mut self) {
        for _ in 0..1000 {
            let mut moved = false;
            while let Some(o) = Protocol::poll_output(&mut self.master) {
                match o {
                    LinkOutput::Transmit(bytes) => {
                        moved = true;
                        self.outstation.handle_input(self.connection, &bytes, self.now, &mut RefuseCommands);
                    }
                    LinkOutput::Event(e) => self.events.push(e),
                    LinkOutput::Deadline(_) => {}
                }
            }
            while let Some(o) = self.outstation.poll_output() {
                if let Output::Transmit { bytes, .. } = o {
                    moved = true;
                    Protocol::handle_input(&mut self.master, &bytes, self.now);
                }
            }
            if !moved {
                return;
            }
        }
        panic!("the line never settles");
    }

    fn run(&mut self, ms: u64) {
        let end = self.now + Duration::from_millis(ms);
        while self.now < end {
            self.now += Duration::from_millis(10);
            Protocol::handle_timeout(&mut self.master, self.now);
            self.outstation.handle_timeout(self.now);
            self.settle();
        }
    }

    fn points(&self) -> Vec<Ioa> {
        self.events
            .iter()
            .filter_map(|e| match e {
                Event::Point(p) => Some(p.ioa),
                _ => None,
            })
            .collect()
    }

    fn gi_and_update(&mut self) {
        self.master.start(self.now).unwrap();
        self.run(300);
        assert!(self.master.is_started(), "the link came up: {:?}", self.events);
        self.master.interrogate(CA, Interrogation::STATION, self.now).unwrap();
        self.run(1000);
        let mut points = self.points();
        points.sort_unstable();
        assert_eq!(points, [Ioa(100), Ioa(101), Ioa(200)], "{:?}", self.events);
        assert!(self.events.iter().any(|e| matches!(e, Event::InterrogationComplete { common_address: CA, .. })), "{:?}", self.events);
        self.events.clear();
        self.outstation.update(CA, Ioa(101), true).unwrap();
        self.run(500);
        assert_eq!(self.points(), [Ioa(101)], "{:?}", self.events);
    }
}

#[test]
fn stations_over_an_unbalanced_link() {
    let rtu = LinkAddress(9);
    let config = Config { poll_interval: Duration::from_millis(20), ..Config::default() };
    Pair::new(Cs101Link::primary(&[rtu], config).unwrap(), Cs101Link::secondary(rtu, config).unwrap()).gi_and_update();
}

#[test]
fn stations_over_a_balanced_link() {
    let (a, b) = (LinkAddress(1), LinkAddress(2));
    let config = Config::default();
    Pair::new(Cs101Link::balanced(Role::Controlling, a, b, config).unwrap(), Cs101Link::balanced(Role::Controlled, b, a, config).unwrap()).gi_and_update();
}

#[test]
fn a_command_queued_for_a_silent_station_is_withdrawn_when_it_times_out() {
    let rtu = LinkAddress(9);
    let config = Config { poll_interval: Duration::from_millis(20), ..Config::default() };
    let mut p = Pair::new(Cs101Link::primary(&[rtu], config).unwrap(), Cs101Link::secondary(rtu, config).unwrap());
    p.master.start(p.now).unwrap();
    p.run(300);
    assert!(p.master.is_started());
    // The poll is on the line when both commands arrive: they queue in the link.
    p.now += Duration::from_millis(20);
    Protocol::handle_timeout(&mut p.master, p.now);
    while Protocol::poll_output(&mut p.master).is_some() {}
    for ioa in [1, 2] {
        p.master.command(CA, Ioa(ioa), Command::single(true), p.now).unwrap();
    }
    assert_eq!(p.master.link().queued(rtu, iec60870::cs101::Class::One), 2);
    p.now += Duration::from_secs(16);
    Protocol::handle_timeout(&mut p.master, p.now);
    assert_eq!(p.master.link().queued(rtu, iec60870::cs101::Class::One), 0, "nothing is left to be sent later");
}

/// A master whose link came up at time zero against a scripted peer (address 9).
fn scripted(link: Cs101Link, up: &[&[u8]]) -> ControllingStation<Cs101Link> {
    let config = ClientConfig { profile: Profile::IEC101, confirmation_timeout: Duration::from_millis(200), ..ClientConfig::default() };
    let mut master = ControllingStation::new(link, config, clock);
    master.start(Instant::ZERO).unwrap();
    for bytes in up {
        Protocol::handle_input(&mut master, bytes, Instant::ZERO);
    }
    assert!(master.is_started());
    commands_sent(&mut master);
    master
}

/// Takes all output; the object addresses of the single commands in it.
fn commands_sent(master: &mut ControllingStation<Cs101Link>) -> Vec<u8> {
    let mut sent = Vec::new();
    while let Some(o) = Protocol::poll_output(master) {
        if let LinkOutput::Transmit(b) = o
            && b[0] == 0x68
            && b[6] == TypeId::C_SC_NA_1.0
        {
            sent.push(b[10]);
        }
    }
    sent
}

const RESET_ACK: &[u8] = &[0xE5];

#[test]
fn an_answer_after_the_deadline_does_not_send_the_expired_command_queued_in_the_link() {
    let config = Config { poll_interval: Duration::from_millis(20), ..Config::default() };
    let link = Cs101Link::primary(&[LinkAddress(9)], config).unwrap();
    // The poll that follows the reset is on the line, so both commands wait in the link.
    let mut master = scripted(link, &[&[0x10, 0x0B, 9, 0x14, 0x16], RESET_ACK]);
    let at = |ms| Instant::ZERO + Duration::from_millis(ms);
    master.command(CA, Ioa(1), Command::single(true), at(0)).unwrap();
    master.command(CA, Ioa(2), Command::single(true), at(150)).unwrap();
    assert!(commands_sent(&mut master).is_empty());
    Protocol::handle_input(&mut master, &[0xE5], at(200));
    assert_eq!(commands_sent(&mut master), [2]);
}

#[test]
fn a_refused_command_is_not_repeated_after_its_deadline() {
    // A balanced peer answers "busy"; the link would send the command again after a pause.
    let new = || {
        let link = Cs101Link::balanced(Role::Controlling, LinkAddress(1), LinkAddress(9), Config::default()).unwrap();
        let mut master = scripted(link, &[&[0x10, 0x0B, 9, 0x14, 0x16], RESET_ACK]);
        master.command(CA, Ioa(1), Command::single(true), Instant::ZERO).unwrap();
        assert_eq!(commands_sent(&mut master), [1]);
        Protocol::handle_input(&mut master, &[0x10, 0x01, 9, 0x0A, 0x16], Instant::ZERO + Duration::from_millis(190));
        assert!(commands_sent(&mut master).is_empty());
        master
    };
    let now = Instant::ZERO + Duration::from_millis(300);
    let mut by_timer = new();
    Protocol::handle_timeout(&mut by_timer, now);
    assert!(commands_sent(&mut by_timer).is_empty());
    let mut by_request = new();
    by_request.command(CA, Ioa(2), Command::single(true), now).unwrap();
    assert_eq!(commands_sent(&mut by_request), [2]);
}

/// Cyclic data waits in class 2 while events go first in class 1: what was read before the event
/// must not follow it.
#[test]
fn a_cyclic_value_never_arrives_after_a_newer_event() {
    let config = Config { queue_len: 4, ..Config::default() };
    for (name, master, outstation) in [
        ("unbalanced", Cs101Link::primary(&[LinkAddress(1)], config).unwrap(), Cs101Link::secondary(LinkAddress(1), config).unwrap()),
        (
            "balanced",
            Cs101Link::balanced(Role::Controlling, LinkAddress(1), LinkAddress(2), config).unwrap(),
            Cs101Link::balanced(Role::Controlled, LinkAddress(2), LinkAddress(1), config).unwrap(),
        ),
    ] {
        let mut db = Database::new();
        db.insert(CA, Ioa(1), 0i16).cyclic(true);
        let config = ServerConfig { cyclic_period: Duration::from_millis(70), ..ServerConfig::default() };
        let mut pair = Pair::with(master, outstation, db, config);
        pair.master.start(pair.now).unwrap();
        pair.run(500);
        for i in 1..600i16 {
            // Time passes at the station while the line is busy.
            pair.now += Duration::from_millis(10);
            if i % 4 != 0 {
                pair.outstation.update(CA, Ioa(1), i).unwrap();
            }
            pair.outstation.handle_timeout(pair.now);
            if i % 7 == 0 {
                pair.run(20);
            }
        }
        pair.run(5000);
        let (mut newest, mut scans) = (0, 0);
        for e in &pair.events {
            let Event::Point(Point { value: Value::Scaled(v), cause, .. }) = e else { continue };
            if cause.cause == Cause::SPONTANEOUS {
                newest = v.value;
            } else {
                scans += 1;
                assert!(v.value >= newest, "{name}: {v:?} after {newest}");
            }
        }
        assert!(scans > 20 && newest == 599, "{name}: {scans} scans, newest {newest}");
    }
}
