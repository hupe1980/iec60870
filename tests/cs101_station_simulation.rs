//! Both stations over a 101 line that loses frames, on virtual time and in both transmission
//! modes: `SIM_SEEDS` seeds each (default 1000).
//!
//! Commands, cancellations and updates come at random. Per seed: every request ends exactly
//! once; a command is executed at most once; one reported as never sent is never executed, and
//! one reported complete was; every update arrives, in order, or is reported lost.
#![allow(clippy::unwrap_used, clippy::indexing_slicing, clippy::panic, clippy::cast_possible_truncation)]

use std::collections::{BTreeMap, BTreeSet};
use std::time::Duration;

use iec60870::cs101::{Config, Cs101Link, LinkAddress, Role};
use iec60870::driver::{Output as LinkOutput, Protocol};
use iec60870::prelude::*;
use iec60870::station::{
    Awaiting, ClientConfig, ConnectionId, ControlledStation, ControllingStation, Database, GroupId, Output, RequestId, ServerConfig, ServerEvent,
};

const CA: CommonAddress = CommonAddress(1);
const COMMANDS: [Ioa; 2] = [Ioa(5000), Ioa(5001)];

fn clock() -> Cp56Time2a {
    Cp56Time2a::from_unix_millis(1_795_000_000_000).unwrap()
}

struct Rng(u64);

impl Rng {
    fn below(&mut self, n: u64) -> u64 {
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 7;
        self.0 ^= self.0 << 17;
        self.0 % n
    }
}

/// Counts the executes by value: every command has its own.
#[derive(Default)]
struct Process(BTreeMap<i16, u32>);

impl CommandHandler for Process {
    fn execute(&mut self, r: &CommandRequest, _: &dyn PointSource) -> Decision {
        let Command::Scaled(c) = r.command else { panic!("{r}") };
        *self.0.entry(c.value).or_default() += 1;
        Decision::Accept
    }
}

struct Sim {
    rng: Rng,
    /// Frames lost, in percent.
    loss: u64,
    now: Instant,
    master: ControllingStation<Cs101Link>,
    outstation: ControlledStation<Cs101Link>,
    connection: ConnectionId,
    process: Process,
    commands: BTreeMap<RequestId, i16>,
    ended: BTreeMap<RequestId, Progress>,
    received: Vec<i16>,
    sent: i16,
    lost: usize,
}

#[derive(Default)]
struct Totals {
    completed: usize,
    unsent: usize,
    unknown: usize,
}

impl Sim {
    fn new(seed: u64, balanced: bool) -> Sim {
        let mut rng = Rng(seed.wrapping_mul(0x9E37_79B9_7F4A_7C15) | 1);
        for _ in 0..4 {
            rng.below(2);
        }
        let (a, b) = (LinkAddress(1), LinkAddress(2));
        let config = Config { poll_interval: Duration::from_millis(50), ..Config::default() };
        let (master, outstation) = if balanced {
            (Cs101Link::balanced(Role::Controlling, a, b, config).unwrap(), Cs101Link::balanced(Role::Controlled, b, a, config).unwrap())
        } else {
            (Cs101Link::primary(&[a], config).unwrap(), Cs101Link::secondary(a, config).unwrap())
        };
        let mut db = Database::new();
        db.insert(CA, Ioa(100), 0i16);
        for ioa in COMMANDS {
            db.command(CA, ioa, CommandKind::Scaled).mode(CommandMode::DirectOrSelect);
        }
        let server = ServerConfig { profile: Profile::IEC101, end_of_initialization: None, event_capacity: 24, ..ServerConfig::default() };
        let mut outstation_station = ControlledStation::new(db, server, clock);
        let connection = outstation_station.attach(outstation, GroupId(0));
        let client = ClientConfig {
            profile: Profile::IEC101,
            confirmation_timeout: Duration::from_millis(600),
            termination_timeout: Duration::from_millis(900),
            ..ClientConfig::default()
        };
        let mut master = ControllingStation::new(master, client, clock);
        master.start(Instant::ZERO).unwrap();
        Sim {
            loss: [0, 3, 15, 40][rng.below(4) as usize],
            rng,
            now: Instant::ZERO,
            master,
            outstation: outstation_station,
            connection,
            process: Process::default(),
            commands: BTreeMap::new(),
            ended: BTreeMap::new(),
            received: Vec::new(),
            sent: 0,
            lost: 0,
        }
    }

    fn arrives(&mut self) -> bool {
        self.rng.below(100) >= self.loss
    }

    fn settle(&mut self) {
        loop {
            let mut moved = false;
            while let Some(o) = self.master.poll_output() {
                match o {
                    LinkOutput::Transmit(bytes) => {
                        moved = true;
                        if self.arrives() {
                            self.outstation.handle_input(self.connection, &bytes, self.now, &mut self.process);
                        }
                    }
                    LinkOutput::Event(Event::Point(p)) => {
                        let Value::Scaled(v) = p.value else { panic!("{p}") };
                        self.received.push(v.value);
                    }
                    LinkOutput::Event(Event::Request { id, progress: end @ (Progress::Completed | Progress::Failed(_)) }) => {
                        assert!(self.ended.insert(id, end).is_none(), "{id} ended twice");
                    }
                    _ => {}
                }
            }
            while let Some(o) = self.outstation.poll_output() {
                match o {
                    Output::Transmit { bytes, .. } => {
                        moved = true;
                        if self.arrives() {
                            self.master.handle_input(&bytes, self.now);
                        }
                    }
                    Output::Event(ServerEvent::EventsLost { count, .. }) => self.lost += count,
                    _ => {}
                }
            }
            if !moved {
                return;
            }
        }
    }

    fn step(&mut self) {
        self.now += Duration::from_millis(10);
        // Input may well arrive before the timer runs.
        if self.rng.below(2) == 0 {
            self.master.handle_timeout(self.now);
            self.outstation.handle_timeout(self.now);
        } else {
            self.outstation.handle_timeout(self.now);
            self.settle();
            self.master.handle_timeout(self.now);
        }
        self.settle();
    }

    fn act(&mut self, next: &mut i16) {
        match self.rng.below(60) {
            0..=2 => {
                self.sent += 1;
                self.outstation.update(CA, Ioa(100), self.sent).unwrap();
            }
            3 | 4 => {
                let (ioa, value) = (COMMANDS[self.rng.below(2) as usize], Command::setpoint_scaled(*next));
                let request = if self.rng.below(2) == 0 {
                    self.master.command(CA, ioa, value, self.now)
                } else {
                    self.master.select_and_execute(CA, ioa, value, self.now)
                };
                if let Ok(id) = request {
                    self.commands.insert(id, *next);
                    *next += 1;
                }
            }
            5 => {
                let open: Vec<_> = self.commands.keys().copied().filter(|id| self.master.is_pending(*id)).collect();
                if let Some(id) = open.first() {
                    assert!(self.master.cancel(*id, self.now));
                }
            }
            _ => {}
        }
    }

    fn run(mut self, seed: u64, totals: &mut Totals) {
        let mut next = 1;
        for _ in 0..1500 {
            self.act(&mut next);
            self.step();
        }
        self.loss = 0;
        for _ in 0..2500 {
            self.step();
        }
        if std::env::var("SIM_SEED").is_ok() {
            println!("sent {}, received {:?}, lost {}, owed {}", self.sent, self.received, self.lost, self.outstation.pending_events(GroupId(0)));
        }
        for (id, value) in &self.commands {
            let executed = self.process.0.get(value).copied().unwrap_or(0);
            assert!(executed <= 1, "seed {seed}: {id} executed {executed} times");
            match self.ended.get(id) {
                Some(Progress::Completed) => {
                    assert_eq!(executed, 1, "seed {seed}: {id} completed");
                    totals.completed += 1;
                }
                Some(Progress::Failed(Error::Timeout(Awaiting::Transmission) | Error::Cancelled(Awaiting::Transmission))) => {
                    assert_eq!(executed, 0, "seed {seed}: {id} was reported as never sent");
                    totals.unsent += 1;
                }
                Some(_) => totals.unknown += 1,
                None => panic!("seed {seed}: {id} never ended"),
            }
        }
        let mut seen = BTreeSet::new();
        let first: Vec<_> = self.received.iter().copied().filter(|v| seen.insert(*v)).collect();
        assert!(first.is_sorted(), "seed {seed}: out of order: {first:?}");
        assert!(first.len() + self.lost >= self.sent as usize, "seed {seed}: {} of {} arrived, {} reported lost", first.len(), self.sent, self.lost);
        if self.sent > 0 {
            assert_eq!(first.last(), Some(&self.sent), "seed {seed}: the last value arrives");
        }
    }
}

fn run(balanced: bool) {
    let seeds: u64 = std::env::var("SIM_SEEDS").ok().and_then(|s| s.parse().ok()).unwrap_or(1000);
    let one: Option<u64> = std::env::var("SIM_SEED").ok().and_then(|s| s.parse().ok());
    let mut totals = Totals::default();
    for seed in one.map_or(1..seeds + 1, |s| s..s + 1) {
        Sim::new(seed, balanced).run(seed, &mut totals);
    }
    println!("{} completed, {} never sent, {} unknown", totals.completed, totals.unsent, totals.unknown);
    assert!(one.is_some() || seeds < 20 || totals.completed > 0 && totals.unsent > 0 && totals.unknown > 0);
}

#[test]
fn commands_and_events_stay_certain_over_an_unbalanced_line_that_loses_frames() {
    run(false);
}

#[test]
fn commands_and_events_stay_certain_over_a_balanced_line_that_loses_frames() {
    run(true);
}
