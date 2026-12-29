//! The `controlling_station` harness, shared by the fuzz target and `tests/regressions_station.rs`.
//!
//! A controlling station runs over a 104 link; the input is a script: each step's first octet
//! picks an action — a request, a cancellation, an ASDU from the outstation (through a real
//! link, so it is numbered), an answer mirroring what was last received, raw octets, time that
//! passes with or without the timer being run — and the rest of the step is its argument.
//! Nothing may panic, every request ends once, and a command reported as never sent never
//! reaches the outstation.

#![allow(dead_code)]

use core::time::Duration;
use std::collections::{BTreeMap, BTreeSet};

use iec60870::cs104::{self, Cs104Link};
use iec60870::driver::{Output, Protocol};
use iec60870::prelude::*;
use iec60870::station::{Awaiting, ClientConfig, ControllingStation, RequestId};

fn clock() -> Cp56Time2a {
    Cp56Time2a::from_unix_millis(1_795_000_000_000).unwrap_or_default()
}

struct Pair {
    master: ControllingStation<Cs104Link>,
    peer: Cs104Link,
    last: Option<Asdu>,
    /// The commands issued, each with a value of its own.
    commands: BTreeMap<RequestId, i16>,
    /// The command values that reached the outstation.
    arrived: BTreeSet<i16>,
    ended: BTreeSet<RequestId>,
}

pub fn master(data: &[u8]) {
    let ca = CommonAddress(1);
    let config = ClientConfig { confirmation_timeout: Duration::from_secs(4), termination_timeout: Duration::from_secs(6), ..ClientConfig::default() };
    let link = cs104::Config { k: 2, w: 1, ..cs104::Config::default() };
    let Ok(link) = Cs104Link::new(cs104::Role::Controlling, link) else { return };
    let mut pair = Pair {
        master: ControllingStation::new(link, config, clock),
        peer: Cs104Link::controlled(),
        last: None,
        commands: BTreeMap::new(),
        arrived: BTreeSet::new(),
        ended: BTreeSet::new(),
    };
    let mut now = Instant::ZERO;
    let mut value = 0;
    let _ = pair.master.start(now);
    pair.pump(now);
    let mut rest = data;
    while let Some((&op, tail)) = rest.split_first() {
        let len = usize::from(tail.first().copied().unwrap_or(0) % 64);
        let arg = tail.get(1..).unwrap_or_default();
        let (arg, next) = arg.split_at(len.min(arg.len()));
        rest = next;
        let first = arg.first().copied().unwrap_or(0);
        let ioa = Ioa(u32::from(first % 3));
        match op % 10 {
            0 | 1 => {
                value += 1;
                let command = Command::setpoint_scaled(value);
                let request = match op / 10 % 4 {
                    0 => pair.master.command(ca, ioa, command, now),
                    1 => pair.master.select(ca, ioa, command, now),
                    2 => pair.master.cancel_select(ca, ioa, command, now),
                    _ => pair.master.select_and_execute(ca, ioa, command, now),
                };
                if let Ok(id) = request {
                    pair.commands.insert(id, value);
                }
            }
            2 => {
                let _ = match first % 4 {
                    0 => pair.master.interrogate(ca, Interrogation::STATION, now),
                    1 => pair.master.read(ca, ioa, now),
                    2 => pair.master.test_command(ca, now),
                    _ => pair.master.clock_sync(ca, now),
                };
            }
            3 => {
                if let Some((&id, _)) = pair.commands.iter().nth(usize::from(first)) {
                    let open = pair.master.is_pending(id);
                    // False for an open request too, if its time was up.
                    let cancelled = pair.master.cancel(id, now);
                    assert!((open || !cancelled) && !pair.master.is_pending(id));
                }
            }
            4 => {
                if !arg.is_empty() {
                    let _ = pair.peer.submit(arg, now);
                }
            }
            5 | 6 => {
                if let Some(mut answer) = pair.last.clone() {
                    answer.cot.cause =
                        [Cause::ACTIVATION_CON, Cause::ACTIVATION_TERMINATION, Cause::DEACTIVATION_CON, Cause::UNKNOWN_IOA][usize::from(first % 4)];
                    answer.cot.negative = first & 0x40 != 0;
                    if let Ok(bytes) = answer.to_vec(&Profile::IEC104) {
                        let _ = pair.peer.submit(&bytes, now);
                    }
                }
            }
            7 => pair.master.handle_input(arg, now),
            8 => now += Duration::from_millis(u64::from(first) * 20), // input may come before the timer
            _ => {
                now += Duration::from_millis(u64::from(first) * 20);
                pair.peer.handle_timeout(now);
                pair.master.handle_timeout(now);
            }
        }
        pair.pump(now);
    }
}

impl Pair {
    fn pump(&mut self, now: Instant) {
        for _ in 0..256 {
            let mut moved = false;
            while let Some(o) = self.master.poll_output() {
                match o {
                    Output::Transmit(bytes) => {
                        moved = true;
                        self.peer.handle_input(&bytes, now);
                    }
                    Output::Event(Event::Request { id, progress: Progress::Completed | Progress::Failed(_) }) if self.ended.contains(&id) => {
                        panic!("{id} ended twice")
                    }
                    Output::Event(Event::Request { id, progress: Progress::Failed(e) }) => {
                        self.ended.insert(id);
                        // A select-before-operate may have sent its select and not its execute.
                        if let Error::Timeout(Awaiting::Transmission) | Error::Cancelled(Awaiting::Transmission) = e
                            && let Some(value) = self.commands.get(&id)
                        {
                            assert!(!self.arrived.contains(value), "{id} was reported as never sent");
                            self.commands.remove(&id);
                        }
                    }
                    Output::Event(Event::Request { id, progress: Progress::Completed }) => {
                        self.ended.insert(id);
                    }
                    _ => {}
                }
            }
            while let Some(o) = self.peer.poll_output() {
                match o {
                    Output::Transmit(bytes) => {
                        moved = true;
                        self.master.handle_input(&bytes, now);
                    }
                    Output::Event(cs104::Event::Asdu(bytes)) => {
                        let Ok(asdu) = Asdu::decode(&bytes, &Profile::IEC104) else { continue };
                        if let Objects::SetpointScaled(o) = &asdu.objects
                            && asdu.cot.cause == Cause::ACTIVATION
                            && !o.iter().any(|o| o.element.qualifier.is_select())
                        {
                            for o in o {
                                assert!(self.commands.values().any(|v| *v == o.element.value), "an execute after it was reported as never sent");
                                assert!(self.arrived.insert(o.element.value), "an execute went out twice");
                            }
                        }
                        self.last = Some(asdu);
                    }
                    _ => {}
                }
            }
            if !moved {
                return;
            }
        }
    }
}
