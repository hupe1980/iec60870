//! The committed captures of real attack traffic: every frame decodes and re-encodes, and the
//! fuzz targets start from them. An outstation refuses their commands.
//!
//! `IEC60870_FUZZ_SEEDS=<dir>` writes the seeds, one directory per fuzz target. The captures are
//! not in the published crate, where the test skips.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::type_complexity, clippy::indexing_slicing, clippy::panic)]

use std::collections::BTreeSet;
use std::path::{Path, PathBuf};

use iec60870::cs104::{Apci, Cs104Link, FrameSplitter};
use iec60870::driver::{Output as LinkOutput, Protocol};
use iec60870::prelude::*;
use iec60870::station::{ControlledStation, Database, GroupId, Output, RefuseCommands, ServerConfig};

#[path = "support/harness/cs104.rs"]
mod link;
#[path = "support/pcap.rs"]
mod pcap;
#[path = "support/harness/station.rs"]
mod station;

/// Frames by kind, as Wireshark 4.6 counts them.
#[derive(Debug, Default, PartialEq)]
struct Count {
    i: usize,
    s: usize,
    u: usize,
}

fn read(name: &str) -> Option<Vec<u8>> {
    let dir = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/captures/industroyer2");
    if !dir.is_dir() {
        println!("skipped: the published crate has no captures");
        return None;
    }
    Some(std::fs::read(dir.join(name)).unwrap())
}

#[test]
fn every_industroyer2_frame_round_trips() {
    let mut asdus = BTreeSet::new();
    let mut streams = BTreeSet::new();
    for (name, expected) in [("Industroyer2_Sample1.pcap", Count { i: 212, s: 71, u: 20 }), ("Industroyer2_Sample2.pcap", Count { i: 354, s: 118, u: 55 })] {
        let Some(capture) = read(name) else { return };
        let mut count = Count::default();
        for stream in pcap::tcp_streams(&capture) {
            let mut splitter = FrameSplitter::new();
            let mut input = stream.as_slice();
            let mut seen = Vec::new();
            while let Some(frame) = splitter.next_frame(&mut input) {
                let apdu = frame.unwrap();
                seen.extend(apdu.to_vec().unwrap());
                match apdu.apci {
                    Apci::I { .. } => {
                        count.i += 1;
                        let asdu = Asdu::decode(apdu.asdu, &Profile::IEC104).unwrap();
                        assert!(!matches!(asdu.objects, Objects::Raw(_)), "{asdu}");
                        assert_eq!(asdu.to_vec(&Profile::IEC104).unwrap(), apdu.asdu, "{asdu}");
                        asdus.insert(apdu.asdu.to_vec());
                    }
                    Apci::S { .. } => count.s += 1,
                    Apci::U(_) => count.u += 1,
                }
            }
            assert_eq!(splitter.buffered(), 0, "{name} ends inside a frame");
            assert_eq!(seen, stream);
            streams.insert(stream);
        }
        assert_eq!(count, expected, "{name}");
    }

    // The checks of the fuzz targets hold on their seeds.
    let mut seeds: Vec<(&str, Vec<u8>)> = Vec::new();
    for stream in streams {
        link::apci(&stream);
        // Controlled role, k = w = 8, then the stream in chunks of at most 31 octets.
        let mut script = vec![0x7F];
        for chunk in stream.chunks(31) {
            script.push((chunk.len() as u8) << 3);
            script.extend(chunk);
        }
        link::link(&script);
        seeds.push(("cs104_link", script));
        seeds.push(("apci", stream));
    }
    // One master sends every distinct ASDU.
    let script: Vec<u8> = asdus.iter().filter(|a| a.len() < 64).flat_map(|a| [&[0, a.len() as u8], a.as_slice()].concat()).collect();
    station::station(&script);
    seeds.push(("controlled_station", script));
    for asdu in asdus {
        // The 104 field widths, maximum length and types.
        seeds.push(("asdu_any", [&[0x2B, 249], asdu.as_slice()].concat()));
        seeds.push(("asdu_cs104", asdu));
    }

    if let Some(dir) = std::env::var_os("IEC60870_FUZZ_SEEDS").map(PathBuf::from) {
        for (n, (target, seed)) in seeds.iter().enumerate() {
            std::fs::create_dir_all(dir.join(target)).unwrap();
            std::fs::write(dir.join(target).join(format!("industroyer2-{n}")), seed).unwrap();
        }
    }
}

/// The breakers the malware wanted, on an outstation that refuses its commands: each is answered
/// negatively, and nothing changes.
#[test]
fn an_outstation_refuses_the_commands_of_industroyer2() {
    let mut commands = BTreeSet::new();
    for name in ["Industroyer2_Sample1.pcap", "Industroyer2_Sample2.pcap"] {
        let Some(capture) = read(name) else { return };
        for stream in pcap::tcp_streams(&capture) {
            let mut splitter = FrameSplitter::new();
            let mut input = stream.as_slice();
            while let Some(frame) = splitter.next_frame(&mut input) {
                let asdu = frame.unwrap().asdu;
                let decoded = Asdu::decode(asdu, &Profile::IEC104);
                if decoded.is_ok_and(|a| a.cot.cause == Cause::ACTIVATION && matches!(a.objects, Objects::SingleCommand(_) | Objects::DoubleCommand(_))) {
                    commands.insert(asdu.to_vec());
                }
            }
        }
    }
    assert!(commands.len() > 10, "{}", commands.len());

    let mut db = Database::new();
    for bytes in &commands {
        let asdu = Asdu::decode(bytes, &Profile::IEC104).unwrap();
        let (ioa, kind) = match &asdu.objects {
            Objects::SingleCommand(o) => (o[0].ioa, CommandKind::Single),
            Objects::DoubleCommand(o) => (o[0].ioa, CommandKind::Double),
            other => panic!("{other:?}"),
        };
        db.command(asdu.common_address, ioa, kind).mode(CommandMode::DirectOrSelect);
    }
    let config = ServerConfig { end_of_initialization: None, ..ServerConfig::default() };
    let mut station = ControlledStation::new(db, config, Cp56Time2a::default);
    let connection = station.attach(Cs104Link::controlled(), GroupId(0));
    let mut master = Cs104Link::controlling();
    let now = Instant::ZERO;
    master.start(now).unwrap();
    let mut answers = Vec::new();
    let mut waiting = commands.iter();
    loop {
        while let Some(output) = station.poll_output() {
            if let Output::Transmit { bytes, .. } = output {
                master.handle_input(&bytes, now);
            }
        }
        let mut moved = false;
        while let Some(output) = Protocol::poll_output(&mut master) {
            match output {
                LinkOutput::Transmit(bytes) => {
                    moved = true;
                    station.handle_input(connection, &bytes, now, &mut RefuseCommands);
                }
                LinkOutput::Event(iec60870::cs104::Event::Asdu(bytes)) => answers.push(Asdu::decode(&bytes, &Profile::IEC104).unwrap()),
                _ => {}
            }
        }
        if !moved {
            let Some(command) = waiting.next() else { break };
            master.submit(command, now).unwrap();
        }
    }
    assert_eq!(answers.len(), commands.len());
    assert!(answers.iter().all(|a| a.cot.negative && a.cot.cause == Cause::ACTIVATION_CON), "{answers:?}");
}
