//! Every input the `apci` and `cs104_link` fuzz targets once crashed on, replayed forever.
//!
//! `fuzz/regressions/apci/<bug>.bin` and `fuzz/regressions/cs104_link/<bug>.bin` hold the
//! inputs, named after the bug; each runs through the same checks as its fuzz target.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::indexing_slicing, clippy::panic)]
#![allow(clippy::doc_markdown, clippy::too_many_lines, clippy::assert_is_empty, clippy::cast_lossless)]

use std::fs;
use std::path::Path;

#[path = "support/harness/cs104.rs"]
mod harness;

fn replay(dir: &str, check: fn(&[u8])) -> usize {
    let dir = Path::new(env!("CARGO_MANIFEST_DIR")).join("fuzz").join("regressions").join(dir);
    let Ok(entries) = fs::read_dir(&dir) else {
        println!("no {} directory; nothing to replay", dir.display());
        return 0;
    };
    let mut n = 0;
    for entry in entries.flatten() {
        let path = entry.path();
        if path.extension().is_some_and(|e| e == "bin") {
            check(&fs::read(&path).unwrap());
            n += 1;
        }
    }
    n
}

#[test]
fn every_committed_apci_input_replays_cleanly() {
    println!("replayed {} apci inputs", replay("apci", harness::apci));
}

#[test]
fn every_committed_link_input_replays_cleanly() {
    println!("replayed {} cs104_link inputs", replay("cs104_link", harness::link));
}

#[test]
fn the_harness_accepts_the_shapes_it_was_written_for() {
    harness::apci(&[0x68, 4, 7, 0, 0, 0, 0x68, 4, 0x0B, 0, 0, 0]);
    harness::apci(&[]);
    // Controlled role: STARTDT act in, an I-frame in, a tick, a submit.
    let mut script = vec![0x01, 6 << 3, 0x68, 4, 7, 0, 0, 0];
    script.extend([16 << 3, 0x68, 14, 0, 0, 0, 0, 0x64, 1, 6, 0, 1, 0, 0, 0, 0, 0x14]);
    script.extend([(4 << 3) | 2, (9 << 3) | 3]);
    harness::link(&script);
}

mod published_flaws {
    //! The causes that recur in advisories for other 104 stacks, each refused here.
    use iec60870::Profile;
    use iec60870::cs104::{Config, Cs104Link, Event, Role};
    use iec60870::driver::Output;
    use iec60870::time::Instant;
    use iec60870::{Asdu, Objects};

    /// Events and octets a controlled link answers `input` with.
    fn answer(input: &[u8]) -> (Vec<Event>, Vec<u8>, bool) {
        let mut link = Cs104Link::new(Role::Controlled, Config::default()).unwrap();
        link.handle_timeout(Instant::ZERO);
        link.handle_input(input, Instant::ZERO);
        let (mut events, mut wire) = (Vec::new(), Vec::new());
        while let Some(output) = link.poll_output() {
            match output {
                Output::Event(e) => events.push(e),
                Output::Transmit(bytes) => wire.extend(bytes),
                Output::Deadline(_) => {}
            }
        }
        (events, wire, link.is_closed())
    }

    #[test]
    fn an_object_count_beyond_the_octets_is_refused_for_every_type() {
        let profile = Profile::default();
        for type_id in 0..=255u8 {
            for count in [2, 127, 128 | 2, 255] {
                // One object's address and one octet, whatever the count claims.
                let asdu = [type_id, count, 3, 0, 1, 0, 1, 0, 0, 0];
                // Undefined types are handed on as the octets they are.
                let refused = !matches!(Asdu::decode(&asdu, &profile), Ok(a) if !matches!(a.objects, Objects::Raw(_)));
                assert!(refused, "type {type_id}, count {count}");
            }
        }
    }

    #[test]
    fn more_objects_than_an_asdu_holds_are_not_encoded() {
        use iec60870::prelude::*;
        let mut data = vec![13, 60, 3, 0, 1, 0];
        for i in 0..60u8 {
            data.extend([i, 0, 0, 0, 0, 0, 0, 0]);
        }
        assert!(Asdu::decode(&data, &Profile::default()).is_err(), "longer than an APDU allows");
        let object = InformationObject::new(Ioa(1), Segment { name: 1, section: 1, data: vec![0; 250] });
        assert!(Asdu::new(CommonAddress(1), Cause::FILE_TRANSFER, object).to_vec(&Profile::default()).is_err());
    }

    #[test]
    fn an_apdu_length_below_four_closes_the_connection() {
        for length in 0..4u8 {
            let mut input = vec![0x68, length];
            input.extend([7, 0, 0, 0]);
            let (events, _, closed) = answer(&input);
            assert!(closed, "length {length}: {events:?}");
            assert!(!events.iter().any(|e| matches!(e, Event::Asdu(_) | Event::Started)));
        }
    }

    #[test]
    fn an_asdu_before_startdt_never_reaches_the_station() {
        let frame = [0x68, 14, 0, 0, 0, 0, 0x64, 1, 6, 0, 1, 0, 0, 0, 0, 0x14];
        let (events, wire, closed) = answer(&frame);
        assert!(closed && wire.is_empty(), "{wire:02x?}");
        assert!(!events.iter().any(|e| matches!(e, Event::Asdu(_))), "{events:?}");
    }
}
