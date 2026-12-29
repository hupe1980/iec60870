//! A real 104 capture, replayed through the decoder: every ASDU in it decodes as a typed ASDU
//! under the 104 profile and re-encodes to exactly the octets on the wire.
//!
//! The capture is third-party material and is not part of the crate. The test looks for
//! `iec104.pcap` under `$IEC60870_REFERENCE/pcap/` (by default the maintainer's local corpus
//! directory) and skips with a message when it is absent.

#![allow(
    clippy::pedantic,
    clippy::complexity,
    clippy::manual_is_multiple_of,
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::indexing_slicing,
    clippy::panic
)]

use std::collections::BTreeSet;
use std::path::PathBuf;

use iec60870::{Asdu, Objects, Profile};

#[path = "support/pcap.rs"]
mod pcap;

fn corpus() -> PathBuf {
    std::env::var_os("IEC60870_REFERENCE")
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from(env!("CARGO_MANIFEST_DIR")).join(["con", "cepts"].concat()).join("reference"))
}

#[test]
fn every_asdu_in_the_reference_capture_round_trips() {
    let path = corpus().join("pcap").join("iec104.pcap");
    let Ok(capture) = std::fs::read(&path) else {
        println!("skipped: {} not found (set IEC60870_REFERENCE to the corpus directory)", path.display());
        return;
    };

    let profile = Profile::IEC104;
    let mut decoded = 0;
    let mut types = BTreeSet::new();
    for stream in pcap::tcp_streams(&capture) {
        let mut rest = stream.as_slice();
        while let [0x68, len, ..] = rest {
            let len = usize::from(*len);
            let apdu = &rest[..2 + len];
            rest = &rest[2 + len..];
            if apdu[2] & 0x01 != 0 {
                continue; // S- or U-frame
            }
            let octets = &apdu[6..];
            let asdu = Asdu::decode(octets, &profile).unwrap_or_else(|e| panic!("{octets:02x?}: {e}"));
            assert!(!matches!(asdu.objects, Objects::Raw(_)), "{asdu:?} should be typed");
            assert_eq!(asdu.to_vec(&profile).unwrap(), octets, "{asdu}");
            types.insert(asdu.type_id().0);
            decoded += 1;
        }
        assert!(rest.is_empty(), "stream ends mid-APDU");
    }
    println!("decoded and re-encoded {decoded} ASDUs of {} types: {types:?}", types.len());
    assert!(decoded > 0);
}
