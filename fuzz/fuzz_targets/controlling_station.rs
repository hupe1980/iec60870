//! A controlling station fed a script of requests, cancellations, answers, arbitrary ASDUs, raw
//! octets and time.
#![no_main]

#[path = "../../tests/support/harness/master.rs"]
mod harness;

libfuzzer_sys::fuzz_target!(|data: &[u8]| harness::master(data));
