//! The controlling station: every acceptance scenario and edge case, sans-IO, against a
//! scripted outstation link.
#![allow(clippy::unwrap_used, clippy::indexing_slicing, clippy::panic)]
#![allow(clippy::assert_is_empty, clippy::too_many_lines, clippy::doc_markdown, clippy::cast_lossless, clippy::cast_precision_loss, clippy::similar_names)]

mod station_support;

use std::time::Duration;

use iec60870::prelude::*;
use iec60870::station::{ClientConfig, Error, Parameter};
use station_support::{MasterRig, clock};

const CA: CommonAddress = CommonAddress(1);

fn rig() -> MasterRig {
    MasterRig::new(ClientConfig::default())
}

#[test]
fn gi_confirmed_answered_and_terminated_completes() {
    let mut r = rig();
    let id = r.master.interrogate(CA, Interrogation::STATION, r.now).unwrap();
    r.pump();
    assert_eq!(r.received[0].type_id(), TypeId::C_IC_NA_1);
    assert_eq!(r.received[0].cot, Cot::ACTIVATION);
    r.mirror(Cause::ACTIVATION_CON, false);
    r.reply(&Asdu::new(
        CA,
        Cot::INTERROGATED_BY_STATION,
        [InformationObject::new(Ioa(1), SinglePoint::new(true)), InformationObject::new(Ioa(2), SinglePoint::new(false))],
    ));
    r.reply(&Asdu::new(CA, Cot::INTERROGATED_BY_STATION, InformationObject::new(Ioa(3), MeasuredFloat::new(1.5))));
    let mut term = r.received[0].clone();
    term.cot = Cot::ACTIVATION_TERMINATION;
    r.reply(&term);
    assert_eq!(r.progress(id), ["Confirmed", "Completed"]);
    let points: Vec<_> = r.events.iter().filter_map(|e| if let Event::Point(p) = e { Some(p.ioa.0) } else { None }).collect();
    assert_eq!(points, [1, 2, 3]);
    assert!(
        r.events
            .iter()
            .any(|e| matches!(e, Event::InterrogationComplete { common_address, qualifier } if *common_address == CA && *qualifier == Interrogation::STATION))
    );
    assert!(!r.master.is_pending(id));
}

#[test]
fn gi_without_termination_times_out_naming_the_termination() {
    let mut r = rig();
    let id = r.master.interrogate(CA, Interrogation::STATION, r.now).unwrap();
    r.pump();
    r.mirror(Cause::ACTIVATION_CON, false);
    r.advance(Duration::from_secs(59));
    assert_eq!(r.progress(id), ["Confirmed"]);
    r.advance(Duration::from_secs(2));
    assert_eq!(r.progress(id), ["Confirmed", "Failed(timed out awaiting the activation termination)"]);
}

#[test]
fn no_confirmation_times_out_naming_the_confirmation() {
    let mut r = rig();
    let id = r.master.clock_sync(CA, r.now).unwrap();
    r.pump();
    // The outstation acknowledges at the link (t2) but never confirms.
    r.advance(Duration::from_secs(11));
    r.advance(Duration::from_secs(5));
    assert_eq!(r.progress(id), ["Failed(timed out awaiting the activation confirmation)"]);
}

#[test]
fn a_negative_confirmation_is_an_error_carrying_the_cot() {
    let mut r = rig();
    let id = r.master.command(CA, Ioa(5000), Command::single(true), r.now).unwrap();
    r.pump();
    r.mirror(Cause::ACTIVATION_CON, true);
    let failed = r.events.iter().find_map(|e| match e {
        Event::Request { id: i, progress: Progress::Failed(Error::Negative { cot }) } if *i == id => Some(*cot),
        _ => None,
    });
    assert_eq!(failed, Some(Cot::ACTIVATION_CON.negative()));
}

#[test]
fn cot_44_to_47_mirrors_are_negative() {
    for cause in [Cause::UNKNOWN_TYPE_ID, Cause::UNKNOWN_CAUSE, Cause::UNKNOWN_COMMON_ADDRESS, Cause::UNKNOWN_IOA] {
        let mut r = rig();
        let id = r.master.read(CA, Ioa(7), r.now).unwrap();
        r.pump();
        r.mirror(cause, true);
        assert_eq!(r.progress(id), [format!("Failed(negative confirmation: {})", Cot::new(cause).negative())]);
    }
}

#[test]
fn sbo_reports_selected_confirmed_completed() {
    let mut r = rig();
    let id = r.master.select_and_execute(CA, Ioa(5000), Command::double(DoublePointValue::On), r.now).unwrap();
    r.pump();
    assert!(matches!(&r.received[0].objects, Objects::DoubleCommand(o) if o[0].element.is_select()));
    r.mirror(Cause::ACTIVATION_CON, false);
    assert_eq!(r.received.len(), 2, "the execute follows the select's confirmation");
    assert!(matches!(&r.received[1].objects, Objects::DoubleCommand(o) if !o[0].element.is_select() && o[0].element.state() == DoublePointValue::On));
    r.mirror(Cause::ACTIVATION_CON, false);
    r.mirror(Cause::ACTIVATION_TERMINATION, false);
    assert_eq!(r.progress(id), ["Selected", "Confirmed", "Completed"]);
}

#[test]
fn a_refused_select_sends_no_execute() {
    let mut r = rig();
    let id = r.master.select_and_execute(CA, Ioa(5000), Command::single(true), r.now).unwrap();
    r.pump();
    r.mirror(Cause::ACTIVATION_CON, true);
    assert_eq!(r.received.len(), 1);
    assert_eq!(r.progress(id).len(), 1);
    assert!(r.progress(id)[0].starts_with("Failed(negative"));
    assert!(matches!(r.master.select_and_execute(CA, Ioa(1), Command::bitstring(1), r.now), Err(Error::InvalidArgument(_))));
}

#[test]
fn direct_commands_with_and_without_termination() {
    let mut r = rig();
    let id = r.master.command(CA, Ioa(5001), Command::setpoint_scaled(42), r.now).unwrap();
    r.pump();
    assert_eq!(r.received[0].type_id(), TypeId::C_SE_NB_1);
    r.mirror(Cause::ACTIVATION_CON, false);
    r.mirror(Cause::ACTIVATION_TERMINATION, false);
    assert_eq!(r.progress(id), ["Confirmed", "Completed"]);

    let mut r = MasterRig::new(ClientConfig { command_termination: false, time_tagged_commands: true, ..ClientConfig::default() });
    let id = r.master.command(CA, Ioa(5001), Command::setpoint_float(1.0), r.now).unwrap();
    r.pump();
    assert_eq!(r.received[0].type_id(), TypeId::C_SE_TC_1);
    assert!(matches!(&r.received[0].objects, Objects::SetpointFloatCp56(o) if o[0].time == clock()), "time from the clock");
    r.mirror(Cause::ACTIVATION_CON, false);
    assert_eq!(r.progress(id), ["Completed"]);
}

#[test]
fn counter_interrogation_completes_on_termination() {
    let mut r = rig();
    let id = r.master.counter_interrogate(CA, CounterInterrogation::GENERAL, r.now).unwrap();
    r.pump();
    r.mirror(Cause::ACTIVATION_CON, false);
    r.reply(&Asdu::new(CA, Cot::REQUESTED_BY_GENERAL_COUNTER, InformationObject::new(Ioa(300), BinaryCounterReading::new(5))));
    r.mirror(Cause::ACTIVATION_TERMINATION, false);
    assert_eq!(r.progress(id), ["Confirmed", "Completed"]);
    assert!(r.events.iter().any(|e| matches!(e, Event::CounterInterrogationComplete { .. })));
    assert!(r.events.iter().any(|e| matches!(e, Event::Point(p) if p.value == Value::from(BinaryCounterReading::new(5)))));
}

#[test]
fn read_completes_with_the_point() {
    let mut r = rig();
    let id = r.master.read(CA, Ioa(200), r.now).unwrap();
    r.pump();
    assert_eq!(r.received[0].cot.cause, Cause::REQUEST, "read uses COT 5");
    r.reply(&Asdu::new(CA, Cot::REQUEST, InformationObject::new(Ioa(200), MeasuredFloat::new(9.5))));
    assert_eq!(r.progress(id), ["Completed"]);
}

#[test]
fn clock_sync_carries_the_clock_time() {
    let mut r = rig();
    let id = r.master.clock_sync(CA, r.now).unwrap();
    r.pump();
    assert!(matches!(&r.received[0].objects, Objects::ClockSync(o) if o[0].time == clock()));
    r.mirror(Cause::ACTIVATION_CON, false);
    assert_eq!(r.progress(id), ["Completed"]);
}

#[test]
fn test_command_is_107_on_104() {
    let mut r = rig();
    let id = r.master.test_command(CA, r.now).unwrap();
    r.pump();
    assert!(matches!(&r.received[0].objects, Objects::TestCommandCp56(o) if o[0].time == clock() && o[0].element == TestCounter(1)));
    r.mirror(Cause::ACTIVATION_CON, false);
    assert_eq!(r.progress(id), ["Completed"]);
}

#[test]
fn reset_process_and_parameters() {
    let mut r = rig();
    let a = r.master.reset_process(CA, ResetProcess::GENERAL, r.now).unwrap();
    r.pump();
    r.mirror(Cause::ACTIVATION_CON, false);
    let b = r.master.parameter(CA, Ioa(200), ParameterFloat { value: 0.1, qualifier: ParameterQualifier::THRESHOLD }, r.now).unwrap();
    r.pump();
    assert_eq!(r.received.last().unwrap().type_id(), TypeId::P_ME_NC_1);
    r.mirror(Cause::ACTIVATION_CON, false);
    let c = r.master.parameter(CA, Ioa(0), Parameter::Activation(ParameterActivation::LOADED_PARAMETERS), r.now).unwrap();
    r.pump();
    r.mirror(Cause::ACTIVATION_CON, false);
    assert_eq!((r.progress(a), r.progress(b), r.progress(c)), (vec!["Completed".to_string()], vec!["Completed".to_string()], vec!["Completed".to_string()]));
}

#[test]
fn a_duplicate_request_is_busy_and_nothing_goes_before_start() {
    let mut r = rig();
    r.master.interrogate(CA, Interrogation::STATION, r.now).unwrap();
    assert!(matches!(r.master.interrogate(CA, Interrogation::STATION, r.now), Err(Error::Busy)));
    // Another CA is another request.
    r.master.interrogate(CommonAddress(2), Interrogation::STATION, r.now).unwrap();
}

#[test]
fn a_disconnect_fails_every_outstanding_request() {
    let mut r = rig();
    let a = r.master.interrogate(CA, Interrogation::STATION, r.now).unwrap();
    let b = r.master.command(CA, Ioa(1), Command::single(false), r.now).unwrap();
    r.pump();
    iec60870::driver::Protocol::handle_disconnect(&mut r.master, r.now);
    r.pump();
    assert!(r.progress(a)[0].starts_with("Failed(disconnected"));
    assert!(r.progress(b)[0].starts_with("Failed(disconnected"));
    assert!(r.events.iter().any(|e| matches!(e, Event::Disconnected(_))));
}

#[test]
fn requests_wait_while_the_window_is_full() {
    let mut r = rig();
    // k = 12: the 13th read waits in the station until the outstation acknowledges (w = 8).
    for i in 0..20 {
        r.master.read(CA, Ioa(i), r.now).unwrap();
    }
    assert_eq!(r.master.link().outstanding(), 12);
    r.pump();
    assert_eq!(r.received.len(), 20);
}

#[test]
fn spontaneous_data_and_end_of_initialisation_are_events() {
    let mut r = rig();
    r.reply(&Asdu::new(CA, Cot::new(Cause::INITIALIZED), InformationObject::new(Ioa(0), EndOfInitialization::REMOTE_RESET)));
    r.reply(&Asdu::new(CA, Cot::SPONTANEOUS, InformationObject::new(Ioa(9), DoublePoint::new(DoublePointValue::On)).at(clock())));
    r.reply(&Asdu::new(CA, Cot::ACTIVATION_CON, InformationObject::new(Ioa(0), ResetProcess::GENERAL)));
    assert!(matches!(r.events[0], Event::EndOfInitialization { cause: EndOfInitialization::REMOTE_RESET, .. }));
    assert!(matches!(&r.events[1], Event::Point(p) if p.ioa == Ioa(9) && p.time.is_some()));
    assert!(matches!(&r.events[2], Event::Asdu(a) if a.type_id() == TypeId::C_RP_NA_1), "an unexpected confirmation is passed on");
}

#[test]
fn an_unstarted_master_refuses_requests() {
    let mut m = iec60870::station::ControllingStation::new(iec60870::cs104::Cs104Link::controlling(), ClientConfig::default(), clock);
    assert!(matches!(m.read(CA, Ioa(1), Instant::ZERO), Err(Error::NotStarted)));
    assert!(matches!(m.send(&Asdu::new(CA, Cot::REQUEST, InformationObject::new(Ioa(1), Read)), Instant::ZERO), Err(Error::NotStarted)));
}

#[test]
fn event_diagnostics_stay_on_one_line() {
    use iec60870::station::{LinkClosed, Progress, RequestId};

    let reason = LinkClosed::new(std::io::Error::other("adapter\nfailed\x1b\u{2028}"));
    assert_eq!(Event::Disconnected(reason.clone()).to_string(), r"disconnected: adapter\nfailed\u{1b}\u{2028}");
    let request = Event::Request { id: RequestId(42), progress: Progress::Failed(Error::Disconnected(reason)) };
    assert_eq!(request.to_string(), r"request 42 failed: disconnected: adapter\nfailed\u{1b}\u{2028}");
}

#[cfg(feature = "file-transfer")]
#[test]
fn file_events_summarize_contents() {
    use iec60870::station::{FileInfo, FileName, FileStatus, RequestId};
    let id = RequestId(3);
    let file = Event::File { id, common_address: CA, ioa: Ioa(99), name: FileName::EVENTS, data: vec![42; 65_536] };
    assert_eq!(file.to_string(), "request 3 CA 1 IOA 99 file sequences of events (3) received (65536 bytes)");
    let entry = FileInfo { ioa: Ioa(99), name: FileName::EVENTS, length: 42, created: clock(), status: FileStatus(0) };
    let directory = Event::Directory { id, common_address: CA, files: vec![entry; 256] };
    assert_eq!(directory.to_string(), "request 3 CA 1 directory received (256 entries)");
}

#[test]
fn invalid_local_clock_fails_before_link_activation() {
    let mut master =
        iec60870::station::ControllingStation::new(iec60870::cs104::Cs104Link::controlling(), ClientConfig::default(), || clock().with_invalid(true));
    assert!(matches!(master.clock_sync(CA, Instant::ZERO), Err(Error::InvalidArgument(_))));
}

/// The ASDUs passed on because no request was answered by them.
fn unmatched(r: &MasterRig) -> usize {
    r.events.iter().filter(|e| matches!(e, Event::Asdu(_))).count()
}

#[test]
fn only_the_mirrored_request_is_an_answer() {
    let mut r = rig();
    let id = r.master.select_and_execute(CA, Ioa(5000), Command::single(true), r.now).unwrap();
    r.pump();
    let select = r.received[0].clone();
    let confirm = |element: SingleCommand, cot: Cot| Asdu::new(CA, cot, InformationObject::new(Ioa(5000), element));
    let near_misses = [
        confirm(SingleCommand::new(false).select(), Cot::ACTIVATION_CON),
        confirm(SingleCommand::new(true), Cot::ACTIVATION_CON),
        confirm(SingleCommand::new(true).select(), Cot::ACTIVATION_CON.with_originator(9)),
        confirm(SingleCommand::new(true).select(), Cot::ACTIVATION_CON.test()),
        confirm(SingleCommand::new(true).select(), Cot::DEACTIVATION_CON),
        confirm(SingleCommand::new(false).select(), Cot::ACTIVATION_CON.negative()),
        confirm(SingleCommand::new(true).select(), Cot::ACTIVATION_TERMINATION),
    ];
    for (n, near_miss) in near_misses.iter().enumerate() {
        r.reply(near_miss);
        assert!(r.progress(id).is_empty(), "{near_miss}");
        assert_eq!(unmatched(&r), n + 1);
        assert_eq!(r.received.len(), 1, "no execute was sent");
    }
    r.reply(&Asdu { cot: Cot::ACTIVATION_CON, ..select });
    assert_eq!(r.progress(id), ["Selected"]);
    // A termination before the execute's confirmation completes nothing.
    r.mirror(Cause::ACTIVATION_TERMINATION, false);
    assert_eq!(r.progress(id), ["Selected"]);
    r.mirror(Cause::ACTIVATION_CON, false);
    r.mirror(Cause::ACTIVATION_TERMINATION, false);
    assert_eq!(r.progress(id), ["Selected", "Confirmed", "Completed"]);
}

#[test]
fn a_command_that_never_left_is_never_sent_and_says_so() {
    let config = ClientConfig { confirmation_timeout: Duration::from_secs(5), ..ClientConfig::default() };
    let mut r = MasterRig::new(config);
    // The outstation is deaf: twelve reads fill the window, the command waits.
    for ioa in 0..12 {
        r.master.read(CA, Ioa(ioa), r.now).unwrap();
    }
    let id = r.master.command(CA, Ioa(5000), Command::single(true), r.now).unwrap();
    r.now += Duration::from_secs(6);
    iec60870::driver::Protocol::handle_timeout(&mut r.master, r.now);
    r.pump();
    assert_eq!(r.progress(id), ["Failed(timed out awaiting transmission; it was not sent)"]);
    assert_eq!(r.received.len(), 12);
    assert!(r.received.iter().all(|a| a.type_id() == TypeId::C_RD_NA_1), "the command was withdrawn");
    // It never left, so it may be requested again at once.
    r.master.command(CA, Ioa(5000), Command::single(true), r.now).unwrap();
}

#[test]
fn an_acknowledgment_after_the_deadline_sends_only_what_is_still_due() {
    let mut r = MasterRig::new(ClientConfig { confirmation_timeout: Duration::from_secs(5), ..ClientConfig::default() });
    for ioa in 0..12 {
        r.master.read(CA, Ioa(ioa), r.now).unwrap();
    }
    let expired = r.master.command(CA, Ioa(5000), Command::single(true), r.now).unwrap();
    let due = r.now + Duration::from_secs(5);
    r.now += Duration::from_secs(1);
    let next = r.master.command(CA, Ioa(5001), Command::single(true), r.now).unwrap();
    // The acknowledgment that frees the window arrives exactly at the first command's deadline,
    // and no timer has run.
    r.now = due;
    r.pump();
    assert_eq!(r.progress(expired), ["Failed(timed out awaiting transmission; it was not sent)"]);
    let commands: Vec<_> = r.received.iter().filter(|a| a.type_id() == TypeId::C_SC_NA_1).map(|a| a.objects.ioa(0)).collect();
    assert_eq!(commands, [Some(Ioa(5001))], "the next command goes, the expired one does not");
    assert!(r.master.is_pending(next));
}

#[test]
fn a_select_confirmed_after_its_deadline_is_not_executed() {
    for late in [5, 6] {
        let mut r = MasterRig::new(ClientConfig { confirmation_timeout: Duration::from_secs(5), ..ClientConfig::default() });
        let id = r.master.select_and_execute(CA, Ioa(5000), Command::single(true), r.now).unwrap();
        r.pump();
        r.now += Duration::from_secs(late);
        r.mirror(Cause::ACTIVATION_CON, false);
        assert_eq!(r.received.len(), 1, "no execute was sent");
        assert_eq!(r.progress(id), ["Failed(timed out awaiting the activation confirmation)"]);
        assert_eq!(unmatched(&r), 1, "the late confirmation is passed on");
    }
    // One tick earlier it still counts.
    let mut r = MasterRig::new(ClientConfig { confirmation_timeout: Duration::from_secs(5), ..ClientConfig::default() });
    r.master.select_and_execute(CA, Ioa(5000), Command::single(true), r.now).unwrap();
    r.pump();
    r.now += Duration::from_millis(4999);
    r.mirror(Cause::ACTIVATION_CON, false);
    assert_eq!(r.received.len(), 2);
}

#[test]
fn a_cancelled_request_says_whether_it_had_left() {
    let mut r = rig();
    let sent = r.master.command(CA, Ioa(1), Command::single(true), r.now).unwrap();
    r.pump();
    assert!(r.master.cancel(sent, r.now));
    assert!(!r.master.cancel(sent, r.now), "only once");
    assert_eq!(r.progress(sent), Vec::<String>::new(), "reported by the next poll");
    r.pump();
    assert_eq!(r.progress(sent), ["Failed(cancelled awaiting the activation confirmation)"]);
    assert_eq!(r.received.len(), 1, "an execute that has left is not recalled");
    assert!(matches!(r.master.command(CA, Ioa(1), Command::single(true), r.now), Err(Error::Busy)), "its answer may still come");

    // Fill the window: the next command waits, and cancelled it never leaves.
    let mut r = rig();
    for ioa in 0..12 {
        r.master.read(CA, Ioa(ioa), r.now).unwrap();
    }
    let waiting = r.master.select_and_execute(CA, Ioa(1), Command::single(true), r.now).unwrap();
    assert!(r.master.cancel(waiting, r.now));
    r.advance(Duration::from_secs(11));
    assert_eq!(r.progress(waiting), ["Failed(cancelled awaiting transmission; it was not sent)"]);
    assert!(r.received.iter().all(|a| a.type_id() == TypeId::C_RD_NA_1));
    r.master.command(CA, Ioa(1), Command::single(true), r.now).unwrap();
}

#[test]
fn cancelling_a_select_deactivates_it_and_nothing_executes() {
    let mut r = rig();
    let id = r.master.select_and_execute(CA, Ioa(5000), Command::single(true), r.now).unwrap();
    r.pump();
    let select = r.received[0].clone();
    assert!(r.master.cancel(id, r.now));
    r.pump();
    assert_eq!(r.received.len(), 2);
    assert_eq!((r.received[1].cot.cause, &r.received[1].objects), (Cause::DEACTIVATION, &select.objects));
    r.reply(&Asdu { cot: Cot::ACTIVATION_CON, ..select.clone() });
    assert_eq!(r.received.len(), 2, "the late confirmation sends no execute");
    assert!(matches!(r.master.command(CA, Ioa(5000), Command::single(true), r.now), Err(Error::Busy)));
    r.reply(&Asdu { cot: Cot::new(Cause::DEACTIVATION_CON), ..select });
    r.master.command(CA, Ioa(5000), Command::single(true), r.now).unwrap();
}

#[test]
fn select_execute_and_cancel_are_requests_of_their_own() {
    let mut r = rig();
    let close = Command::single(true);
    let select = r.master.select(CA, Ioa(5000), close, r.now).unwrap();
    r.pump();
    r.mirror(Cause::ACTIVATION_CON, false);
    assert_eq!(r.progress(select), ["Completed"]);
    assert_eq!(r.received.len(), 1, "a select alone executes nothing");
    let execute = r.master.command(CA, Ioa(5000), close, r.now).unwrap();
    r.pump();
    assert!(matches!(&r.received[1].objects, Objects::SingleCommand(o) if !o[0].element.is_select()));
    r.mirror(Cause::ACTIVATION_CON, false);
    r.mirror(Cause::ACTIVATION_TERMINATION, false);
    assert_eq!(r.progress(execute), ["Confirmed", "Completed"]);

    for (negative, end) in [(false, "Completed"), (true, "Failed(negative confirmation: deactivation confirmation (9), negative)")] {
        let cancel = r.master.cancel_select(CA, Ioa(5000), close, r.now).unwrap();
        r.pump();
        assert_eq!(r.received.last().unwrap().cot.cause, Cause::DEACTIVATION);
        r.mirror(Cause::ACTIVATION_CON, false);
        assert!(r.progress(cancel).is_empty(), "the late confirmation of a select is not its answer");
        r.mirror(Cause::DEACTIVATION_CON, negative);
        assert_eq!(r.progress(cancel), [end]);
    }
    for r in [r.master.select(CA, Ioa(1), Command::bitstring(1), r.now), r.master.cancel_select(CA, Ioa(1), Command::bitstring(1), r.now)] {
        assert!(matches!(r, Err(Error::InvalidArgument(_))));
    }
}

#[test]
fn a_select_that_timed_out_can_be_given_up() {
    let mut r = rig();
    r.master.select(CA, Ioa(5000), Command::single(true), r.now).unwrap();
    r.pump();
    r.advance(Duration::from_secs(16));
    assert!(matches!(r.master.select(CA, Ioa(5000), Command::single(true), r.now), Err(Error::Busy)));
    let cancel = r.master.cancel_select(CA, Ioa(5000), Command::single(true), r.now).unwrap();
    r.pump();
    r.mirror(Cause::DEACTIVATION_CON, false);
    assert_eq!(r.progress(cancel), ["Completed"]);
    r.master.select(CA, Ioa(5000), Command::single(true), r.now).unwrap();
}

#[test]
fn an_execute_carries_the_time_it_is_sent() {
    use std::sync::Arc;
    use std::sync::atomic::{AtomicU64, Ordering};
    let millis = Arc::new(AtomicU64::new(station_support::BASE_MS));
    let clock = Arc::clone(&millis);
    let config = ClientConfig { time_tagged_commands: true, ..ClientConfig::default() };
    let mut r = MasterRig::with_clock(config, move || Cp56Time2a::from_unix_millis(clock.load(Ordering::Relaxed)).unwrap());
    r.master.select_and_execute(CA, Ioa(5000), Command::single(true), r.now).unwrap();
    r.pump();
    millis.fetch_add(4000, Ordering::Relaxed);
    r.mirror(Cause::ACTIVATION_CON, false);
    let times: Vec<_> =
        r.received.iter().map(|a| if let Objects::SingleCommandCp56(o) = &a.objects { o[0].time.to_unix_millis().unwrap() } else { 0 }).collect();
    assert_eq!(times, [station_support::BASE_MS, station_support::BASE_MS + 4000]);
}

#[test]
fn a_timed_out_command_blocks_its_address_until_the_late_answer() {
    let mut r = rig();
    let command = |r: &mut MasterRig| r.master.command(CA, Ioa(5000), Command::single(true), r.now);
    let first = command(&mut r).unwrap();
    r.pump();
    r.advance(Duration::from_secs(16));
    assert_eq!(r.progress(first), ["Failed(timed out awaiting the activation confirmation)"]);
    assert!(matches!(command(&mut r), Err(Error::Busy)));
    r.master.command(CA, Ioa(5001), Command::single(true), r.now).unwrap();
    r.pump();
    let late = r.received[0].clone();
    r.reply(&Asdu { cot: Cot::ACTIVATION_CON, ..late.clone() });
    assert!(matches!(command(&mut r), Err(Error::Busy)), "its termination is still to come");
    r.reply(&Asdu { cot: Cot::ACTIVATION_TERMINATION, ..late });
    let second = command(&mut r).unwrap();
    assert!(r.progress(second).is_empty());
    // Without a late answer the block ends after one more confirmation timeout.
    r.pump();
    r.advance(Duration::from_secs(16));
    assert!(matches!(command(&mut r), Err(Error::Busy)));
    r.advance(Duration::from_secs(15));
    command(&mut r).unwrap();
}

#[test]
fn an_interrogation_lasts_as_long_as_replies_keep_coming() {
    let mut r = rig();
    let id = r.master.interrogate(CA, Interrogation::STATION, r.now).unwrap();
    r.pump();
    r.mirror(Cause::ACTIVATION_CON, false);
    for ioa in 0..15 {
        r.advance(Duration::from_secs(5));
        r.reply(&Asdu::new(CA, Cot::INTERROGATED_BY_STATION, InformationObject::new(Ioa(ioa), SinglePoint::new(true))));
    }
    assert_eq!(r.progress(id), ["Confirmed"]);
    for _ in 0..13 {
        r.advance(Duration::from_secs(5));
    }
    assert_eq!(r.progress(id).len(), 2, "silence still ends it");
}

#[test]
fn undecodable_asdus_are_counted() {
    let mut r = rig();
    r.outstation.submit(&[1, 1, 3, 0, 1, 0, 9], r.now).unwrap();
    r.pump();
    assert_eq!(r.master.dropped_asdus(), 1);
}
