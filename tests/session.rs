//! The supervised session against an in-process outstation over loopback: interrogation on
//! every start, reconnects with backoff, back-pressure, concurrent handles, and requests that
//! never outlive their connection.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::indexing_slicing, clippy::panic)]

use std::net::SocketAddr;
use std::time::Duration;

use iec60870::prelude::*;
use iec60870::station::ServerEvent;
use iec60870::{AsyncServer, AsyncServerHandle, Backoff, Error, Session, SessionEvent, SessionEvents};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;
use tokio::time::timeout;

const CA: CommonAddress = CommonAddress(1);
const QUICK: Backoff = Backoff::new(Duration::from_millis(20), Duration::from_millis(80)).with_jitter(0.0);

fn database() -> Database {
    let mut db = Database::new();
    db.insert(CA, Ioa(100), false);
    db.insert(CA, Ioa(200), 0i16).time_format(TimeFormat::None);
    db.command(CA, Ioa(5000), CommandKind::Single);
    db
}

async fn outstation(addr: &str) -> (SocketAddr, AsyncServerHandle) {
    let server = AsyncServer::bind(addr, database()).await.unwrap();
    let local = server.local_addr();
    let handle = server.handle();
    tokio::spawn(server.run(|r: &CommandRequest| Decision::from(r.ioa == Ioa(5000))));
    (local, handle)
}

/// A port nothing listens on (yet).
async fn free_port() -> SocketAddr {
    TcpListener::bind("127.0.0.1:0").await.unwrap().local_addr().unwrap()
}

async fn next(events: &mut SessionEvents) -> SessionEvent {
    timeout(Duration::from_secs(5), events.next()).await.expect("an event within 5 s").expect("the session is running")
}

/// Events up to and including the first one `stop` accepts.
async fn until(events: &mut SessionEvents, stop: impl Fn(&SessionEvent) -> bool) -> Vec<SessionEvent> {
    let mut seen = Vec::new();
    loop {
        let e = next(events).await;
        let done = stop(&e);
        seen.push(e);
        if done {
            return seen;
        }
    }
}

fn complete(e: &SessionEvent) -> bool {
    matches!(e, SessionEvent::Station(Event::InterrogationComplete { .. }))
}

fn points(events: &[SessionEvent]) -> usize {
    events.iter().filter(|e| matches!(e, SessionEvent::Station(Event::Point(_)))).count()
}

#[tokio::test(flavor = "multi_thread")]
async fn interrogates_on_start_and_again_after_an_outstation_restart() {
    let (addr, handle) = outstation("127.0.0.1:0").await;
    let (session, mut events) = Session::builder(addr).interrogate(CA).backoff(QUICK).spawn();

    let first = until(&mut events, complete).await;
    assert!(matches!(first[0], SessionEvent::Connected { peer } if peer == addr), "{first:?}");
    assert_eq!(points(&first), 2);

    handle.shutdown();
    let down = until(&mut events, |e| matches!(e, SessionEvent::Disconnected { .. })).await;
    assert!(matches!(down.last(), Some(SessionEvent::Disconnected { retry_in, .. }) if *retry_in == QUICK.initial()));

    let (_, handle) = outstation(&addr.to_string()).await;
    let again = until(&mut events, complete).await;
    assert!(again.iter().any(|e| matches!(e, SessionEvent::Connected { .. })), "{again:?}");
    assert_eq!(points(&again), 2, "a fresh GI after the reconnect");

    session.shutdown();
    assert!(timeout(Duration::from_secs(5), events.next()).await.unwrap().is_none(), "shutdown ends the stream");
    handle.shutdown();
}

#[tokio::test(flavor = "multi_thread")]
async fn backoff_doubles_to_the_cap_while_the_outstation_is_unreachable() {
    let addr = free_port().await;
    let (_session, mut events) = Session::builder(addr).backoff(QUICK).spawn();
    let mut delays = Vec::new();
    while delays.len() < 5 {
        if let SessionEvent::Disconnected { retry_in, .. } = next(&mut events).await {
            delays.push(retry_in.as_millis());
        }
    }
    assert_eq!(delays, [20, 40, 80, 80, 80]);
}

#[tokio::test(flavor = "multi_thread")]
async fn an_outstation_that_never_confirms_startdt_does_not_reset_the_backoff() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        let mut held = Vec::new();
        while let Ok((s, _)) = listener.accept().await {
            held.push(s); // accepted, never answered
        }
    });
    let link = iec60870::cs104::Config { t1: Duration::from_millis(150), t2: Duration::from_millis(50), ..Default::default() };
    let (_session, mut events) = iec60870::Client::builder().link(link).session(addr).backoff(QUICK).spawn();
    let mut delays = Vec::new();
    while delays.len() < 3 {
        match next(&mut events).await {
            SessionEvent::Disconnected { retry_in, .. } => delays.push(retry_in.as_millis()),
            SessionEvent::Connected { .. } => panic!("never started"),
            _ => {}
        }
    }
    assert_eq!(delays, [20, 40, 80]);
}

#[tokio::test(flavor = "multi_thread")]
async fn repeats_the_interrogation_periodically() {
    let (addr, handle) = outstation("127.0.0.1:0").await;
    let (_session, mut events) = Session::builder(addr).interrogate(CA).interrogation_period(Duration::from_millis(150)).spawn();
    for _ in 0..3 {
        let round = until(&mut events, complete).await;
        assert_eq!(points(&round), 2);
    }
    handle.shutdown();
}

#[tokio::test(flavor = "multi_thread")]
async fn a_stalled_consumer_loses_nothing_and_gets_everything_in_order() {
    let (addr, handle) = outstation("127.0.0.1:0").await;
    let (_session, mut events) = Session::builder(addr).event_capacity(4).spawn();
    until(&mut events, |e| matches!(e, SessionEvent::Connected { .. })).await;
    for v in 1..=100i16 {
        handle.update(CA, Ioa(200), v).unwrap();
    }
    tokio::time::sleep(Duration::from_millis(300)).await; // nobody reads meanwhile
    let mut values = Vec::new();
    while values.len() < 100 {
        if let SessionEvent::Station(Event::Point(p)) = next(&mut events).await {
            values.push(p.value);
        }
    }
    assert_eq!(values, (1..=100i16).map(Value::from).collect::<Vec<_>>());
    handle.shutdown();
}

#[tokio::test(flavor = "multi_thread")]
async fn handles_in_several_tasks_get_their_own_outcomes() {
    let (addr, handle) = outstation("127.0.0.1:0").await;
    let (session, mut events) = Session::builder(addr).spawn();
    until(&mut events, |e| matches!(e, SessionEvent::Connected { .. })).await;
    let consumer = tokio::spawn(async move {
        let mut n = 0;
        while let Some(e) = events.next().await {
            n += usize::from(matches!(e, SessionEvent::Station(Event::Point(_))));
        }
        n
    });
    let (a, b, c) = (session.clone(), session.clone(), session.clone());
    let operate = tokio::spawn(async move { a.select_and_execute(CA, Ioa(5000), Command::single(true)).await });
    let refused = tokio::spawn(async move { b.command(CA, Ioa(5001), Command::single(true)).await });
    let read = tokio::spawn(async move { c.read(CA, Ioa(100)).await });
    operate.await.unwrap().unwrap();
    assert!(matches!(refused.await.unwrap(), Err(Error::Negative { .. })));
    assert_eq!(read.await.unwrap().unwrap().ioa, Ioa(100));
    session.interrogate(CA).await.unwrap();
    session.clock_sync(CA).await.unwrap();
    session.shutdown();
    assert!(consumer.await.unwrap() >= 3, "the read and the GI points reached the stream too");
    handle.shutdown();
}

#[tokio::test(flavor = "multi_thread")]
async fn a_command_while_disconnected_fails_and_is_never_sent_later() {
    let addr = free_port().await;
    let (session, mut events) = Session::builder(addr).backoff(QUICK).spawn();
    until(&mut events, |e| matches!(e, SessionEvent::Disconnected { .. })).await;
    assert!(matches!(session.command(CA, Ioa(5000), Command::single(true)).await, Err(Error::NotStarted)));

    let (_, handle) = outstation(&addr.to_string()).await;
    until(&mut events, |e| matches!(e, SessionEvent::Connected { .. })).await;
    tokio::time::sleep(Duration::from_millis(200)).await;
    while let Some(e) = handle.next_event(Duration::from_millis(50)).await {
        assert!(!matches!(e, ServerEvent::CommandDecision { .. }), "the refused command reached the outstation: {e:?}");
    }
    handle.shutdown();
}

const STARTDT_ACT: [u8; 6] = [0x68, 0x04, 0x07, 0x00, 0x00, 0x00];
const STARTDT_CON: [u8; 6] = [0x68, 0x04, 0x0B, 0x00, 0x00, 0x00];

/// Reads one APCI frame.
async fn frame(s: &mut tokio::net::TcpStream) -> Option<Vec<u8>> {
    let mut head = [0u8; 2];
    s.read_exact(&mut head).await.ok()?;
    let mut rest = vec![0u8; usize::from(head[1])];
    s.read_exact(&mut rest).await.ok()?;
    Some([head.to_vec(), rest].concat())
}

#[tokio::test(flavor = "multi_thread")]
async fn a_command_in_flight_fails_with_the_disconnect_and_is_not_repeated() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let outstation = tokio::spawn(async move {
        // First connection: confirm STARTDT, take the command, hang up without answering.
        let (mut s, _) = listener.accept().await.unwrap();
        assert_eq!(frame(&mut s).await.unwrap(), STARTDT_ACT);
        s.write_all(&STARTDT_CON).await.unwrap();
        let command = frame(&mut s).await.unwrap();
        assert_eq!(command[2] & 1, 0, "an I-frame");
        drop(s);
        // Second connection: nothing but STARTDT arrives.
        let (mut s, _) = listener.accept().await.unwrap();
        assert_eq!(frame(&mut s).await.unwrap(), STARTDT_ACT);
        s.write_all(&STARTDT_CON).await.unwrap();
        timeout(Duration::from_millis(400), frame(&mut s)).await.is_err()
    });
    let (session, mut events) = Session::builder(addr).backoff(QUICK).spawn();
    until(&mut events, |e| matches!(e, SessionEvent::Connected { .. })).await;
    let result = session.select_and_execute(CA, Ioa(5000), Command::single(true)).await;
    assert!(matches!(result, Err(Error::Disconnected(_) | Error::Io(_))), "{result:?}");
    until(&mut events, |e| matches!(e, SessionEvent::Connected { .. })).await;
    assert!(outstation.await.unwrap(), "nothing was re-sent on the new connection");
}

#[tokio::test(flavor = "multi_thread")]
async fn dropping_the_event_stream_ends_the_session() {
    let (addr, handle) = outstation("127.0.0.1:0").await;
    let (session, mut events) = Session::builder(addr).spawn();
    until(&mut events, |e| matches!(e, SessionEvent::Connected { .. })).await;
    drop(events);
    for _ in 0..100 {
        if handle.connections() == 0 {
            break;
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    assert_eq!(handle.connections(), 0);
    assert!(matches!(session.read(CA, Ioa(100)).await, Err(Error::NotStarted)));
    handle.shutdown();
}

#[tokio::test(flavor = "multi_thread")]
async fn a_listen_only_session_interrogates_and_ends_with_its_stream() {
    let (addr, handle) = outstation("127.0.0.1:0").await;
    let mut events = Session::builder(addr).interrogate(CA).listen();
    assert_eq!(points(&until(&mut events, complete).await), 2);
    drop(events);
    for _ in 0..100 {
        if handle.connections() == 0 {
            break;
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    assert_eq!(handle.connections(), 0);
    handle.shutdown();
}

#[tokio::test(flavor = "multi_thread")]
async fn a_listen_only_session_dropped_before_connecting_stops_trying() {
    let addr = free_port().await;
    let mut events = Session::builder(addr).backoff(QUICK).listen();
    until(&mut events, |e| matches!(e, SessionEvent::Disconnected { .. })).await;
    drop(events);
    // Once the task is gone nothing connects, even after the outstation appears.
    tokio::time::sleep(Duration::from_millis(100)).await;
    let (_, handle) = outstation(&addr.to_string()).await;
    tokio::time::sleep(Duration::from_millis(300)).await;
    assert_eq!(handle.connections(), 0);
    handle.shutdown();
}

#[tokio::test(flavor = "multi_thread")]
async fn default_sessions_that_fail_together_reconnect_apart() {
    let addr = free_port().await;
    let mut streams: Vec<_> = (0..100).map(|_| Session::builder(addr).listen()).collect();
    let mut waits = Vec::new();
    for events in &mut streams {
        let first = until(events, |e| matches!(e, SessionEvent::Disconnected { .. })).await;
        if let Some(SessionEvent::Disconnected { retry_in, .. }) = first.last() {
            assert!((Duration::from_millis(500)..=Duration::from_secs(1)).contains(retry_in), "{retry_in:?}");
            waits.push(*retry_in);
        }
    }
    waits.sort();
    waits.dedup();
    assert!(waits.len() >= 50, "only {} distinct first waits", waits.len());
}

#[tokio::test(flavor = "multi_thread")]
async fn the_reported_wait_is_the_wait() {
    let addr = free_port().await;
    let backoff = Backoff::new(Duration::from_millis(200), Duration::from_millis(400));
    let (_session, mut events) = Session::builder(addr).backoff(backoff).spawn();
    let mut gone = Vec::new();
    while gone.len() < 3 {
        if let SessionEvent::Disconnected { retry_in, .. } = next(&mut events).await {
            gone.push((tokio::time::Instant::now(), retry_in));
        }
    }
    for pair in gone.windows(2) {
        let ((at, wait), (next_at, _)) = (pair[0], pair[1]);
        let elapsed = next_at - at;
        // Timestamps are taken on receipt, so allow a little skew either way.
        assert!(elapsed + Duration::from_millis(20) >= wait && elapsed < wait + Duration::from_millis(150), "waited {elapsed:?}, reported {wait:?}");
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn shutdown_during_a_wait_ends_at_once() {
    let addr = free_port().await;
    let (session, mut events) = Session::builder(addr).backoff(Backoff::new(Duration::from_secs(30), Duration::from_secs(30))).spawn();
    until(&mut events, |e| matches!(e, SessionEvent::Disconnected { .. })).await;
    session.shutdown();
    assert!(timeout(Duration::from_secs(1), events.next()).await.unwrap().is_none());
}

#[tokio::test]
async fn the_task_that_reads_the_events_may_await_a_request() {
    let mut db = Database::new();
    for ioa in 0..2000 {
        db.insert(CA, Ioa(ioa), f32::from(u16::try_from(ioa).unwrap()));
    }
    let server = AsyncServer::bind("127.0.0.1:0", db).await.unwrap();
    let (addr, handle) = (server.local_addr(), server.handle());
    tokio::spawn(server.run(RefuseCommands));
    let (session, mut events) = Session::builder(addr).event_capacity(32).spawn();
    until(&mut events, |e| matches!(e, SessionEvent::Connected { .. })).await;
    timeout(Duration::from_secs(20), session.interrogate(CA)).await.expect("no lock-up").unwrap();
    let round = until(&mut events, complete).await;
    assert_eq!(points(&round), 2000, "every point is still delivered");
    // Beyond the overdraft the request gives up instead of locking up; no event is lost.
    let (small, mut events) = Session::builder(addr).event_capacity(1).spawn();
    until(&mut events, |e| matches!(e, SessionEvent::Connected { .. })).await;
    assert!(matches!(small.interrogate(CA).await, Err(Error::Cancelled(_))));
    assert!(matches!(small.read(CA, Ioa(1)).await, Err(Error::Busy)));
    let terminated = |e: &SessionEvent| matches!(e, SessionEvent::Station(Event::Asdu(a)) if a.cot.cause == Cause::ACTIVATION_TERMINATION);
    assert_eq!(points(&until(&mut events, terminated).await), 2000);
    handle.shutdown();
}

#[tokio::test]
async fn a_request_whose_caller_gave_up_is_not_sent() {
    let (addr, handle) = outstation("127.0.0.1:0").await;
    let (session, mut events) = Session::builder(addr).spawn();
    until(&mut events, |e| matches!(e, SessionEvent::Connected { .. })).await;
    {
        // Polled once, so it is queued, then dropped before the session task runs.
        let command = session.command(CA, Ioa(5001), Command::single(true));
        tokio::pin!(command);
        assert!(std::future::poll_fn(|cx| std::task::Poll::Ready(command.as_mut().poll(cx).is_pending())).await);
    }
    session.read(CA, Ioa(100)).await.unwrap(); // queued behind it
    while let Some(e) = handle.next_event(Duration::from_millis(50)).await {
        assert!(!matches!(e, ServerEvent::CommandDecision { .. }), "{e:?}");
    }
    handle.shutdown();
}

#[tokio::test]
async fn a_select_whose_caller_gave_up_is_deactivated_not_executed() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let (session, mut events) = Session::builder(listener.local_addr().unwrap()).spawn();
    let (mut s, _) = listener.accept().await.unwrap();
    assert_eq!(frame(&mut s).await.unwrap(), STARTDT_ACT);
    s.write_all(&STARTDT_CON).await.unwrap();
    until(&mut events, |e| matches!(e, SessionEvent::Connected { .. })).await;
    let gone = timeout(Duration::from_millis(100), session.select_and_execute(CA, Ioa(5000), Command::single(true))).await;
    assert!(gone.is_err());
    let sent = |f: Vec<u8>| Asdu::decode(&f[6..], &Profile::IEC104).unwrap();
    let select = sent(frame(&mut s).await.unwrap());
    let deactivation = sent(frame(&mut s).await.unwrap());
    assert_eq!((select.cot.cause, deactivation.cot.cause), (Cause::ACTIVATION, Cause::DEACTIVATION));
    assert_eq!(select.objects, deactivation.objects);
    // The confirmation of the select comes late: no execute follows it.
    let body = Asdu { cot: Cot::ACTIVATION_CON, ..select }.to_vec(&Profile::IEC104).unwrap();
    let mut late = vec![0x68, u8::try_from(body.len()).unwrap() + 4, 0, 0, 4, 0];
    late.extend(body);
    s.write_all(&late).await.unwrap();
    assert!(timeout(Duration::from_millis(200), frame(&mut s)).await.is_err());
}

#[tokio::test]
async fn an_outstation_that_reinitialises_is_interrogated_again() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let (_session, mut events) = Session::builder(listener.local_addr().unwrap()).interrogate(CA).spawn();
    let (mut s, _) = listener.accept().await.unwrap();
    assert_eq!(frame(&mut s).await.unwrap(), STARTDT_ACT);
    s.write_all(&STARTDT_CON).await.unwrap();
    let answer = |n: u8, asdu: &Asdu| {
        let body = asdu.to_vec(&Profile::IEC104).unwrap();
        let mut f = vec![0x68, u8::try_from(body.len()).unwrap() + 4, n << 1, 0, 2, 0];
        f.extend(body);
        f
    };
    let gi = |cot| Asdu::new(CA, cot, InformationObject::new(Ioa(0), Interrogation::STATION));
    assert_eq!(frame(&mut s).await.unwrap()[6], 100, "the interrogation on start");
    s.write_all(&answer(0, &gi(Cot::ACTIVATION_CON))).await.unwrap();
    s.write_all(&answer(1, &gi(Cot::ACTIVATION_TERMINATION))).await.unwrap();
    until(&mut events, complete).await;
    let restarted = Asdu::new(CA, Cot::new(Cause::INITIALIZED), InformationObject::new(Ioa(0), EndOfInitialization::LOCAL_POWER_ON));
    s.write_all(&answer(2, &restarted)).await.unwrap();
    assert_eq!(frame(&mut s).await.unwrap()[6], 100, "and again after the restart");
}

#[tokio::test(flavor = "multi_thread")]
async fn a_session_offers_every_procedure() {
    let (addr, handle) = outstation("127.0.0.1:0").await;
    let (session, mut events) = Session::builder(addr).spawn();
    until(&mut events, |e| matches!(e, SessionEvent::Connected { .. })).await;
    session.test_command(CA).await.unwrap();
    assert!(matches!(session.reset_process(CA, ResetProcess::GENERAL).await, Err(Error::Negative { .. })), "refused unless implemented");
    let threshold = ParameterFloat { value: 0.5, qualifier: ParameterQualifier::THRESHOLD };
    assert!(matches!(session.parameter(CA, Ioa(200), threshold).await, Err(Error::Negative { .. })));
    #[cfg(feature = "file-transfer")]
    assert!(session.files(CA).await.is_err(), "no file store");
    handle.shutdown();
}
