//! Peers that never read, connect in a loop or vanish, and handlers that panic: each costs its
//! own connection and nothing else. Every scenario runs against the blocking and the Tokio server.
#![allow(clippy::unwrap_used, clippy::panic, clippy::indexing_slicing)]

use std::io::{ErrorKind, Read, Write};
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::sync::mpsc;
use std::thread;
use std::time::{Duration, Instant};

use iec60870::cs104::Config;
use iec60870::prelude::*;
use iec60870::station::ServerEvent;
use iec60870::{AsyncClient, AsyncServerHandle, Client, Server, ServerBuilder, ServerHandle};
use tokio::runtime::Runtime;

const CA: CommonAddress = CommonAddress(1);
const TESTFR_ACT: [u8; 6] = [0x68, 4, 0x43, 0, 0, 0];
const STARTDT_CON: [u8; 6] = [0x68, 4, 0x0B, 0, 0, 0];

fn database() -> Database {
    let mut db = Database::new();
    db.insert(CA, Ioa(100), false);
    db.insert(CA, Ioa(200), 21.5f32);
    db.command(CA, Ioa(5000), CommandKind::Single).mode(CommandMode::Direct);
    db
}

/// t1 of one second, the others in proportion.
fn quick() -> Config {
    Config { t0: Duration::from_secs(1), t1: Duration::from_secs(1), t2: Duration::from_millis(500), t3: Duration::from_secs(2), ..Config::default() }
}

fn runtime() -> Runtime {
    tokio::runtime::Builder::new_multi_thread().worker_threads(2).enable_all().build().unwrap()
}

/// A running server of either kind.
enum Station {
    Blocking(ServerHandle),
    Tokio(AsyncServerHandle, Runtime),
}

impl Station {
    fn each(builder: impl Fn() -> ServerBuilder, handler: fn(&CommandRequest) -> Decision, check: impl Fn(&Station)) {
        check(&Station::Blocking(builder().bind("127.0.0.1:0", database()).unwrap().spawn(handler).unwrap()));
        let rt = runtime();
        let server = rt.block_on(builder().bind_async("127.0.0.1:0", database())).unwrap();
        let handle = server.handle();
        rt.spawn(server.run(handler));
        check(&Station::Tokio(handle, rt));
    }

    fn addr(&self) -> SocketAddr {
        match self {
            Station::Blocking(h) => h.local_addr(),
            Station::Tokio(h, _) => h.local_addr(),
        }
    }

    fn connections(&self) -> usize {
        match self {
            Station::Blocking(h) => h.connections(),
            Station::Tokio(h, _) => h.connections(),
        }
    }

    fn refused(&self) -> u64 {
        match self {
            Station::Blocking(h) => h.refused_connections(),
            Station::Tokio(h, _) => h.refused_connections(),
        }
    }

    fn next_event(&self, wait: Duration) -> Option<ServerEvent> {
        match self {
            Station::Blocking(h) => h.next_event(wait),
            Station::Tokio(h, rt) => rt.block_on(h.next_event(wait)),
        }
    }

    fn shutdown(&self) {
        match self {
            Station::Blocking(h) => h.shutdown(),
            Station::Tokio(h, _) => h.shutdown(),
        }
    }

    fn wait_for_connections(&self, n: usize, limit: Duration) {
        let end = Instant::now() + limit;
        while self.connections() != n {
            assert!(Instant::now() < end, "{} connections, expected {n}", self.connections());
            thread::sleep(Duration::from_millis(10));
        }
    }
}

fn master(addr: SocketAddr) -> Client {
    let mut client = Client::connect(addr).unwrap();
    client.start().unwrap();
    client
}

fn interrogates(client: &mut Client) {
    let points = client.interrogate(CA).unwrap().map(Result::unwrap).filter(|e| matches!(e, Event::Point(_))).count();
    assert_eq!(points, 2);
}

/// Sends test frames and never reads the confirmations, until the connection ends.
fn flood(mut stream: TcpStream) {
    let frames = TESTFR_ACT.repeat(1000);
    stream.set_write_timeout(Some(Duration::from_millis(100))).unwrap();
    let end = Instant::now() + Duration::from_secs(20);
    let mut sent = 0; // a timed-out write may have taken part of a frame
    while Instant::now() < end {
        match stream.write(&frames[sent % 6..]) {
            Ok(n) => sent += n,
            Err(e) if matches!(e.kind(), ErrorKind::WouldBlock | ErrorKind::TimedOut) => {}
            Err(_) => return,
        }
    }
}

#[test]
fn a_peer_that_never_reads_is_closed_at_the_octet_limit() {
    // The default t1 of 15 s, so only the limit can end it within 10.
    Station::each(
        Server::builder,
        |_| Decision::Accept,
        |station| {
            let mut client = master(station.addr());
            let peer = TcpStream::connect(station.addr()).unwrap();
            station.wait_for_connections(2, Duration::from_secs(3));
            let flooding = thread::spawn(move || flood(peer));
            interrogates(&mut client);
            station.wait_for_connections(1, Duration::from_secs(10));
            interrogates(&mut client);
            flooding.join().unwrap();
            station.shutdown();
        },
    );
}

/// A station that starts data transfer, floods its master with test frames and never reads again.
fn deaf_station() -> SocketAddr {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    thread::spawn(move || {
        let (mut stream, _) = listener.accept().unwrap();
        stream.read_exact(&mut [0; 6]).unwrap();
        stream.write_all(&STARTDT_CON).unwrap();
        flood(stream);
    });
    addr
}

#[test]
fn a_client_does_not_wait_for_a_peer_that_never_reads() {
    let limit = Duration::from_secs(15);

    let mut client = Client::builder().link(quick()).connect(deaf_station()).unwrap();
    client.start().unwrap();
    let begun = Instant::now();
    while let Ok(Some(_)) = client.next_event() {}
    assert!(begun.elapsed() < limit, "{:?}", begun.elapsed());

    runtime().block_on(async {
        let mut client: AsyncClient = Client::builder().link(quick()).connect_async(deaf_station()).await.unwrap();
        client.start().await.unwrap();
        let ended = tokio::time::timeout(limit, async { while let Ok(Some(_)) = client.next_event().await {} }).await;
        assert!(ended.is_ok());
    });
}

/// Reads until the end of the stream; false if it is still open after a second.
fn ended(stream: &mut TcpStream) -> bool {
    stream.set_read_timeout(Some(Duration::from_secs(1))).unwrap();
    match stream.read(&mut [0; 64]) {
        Ok(n) => n == 0,
        Err(e) => !matches!(e.kind(), ErrorKind::WouldBlock | ErrorKind::TimedOut),
    }
}

#[test]
fn connections_beyond_the_limits_are_closed_and_counted() {
    for (total, per_address) in [(2, 9), (9, 2)] {
        Station::each(
            move || Server::builder().max_connections(total, per_address),
            |_| Decision::Accept,
            |station| {
                let mut client = master(station.addr());
                let mut second = TcpStream::connect(station.addr()).unwrap();
                station.wait_for_connections(2, Duration::from_secs(3));
                let mut third = TcpStream::connect(station.addr()).unwrap();
                assert!(ended(&mut third));
                assert_eq!(station.refused(), 1);
                interrogates(&mut client);

                // A place given back is free again.
                second.write_all(&TESTFR_ACT).unwrap();
                assert!(!ended(&mut second));
                drop(second);
                station.wait_for_connections(1, Duration::from_secs(3));
                interrogates(&mut master(station.addr()));
                assert_eq!(station.refused(), 1);
                station.shutdown();
            },
        );
    }
}

#[test]
fn shutdown_reports_what_it_ends() {
    Station::each(
        Server::builder,
        |_| Decision::Pending,
        |station| {
            let mut client = master(station.addr());
            let confirmed = client.command(CA, Ioa(5000), Command::single(true)).unwrap().next().unwrap().unwrap();
            assert!(matches!(confirmed, Progress::Confirmed));
            station.shutdown();
            let (mut abandoned, mut disconnected) = (0, 0);
            while let Some(event) = station.next_event(Duration::from_millis(300)) {
                match event {
                    ServerEvent::CommandAbandoned { .. } => abandoned += 1,
                    ServerEvent::Disconnected { .. } => disconnected += 1,
                    _ => {}
                }
            }
            assert_eq!((abandoned, disconnected), (1, 1));
            assert_eq!(station.connections(), 0);
            while let Ok(Some(_)) = client.next_event() {}
        },
    );
}

#[test]
fn dropping_the_async_server_closes_its_connections() {
    let rt = runtime();
    let server = rt.block_on(Server::builder().bind_async("127.0.0.1:0", database())).unwrap();
    let handle = server.handle();
    let running = rt.spawn(server.run(RefuseCommands));
    let mut peer = TcpStream::connect(handle.local_addr()).unwrap();
    while handle.connections() == 0 {
        thread::sleep(Duration::from_millis(10));
    }
    running.abort();
    assert!(ended(&mut peer));
    assert_eq!(handle.connections(), 0);
    let event = rt.block_on(handle.next_event(Duration::from_secs(1)));
    assert!(matches!(event, Some(ServerEvent::Disconnected { .. })), "{event:?}");
}

#[test]
fn a_panicking_handler_costs_its_connection_only() {
    let handler = |r: &CommandRequest| if r.command == Command::single(true) { panic!("handler bug") } else { Decision::Accept };
    Station::each(Server::builder, handler, |station| {
        let mut client = master(station.addr());
        assert!(client.command(CA, Ioa(5000), Command::single(true)).unwrap().wait().is_err());
        station.wait_for_connections(0, Duration::from_secs(3));
        master(station.addr()).command(CA, Ioa(5000), Command::single(false)).unwrap().wait().unwrap();
        station.shutdown();
    });
}

#[test]
fn a_handler_may_call_every_method_of_the_handle() {
    let server = Server::bind("127.0.0.1:0", database()).unwrap();
    let handle = server.handle();
    let (tx, rx) = mpsc::channel();
    let h = handle.clone();
    server
        .spawn(move |r: &CommandRequest| {
            h.update(CA, Ioa(100), true).unwrap();
            let refused = (h.value(CA, Ioa(100)), h.next_event(Duration::MAX), h.connections(), h.peer(r.connection).is_some());
            h.terminate(r.operation, true).unwrap();
            h.shutdown();
            tx.send(refused).unwrap();
            Decision::Accept
        })
        .unwrap();
    let mut client = master(handle.local_addr());
    let steps: Vec<_> = client.command(CA, Ioa(5000), Command::single(true)).unwrap().map_while(Result::ok).collect();
    assert!(matches!(rx.recv_timeout(Duration::from_secs(3)).unwrap(), (None, None, 1, true)));
    assert!(matches!(steps[..], [Progress::Confirmed, Progress::Completed]), "answered before the shutdown took effect");
    assert_eq!(handle.value(CA, Ioa(100)), Some(Value::from(true)), "the update was applied");
    assert_eq!(handle.connections(), 0);
}

#[test]
fn one_server_may_be_updated_from_the_handler_of_another() {
    let backend = Server::bind("127.0.0.1:0", database()).unwrap().spawn(RefuseCommands).unwrap();
    let b = backend.clone();
    let front = Server::bind("127.0.0.1:0", database()).unwrap();
    let front = front
        .spawn(move |r: &CommandRequest| {
            b.update(r.common_address, Ioa(100), true).unwrap();
            assert_eq!(b.value(CA, Ioa(100)), Some(Value::from(true)), "applied at once");
            Decision::Accept
        })
        .unwrap();
    master(front.local_addr()).command(CA, Ioa(5000), Command::single(true)).unwrap().wait().unwrap();
    front.shutdown();
    backend.shutdown();
}

#[test]
fn an_ipv4_peer_of_a_dual_stack_listener_keeps_its_address() {
    let builder = Server::builder().group(["127.0.0.1".parse().unwrap()]);
    let Ok(server) = builder.bind("[::]:0", database()) else { return }; // no IPv6 here
    let addr = SocketAddr::from(([127, 0, 0, 1], server.local_addr().unwrap().port()));
    let handle = server.spawn(RefuseCommands).unwrap();
    if TcpStream::connect(addr).is_err() {
        return; // the listener is IPv6 only
    }
    let _first = master(addr);
    let _second = master(addr);
    let mut switched = false;
    while let Some(event) = handle.next_event(Duration::from_millis(300)) {
        switched |= matches!(event, ServerEvent::SwitchedOver { .. });
    }
    assert!(switched, "both connections belong to the group of 127.0.0.1");
    handle.shutdown();
}

#[test]
fn the_longest_wait_does_not_panic() {
    Station::each(
        Server::builder,
        |_| Decision::Accept,
        |station| {
            let _client = master(station.addr());
            assert!(station.next_event(Duration::MAX).is_some());
            station.shutdown();
        },
    );
}
