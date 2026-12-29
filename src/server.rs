//! The blocking 104 server: [`Server`] and [`ServerHandle`].

#[cfg(feature = "tls")]
mod tls;

use std::boxed::Box;
use std::collections::{BTreeMap, VecDeque};
use std::io::{self, Read, Write};
use std::net::{IpAddr, Shutdown, SocketAddr, TcpListener, TcpStream, ToSocketAddrs};
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::mpsc;
use std::sync::{Arc, Condvar, Mutex, MutexGuard, PoisonError};
use std::thread::{self, ThreadId};
use std::time::{Duration, Instant as StdInstant};
use std::vec::Vec;

use crate::client::{BoxedClock, system_clock};
use crate::cs104::{self, Cs104Link, Role};
use crate::station::{
    CommandHandler, ConnectionId, ControlledStation, GroupId, OperationId, Output, RefuseCommands, ServerConfig, ServerEvent, TerminateError, UpdateError,
    Value, ValueKind,
};
use crate::time::{Clock, Cp56Time2a, Instant};
use crate::types::{CommonAddress, Ioa};

const EVENT_QUEUE: usize = 1024;

/// The octets one connection may leave unwritten, or two full windows if that is more. The
/// window bounds the numbered frames; a peer that never reads could still ask for test
/// confirmations without end.
const WRITE_QUEUE: usize = 64 * 1024;

/// How long a stopped server waits for its connections' last frames.
pub(crate) const LAST_WRITES: Duration = Duration::from_secs(1);

/// The pause after a failed accept, which usually means no file descriptor is left.
pub(crate) const ACCEPT_PAUSE: Duration = Duration::from_millis(50);

/// Where a connection's octets go: a writer thread or task.
pub(crate) trait ConnWriter: Send {
    /// Queues octets for the connection.
    fn send(&self, bytes: Vec<u8>);
    /// Writes what is queued, then ends the connection.
    fn close(&self);
    /// Ends the connection at once.
    fn abort(&self);
}

/// The certificate a TLS peer presented, already verified.
#[derive(Default)]
pub(crate) struct Certificate(#[cfg(feature = "tls")] pub(crate) Option<rustls::pki_types::CertificateDer<'static>>);

/// A registered connection.
pub(crate) struct Connection {
    peer: SocketAddr,
    #[cfg_attr(not(feature = "tls"), allow(dead_code))]
    certificate: Certificate,
    writer: Box<dyn ConnWriter>,
    queued: Arc<AtomicUsize>,
    limit: usize,
}

impl Connection {
    fn send(&self, bytes: Vec<u8>) {
        if self.queued.fetch_add(bytes.len(), Ordering::Relaxed) + bytes.len() > self.limit {
            self.writer.abort(); // the reader ends and reports the disconnect
        } else {
            self.writer.send(bytes);
        }
    }
}

/// An update or termination made from inside a command handler, applied when it returns.
pub(crate) enum Deferred {
    Update(CommonAddress, Ioa, Value, Option<Cp56Time2a>),
    Terminate(OperationId, bool),
    Shutdown,
}

pub(crate) struct State {
    pub(crate) station: ControlledStation<Cs104Link>,
    pub(crate) handler: Box<dyn CommandHandler + Send>,
    pub(crate) deadline: Option<Instant>,
    events: VecDeque<(ServerEvent, Option<SocketAddr>)>,
    dropped_events: usize,
}

impl State {
    pub(crate) fn pop_event(&mut self) -> Option<(ServerEvent, Option<SocketAddr>)> {
        if self.dropped_events > 0 {
            Some((ServerEvent::ObserverLagged { count: std::mem::take(&mut self.dropped_events) }, None))
        } else {
            self.events.pop_front()
        }
    }
    /// Hands every output to its connection and keeps the events and the deadline.
    fn dispatch(&mut self, connections: &mut BTreeMap<ConnectionId, Connection>) {
        while let Some(output) = self.station.poll_output() {
            match output {
                Output::Transmit { connection, bytes } => {
                    if let Some(c) = connections.get(&connection) {
                        c.send(bytes);
                    }
                }
                Output::Deadline(at) => self.deadline = Some(at),
                Output::Event(event) => {
                    let id = match &event {
                        ServerEvent::CommandDecision { request, .. }
                        | ServerEvent::FeedbackFailed { request, .. }
                        | ServerEvent::CommandAbandoned { request }
                        | ServerEvent::StaleCommand { request } => Some(&request.connection),
                        ServerEvent::Started(id)
                        | ServerEvent::Stopped(id)
                        | ServerEvent::Disconnected { connection: id, .. }
                        | ServerEvent::ClockSynchronized { connection: id, .. } => Some(id),
                        _ => None,
                    };
                    let peer = id.and_then(|id| connections.get(id)).map(|c| c.peer);
                    if let ServerEvent::Disconnected { connection, .. } = &event
                        && let Some(c) = connections.remove(connection)
                    {
                        c.writer.close();
                    }
                    if self.events.len() >= EVENT_QUEUE {
                        self.events.pop_front();
                        self.dropped_events = self.dropped_events.saturating_add(1);
                    }
                    self.events.push_back((event, peer));
                }
            }
        }
    }
}

/// What a server's threads or tasks share.
pub(crate) struct Shared {
    state: Mutex<State>,
    connections: Mutex<BTreeMap<ConnectionId, Connection>>,
    deferred: Mutex<Vec<Deferred>>,
    /// The thread that holds the state, and so may be inside a command handler, with the
    /// station's time when it took it.
    holder: Mutex<Option<(ThreadId, Cp56Time2a)>>,
    kinds: BTreeMap<(CommonAddress, Ioa), ValueKind>,
    pub(crate) link: cs104::Config,
    groups: Vec<(GroupId, Vec<IpAddr>)>,
    limits: Limits,
    open: Mutex<BTreeMap<IpAddr, usize>>,
    #[cfg(feature = "tls")]
    tls: Mutex<Option<crate::tls::TlsServerConfig>>,
    refused: AtomicU64,
    pub(crate) timer: Condvar,
    pub(crate) events: Condvar,
    pub(crate) shutdown: AtomicBool,
    epoch: StdInstant,
    pub(crate) local: SocketAddr,
    /// Called after every change (the async server wakes its timer and event waiters).
    wake: Box<dyn Fn() + Send + Sync>,
}

/// The open connections a server allows.
#[derive(Clone, Copy, Debug)]
struct Limits {
    total: usize,
    per_address: usize,
}

/// A connection's place within the limits, given back when dropped.
pub(crate) struct Admission {
    shared: Arc<Shared>,
    address: IpAddr,
}

impl Drop for Admission {
    fn drop(&mut self) {
        let mut open = lock(&self.shared.open);
        if let Some(n) = open.get_mut(&self.address) {
            *n -= 1;
            if *n == 0 {
                open.remove(&self.address);
            }
        }
    }
}

/// A connection attached to the station: detached when dropped, also by a panicking handler.
pub(crate) struct Attached {
    shared: Arc<Shared>,
    id: ConnectionId,
    queued: Arc<AtomicUsize>,
    _admission: Admission,
}

impl Attached {
    /// Octets the peer sent.
    pub(crate) fn receive(&self, bytes: &[u8]) {
        self.shared.with(|state, now| {
            let State { station, handler, .. } = state;
            station.handle_input(self.id, bytes, now, &mut **handler);
        });
    }

    pub(crate) fn queued(&self) -> Arc<AtomicUsize> {
        Arc::clone(&self.queued)
    }
}

impl Drop for Attached {
    fn drop(&mut self) {
        self.shared.with(|state, now| state.station.handle_disconnect(self.id, now));
    }
}

/// Marks the thread that holds the state; cleared on unwinding too.
struct Holding<'a>(&'a Mutex<Option<(ThreadId, Cp56Time2a)>>);

impl Drop for Holding<'_> {
    fn drop(&mut self) {
        *lock(self.0) = None;
    }
}

fn lock<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    mutex.lock().unwrap_or_else(PoisonError::into_inner)
}

impl Shared {
    pub(crate) fn now(&self) -> Instant {
        Instant::from_nanos(u64::try_from(self.epoch.elapsed().as_nanos()).unwrap_or(u64::MAX))
    }

    pub(crate) fn lock(&self) -> MutexGuard<'_, State> {
        lock(&self.state)
    }

    /// The station's time if this thread holds the state: a handler is calling its own server.
    fn in_handler(&self) -> Option<Cp56Time2a> {
        let me = thread::current().id();
        lock(&self.holder).filter(|(holder, _)| *holder == me).map(|(_, time)| time)
    }

    /// A place for a connection from `peer`, unless the server is full.
    pub(crate) fn admit(self: &Arc<Self>, peer: SocketAddr) -> Option<Admission> {
        let address = peer.ip().to_canonical();
        let mut open = lock(&self.open);
        let here = open.get(&address).copied().unwrap_or(0);
        if here >= self.limits.per_address || open.values().sum::<usize>() >= self.limits.total {
            self.refused.fetch_add(1, Ordering::Relaxed);
            return None;
        }
        open.insert(address, here + 1);
        Some(Admission { shared: Arc::clone(self), address })
    }

    /// Attaches a connection to the station; `None` once the server is shut down.
    pub(crate) fn attach(
        self: &Arc<Self>,
        admission: Admission,
        peer: SocketAddr,
        certificate: Certificate,
        writer: impl ConnWriter + 'static,
    ) -> Option<Attached> {
        let group = self.groups.iter().find(|(_, peers)| peers.contains(&admission.address)).map_or(GroupId(0), |(g, _)| *g);
        let link = Cs104Link::new(Role::Controlled, self.link).ok()?;
        let queued = Arc::new(AtomicUsize::new(0));
        let id = self.with(|state, now| {
            if self.shutdown.load(Ordering::SeqCst) {
                return None;
            }
            let id = state.station.attach(link, group);
            let limit = WRITE_QUEUE.max(2 * usize::from(self.link.k) * cs104::MAX_APDU_LEN);
            let connection = Connection { peer, certificate, writer: Box::new(writer), queued: Arc::clone(&queued), limit };
            lock(&self.connections).insert(id, connection);
            state.station.handle_timeout(now);
            Some(id)
        })?;
        Some(Attached { shared: Arc::clone(self), id, queued, _admission: admission })
    }

    /// Runs `f` on the state, applies the updates its handler made, then dispatches the outputs.
    pub(crate) fn with<R>(&self, f: impl FnOnce(&mut State, Instant) -> R) -> R {
        let mut state = self.lock();
        let now = self.now(); // waiting for the lock takes time too
        *lock(&self.holder) = Some((thread::current().id(), state.station.time()));
        let holding = Holding(&self.holder);
        let r = f(&mut state, now);
        // A deferred termination asks the handler for feedback, which may defer more.
        loop {
            let deferred = std::mem::take(&mut *lock(&self.deferred));
            if deferred.is_empty() {
                break;
            }
            let State { station, handler, .. } = &mut *state;
            for deferred in deferred {
                // Errors of deferred calls have no caller left to report to.
                match deferred {
                    Deferred::Update(ca, ioa, value, Some(t)) => drop(station.update_at(ca, ioa, value, t)),
                    Deferred::Update(ca, ioa, value, None) => drop(station.update(ca, ioa, value)),
                    Deferred::Terminate(operation, success) => drop(station.terminate(operation, success, &mut **handler)),
                    Deferred::Shutdown => close_all(station),
                }
            }
            station.handle_timeout(now);
        }
        drop(holding);
        state.dispatch(&mut lock(&self.connections));
        if !state.events.is_empty() {
            self.events.notify_all();
        }
        self.timer.notify_all();
        drop(state);
        (self.wake)();
        r
    }

    /// An update from a handle: checked against the point kinds, deferred when called from
    /// inside a command handler, else applied and sent at once.
    pub(crate) fn apply(&self, ca: CommonAddress, ioa: Ioa, value: Value, time: Option<Cp56Time2a>) -> Result<(), UpdateError> {
        check_kind(&self.kinds, ca, ioa, &value)?;
        if self.in_handler().is_some() {
            lock(&self.deferred).push(Deferred::Update(ca, ioa, value, time));
            return Ok(());
        }
        self.with(|state, now| {
            let r = match time {
                Some(t) => state.station.update_at(ca, ioa, value, t),
                None => state.station.update(ca, ioa, value),
            };
            state.station.handle_timeout(now);
            r
        })
    }

    /// A termination from a handle: deferred when called from inside a command handler (its
    /// error is then lost), else applied and sent at once.
    pub(crate) fn terminate(&self, operation: OperationId, success: bool) -> Result<(), TerminateError> {
        if self.in_handler().is_some() {
            lock(&self.deferred).push(Deferred::Terminate(operation, success));
            return Ok(());
        }
        self.with(|state, now| {
            let State { station, handler, .. } = state;
            let r = station.terminate(operation, success, &mut **handler);
            station.handle_timeout(now);
            r
        })
    }

    pub(crate) fn value(&self, ca: CommonAddress, ioa: Ioa) -> Option<Value> {
        if self.in_handler().is_some() {
            return None;
        }
        self.lock().station.database().value(ca, ioa)
    }

    pub(crate) fn time(&self) -> Cp56Time2a {
        self.in_handler().unwrap_or_else(|| self.lock().station.time())
    }

    /// The next event if there is one now.
    pub(crate) fn try_event(&self) -> Option<(ServerEvent, Option<SocketAddr>)> {
        if self.in_handler().is_some() {
            return None;
        }
        self.lock().pop_event()
    }

    pub(crate) fn peer(&self, id: ConnectionId) -> Option<SocketAddr> {
        lock(&self.connections).get(&id).map(|c| c.peer)
    }

    #[cfg(feature = "tls")]
    pub(crate) fn peer_certificate(&self, id: ConnectionId) -> Option<rustls::pki_types::CertificateDer<'static>> {
        lock(&self.connections).get(&id).and_then(|c| c.certificate.0.clone())
    }

    pub(crate) fn connections(&self) -> usize {
        lock(&self.connections).len()
    }

    pub(crate) fn refused(&self) -> u64 {
        self.refused.load(Ordering::Relaxed)
    }

    /// Refuses new connections and closes every open one through the station, so that each is
    /// reported.
    pub(crate) fn stop(&self) {
        self.shutdown.store(true, Ordering::SeqCst);
        if self.in_handler().is_some() {
            lock(&self.deferred).push(Deferred::Shutdown);
        } else {
            self.with(|state, _| close_all(&mut state.station));
        }
    }
}

impl Shared {
    /// Waits, for a while, until every connection's thread has written its last frames.
    fn wait_for_last_writes(&self) {
        let until = StdInstant::now() + LAST_WRITES;
        while !lock(&self.open).is_empty() && StdInstant::now() < until {
            thread::sleep(Duration::from_millis(5));
        }
    }

    /// The TLS configuration of the next connection.
    #[cfg(feature = "tls")]
    pub(crate) fn tls(&self) -> Option<crate::tls::TlsServerConfig> {
        lock(&self.tls).clone()
    }

    #[cfg(feature = "tls")]
    pub(crate) fn set_tls(&self, tls: crate::tls::TlsServerConfig) {
        *lock(&self.tls) = Some(tls);
    }
}

fn close_all(station: &mut ControlledStation<Cs104Link>) {
    let open: Vec<_> = station.connections().collect();
    for id in open {
        station.close(id);
    }
}

/// A controlled station (outstation) serving a [`Database`](crate::Database) over TCP, blocking.
///
/// [`run`](Self::run) accepts connections on the calling thread, with a reader and a writer
/// thread per connection and one timer thread; [`spawn`](Self::spawn) does the same in the
/// background. Updates come through a [`ServerHandle`] from any thread.
///
/// ```no_run
/// use iec60870::prelude::*;
/// use iec60870::Server;
///
/// let ca = CommonAddress(1);
/// let mut db = Database::new();
/// db.insert(ca, Ioa(100), false);
/// db.command(ca, Ioa(5000), CommandKind::Single);
///
/// let server = Server::bind("0.0.0.0:2404", db)?;
/// let handle = server.handle();
/// std::thread::spawn(move || loop {
///     std::thread::sleep(std::time::Duration::from_secs(1));
///     let _ = handle.update(ca, Ioa(100), true);
/// });
/// server.run(|request: &CommandRequest| {
///     println!("{request}");
///     Decision::Accept
/// })?;
/// # Ok::<(), std::io::Error>(())
/// ```
pub struct Server {
    listener: TcpListener,
    shared: Arc<Shared>,
}

impl core::fmt::Debug for Server {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("Server").field("local", &self.shared.local).finish_non_exhaustive()
    }
}

/// Builds a [`Server`] with a non-default link, station configuration, clock or redundancy
/// groups.
///
/// ```no_run
/// use iec60870::station::{Database, ServerConfig};
/// use iec60870::Server;
///
/// let server = Server::builder()
///     .config(ServerConfig { event_capacity: 10_000, ..ServerConfig::default() })
///     .group(["10.0.0.1".parse()?, "10.0.0.2".parse()?]) // one master, two connections
///     .bind("0.0.0.0:2404", Database::new())?;
/// # Ok::<(), Box<dyn std::error::Error>>(())
/// ```
pub struct ServerBuilder {
    #[cfg(feature = "file-transfer")]
    files: Option<Box<dyn crate::station::FileStore + Send>>,
    link: cs104::Config,
    config: ServerConfig,
    clock: BoxedClock,
    groups: Vec<Vec<IpAddr>>,
    limits: Limits,
    #[cfg(feature = "tls")]
    pub(crate) tls: Option<crate::tls::TlsServerConfig>,
}

impl core::fmt::Debug for ServerBuilder {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("ServerBuilder").field("link", &self.link).field("config", &self.config).field("groups", &self.groups).finish_non_exhaustive()
    }
}

impl ServerBuilder {
    /// Install the file catalog for directory requests.
    #[cfg(feature = "file-transfer")]
    #[must_use]
    pub fn files(mut self, store: impl crate::station::FileStore + Send + 'static) -> Self {
        self.files = Some(Box::new(store));
        self
    }

    /// The 104 link parameters of every connection.
    #[must_use]
    pub fn link(mut self, link: cs104::Config) -> Self {
        self.link = link;
        self
    }

    /// The station configuration.
    #[must_use]
    pub fn config(mut self, config: ServerConfig) -> Self {
        self.config = config;
        self
    }

    /// The clock that time-tags events (default: the system clock, UTC).
    #[must_use]
    pub fn clock(mut self, clock: impl Clock + Send + 'static) -> Self {
        self.clock = BoxedClock(Box::new(clock));
        self
    }

    /// A redundancy group: connections from these addresses share one event buffer, and one
    /// at a time is started. Connections from other addresses share the default group.
    #[must_use]
    pub fn group(mut self, peers: impl IntoIterator<Item = IpAddr>) -> Self {
        self.groups.push(peers.into_iter().map(|ip| ip.to_canonical()).collect());
        self
    }

    /// The connections allowed at once, in total and from one address (default 256 and 64),
    /// TLS handshakes in progress included. Further ones are closed at once and counted in
    /// [`ServerHandle::refused_connections`].
    ///
    /// ```
    /// # use iec60870::Server;
    /// let builder = Server::builder().max_connections(32, 2);
    /// ```
    #[must_use]
    pub fn max_connections(mut self, total: usize, per_address: usize) -> Self {
        self.limits = Limits { total, per_address };
        self
    }

    /// Binds the listener.
    pub fn bind(self, addr: impl ToSocketAddrs, database: impl crate::station::PointSource + 'static) -> io::Result<Server> {
        let listener = TcpListener::bind(addr)?;
        let local = listener.local_addr()?;
        Ok(Server { listener, shared: self.into_shared(database, local, Box::new(|| {}))? })
    }

    /// What the blocking and the async server share.
    pub(crate) fn into_shared(
        self,
        database: impl crate::station::PointSource + 'static,
        local: SocketAddr,
        wake: Box<dyn Fn() + Send + Sync>,
    ) -> io::Result<Arc<Shared>> {
        self.link.validate().map_err(|e| io::Error::new(io::ErrorKind::InvalidInput, e))?;
        let mut station = ControlledStation::new(database, self.config, self.clock);
        #[cfg(feature = "file-transfer")]
        {
            station.file_store = self.files;
        }
        let groups = self.groups.into_iter().map(|peers| (station.add_group(), peers)).collect();
        let kinds = station.database().kinds();
        Ok(Arc::new(Shared {
            state: Mutex::new(State { station, handler: Box::new(RefuseCommands), deadline: None, events: VecDeque::new(), dropped_events: 0 }),
            connections: Mutex::new(BTreeMap::new()),
            deferred: Mutex::new(Vec::new()),
            holder: Mutex::new(None),
            kinds,
            link: self.link,
            groups,
            limits: self.limits,
            open: Mutex::new(BTreeMap::new()),
            #[cfg(feature = "tls")]
            tls: Mutex::new(self.tls),
            refused: AtomicU64::new(0),
            timer: Condvar::new(),
            events: Condvar::new(),
            shutdown: AtomicBool::new(false),
            epoch: StdInstant::now(),
            local,
            wake,
        }))
    }
}

impl Server {
    /// Binds a server for `database` with the default configuration.
    pub fn bind(addr: impl ToSocketAddrs, database: impl crate::station::PointSource + 'static) -> io::Result<Server> {
        Self::builder().bind(addr, database)
    }

    /// A builder for a non-default configuration.
    pub fn builder() -> ServerBuilder {
        ServerBuilder {
            #[cfg(feature = "file-transfer")]
            files: None,
            link: cs104::Config::default(),
            config: ServerConfig::default(),
            clock: system_clock(),
            groups: Vec::new(),
            limits: Limits { total: 256, per_address: 64 },
            #[cfg(feature = "tls")]
            tls: None,
        }
    }

    /// The address the server listens on.
    pub fn local_addr(&self) -> io::Result<SocketAddr> {
        self.listener.local_addr()
    }

    /// A handle for updates and events, usable from any thread.
    pub fn handle(&self) -> ServerHandle {
        ServerHandle { shared: Arc::clone(&self.shared) }
    }

    /// Serves until [`ServerHandle::shutdown`], answering commands with `handler`.
    pub fn run(self, handler: impl CommandHandler + Send + 'static) -> io::Result<()> {
        self.shared.lock().handler = Box::new(handler);
        let timer = {
            let shared = Arc::clone(&self.shared);
            thread::Builder::new().name("iec60870-timer".into()).spawn(move || timer_loop(&shared))?
        };
        for stream in self.listener.incoming() {
            if self.shared.shutdown.load(Ordering::SeqCst) {
                break;
            }
            let Ok(stream) = stream else {
                thread::sleep(ACCEPT_PAUSE);
                continue;
            };
            // One failed connection does not stop the server.
            let _ = self.accept(stream);
        }
        self.shared.stop();
        let _ = timer.join();
        self.shared.wait_for_last_writes();
        Ok(())
    }

    /// Serves in a background thread; returns the handle (whose `shutdown` stops it).
    pub fn spawn(self, handler: impl CommandHandler + Send + 'static) -> io::Result<ServerHandle> {
        let handle = self.handle();
        thread::Builder::new().name("iec60870-server".into()).spawn(move || self.run(handler))?;
        Ok(handle)
    }

    /// Serves `stream` on a thread of its own, handshake included.
    fn accept(&self, stream: TcpStream) -> io::Result<()> {
        let peer = stream.peer_addr()?;
        let Some(admission) = self.shared.admit(peer) else { return Ok(()) };
        let shared = Arc::clone(&self.shared);
        #[cfg(feature = "tls")]
        let tls = self.shared.tls();
        thread::Builder::new().name("iec60870-conn".into()).spawn(move || {
            stream.set_nodelay(true)?;
            #[cfg(feature = "tls")]
            if let Some(tls) = tls {
                // A refused handshake was reported to the callback and closed; nothing is attached.
                let stream = tls.accept(stream, shared.link.t0)?;
                let certificate = Certificate(stream.peer_certificates().and_then(<[_]>::first).cloned());
                let socket = stream.get_ref().try_clone()?;
                let (reader, writer) = stream.split()?;
                return serve(&shared, admission, peer, certificate, socket, reader, writer, crate::tls::TlsWriter::shutdown);
            }
            let (reader, writer) = (stream.try_clone()?, stream.try_clone()?);
            serve(&shared, admission, peer, Certificate::default(), stream, reader, writer, |w| {
                let _ = w.shutdown(Shutdown::Both);
            })
        })?;
        Ok(())
    }
}

/// The writer thread of a connection; an empty buffer ends it.
struct ThreadWriter {
    tx: mpsc::Sender<Vec<u8>>,
    socket: TcpStream,
}

impl ConnWriter for ThreadWriter {
    fn send(&self, bytes: Vec<u8>) {
        let _ = self.tx.send(bytes);
    }

    fn close(&self) {
        let _ = self.tx.send(Vec::new());
    }

    fn abort(&self) {
        let _ = self.socket.shutdown(Shutdown::Both);
    }
}

/// Runs one connection until it ends: reads here, writes on a second thread. `finish` ends the
/// stream after the last octets.
#[allow(clippy::too_many_arguments)]
fn serve<R: Read, W: Write + Send + 'static>(
    shared: &Arc<Shared>,
    admission: Admission,
    peer: SocketAddr,
    certificate: Certificate,
    socket: TcpStream,
    mut reader: R,
    mut writer: W,
    finish: fn(&mut W),
) -> io::Result<()> {
    // A peer that takes no octets for t1 is as dead as one that acknowledges none.
    crate::driver::socket_timeout(socket.set_write_timeout(Some(shared.link.t1)))?;
    let (tx, rx) = mpsc::channel::<Vec<u8>>();
    let Some(connection) = shared.attach(admission, peer, certificate, ThreadWriter { tx, socket: socket.try_clone()? }) else { return Ok(()) };
    let queued = connection.queued();
    let spawned = thread::Builder::new().name("iec60870-write".into()).spawn(move || {
        for bytes in rx {
            if bytes.is_empty() || writer.write_all(&bytes).and_then(|()| writer.flush()).is_err() {
                break;
            }
            queued.fetch_sub(bytes.len(), Ordering::Relaxed);
        }
        finish(&mut writer);
        let _ = socket.shutdown(Shutdown::Both); // also ends the reader
    });
    spawned?;
    let mut buf = [0u8; 4096];
    loop {
        match reader.read(&mut buf) {
            Ok(0) | Err(_) => return Ok(()),
            Ok(n) => connection.receive(buf.get(..n).unwrap_or_default()),
        }
    }
}

pub(crate) fn check_kind(kinds: &BTreeMap<(CommonAddress, Ioa), ValueKind>, ca: CommonAddress, ioa: Ioa, value: &Value) -> Result<(), UpdateError> {
    match kinds.get(&(ca, ioa)) {
        None => Err(UpdateError::UnknownPoint { common_address: ca, ioa }),
        Some(kind) if *kind != value.kind() => Err(UpdateError::KindMismatch { expected: *kind, found: value.kind() }),
        Some(_) => Ok(()),
    }
}

fn timer_loop(shared: &Shared) {
    let mut state = shared.lock();
    while !shared.shutdown.load(Ordering::SeqCst) {
        let now = shared.now();
        match state.deadline {
            Some(at) if at <= now => {
                state.deadline = None;
                drop(state);
                shared.with(|state, now| state.station.handle_timeout(now));
                state = shared.lock();
            }
            deadline => {
                let wait = deadline.map_or(Duration::from_secs(1), |at| at.saturating_duration_since(now)).max(Duration::from_millis(1));
                state = shared.timer.wait_timeout(state, wait).map_or_else(|e| e.into_inner().0, |(s, _)| s);
            }
        }
    }
}

/// Updates the database of a running [`Server`] and reads its events, from any thread.
///
/// ```
/// use iec60870::prelude::*;
///
/// let mut db = Database::new();
/// db.insert(CommonAddress(1), Ioa(100), 0.0f32);
/// let handle = iec60870::Server::bind("127.0.0.1:0", db)?.spawn(iec60870::station::RefuseCommands)?;
/// handle.update(CommonAddress(1), Ioa(100), 21.5f32)?;
/// assert_eq!(handle.value(CommonAddress(1), Ioa(100)), Some(21.5f32.into()));
/// handle.shutdown();
/// # Ok::<(), Box<dyn std::error::Error>>(())
/// ```
#[derive(Clone)]
pub struct ServerHandle {
    shared: Arc<Shared>,
}

impl core::fmt::Debug for ServerHandle {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("ServerHandle").field("local", &self.shared.local).finish_non_exhaustive()
    }
}

impl ServerHandle {
    /// Sets a point to `value`, time-tagged now; spontaneous points send an event at once.
    ///
    /// It may be called from inside the command handler (to report a breaker's new position,
    /// say); the update is then applied as soon as the handler returns.
    pub fn update(&self, ca: CommonAddress, ioa: Ioa, value: impl Into<Value>) -> Result<(), UpdateError> {
        self.apply(ca, ioa, value.into(), None)
    }

    /// Sets a point to `value` with an explicit time tag.
    pub fn update_at(&self, ca: CommonAddress, ioa: Ioa, value: impl Into<Value>, time: Cp56Time2a) -> Result<(), UpdateError> {
        self.apply(ca, ioa, value.into(), Some(time))
    }

    fn apply(&self, ca: CommonAddress, ioa: Ioa, value: Value, time: Option<Cp56Time2a>) -> Result<(), UpdateError> {
        self.shared.apply(ca, ioa, value, time)
    }

    /// Terminates an execute the handler answered [`Decision::Pending`](crate::Decision::Pending),
    /// positively when `success`: see [`ControlledStation::terminate`]. The termination is sent
    /// at once on the execute's own connection; if that connection has closed, nothing is sent
    /// and the result is [`TerminateError::Abandoned`].
    ///
    /// Called from inside the command handler, it is applied when the handler returns and
    /// always returns `Ok`.
    ///
    /// ```no_run
    /// use std::sync::mpsc;
    /// use iec60870::prelude::*;
    ///
    /// let mut db = Database::new();
    /// db.command(CommonAddress(1), Ioa(5000), CommandKind::Double);
    /// let (tx, operations) = mpsc::channel();
    /// let handle = iec60870::Server::bind("0.0.0.0:2404", db)?.spawn(move |r: &CommandRequest| {
    ///     let _ = tx.send(r.operation); // ACTCON now
    ///     Decision::Pending
    /// })?;
    /// for operation in operations {
    ///     std::thread::sleep(std::time::Duration::from_secs(3)); // the breaker travels
    ///     if let Err(e) = handle.terminate(operation, true) { // ACTTERM
    ///         eprintln!("{e}");
    ///     }
    /// }
    /// # Ok::<(), std::io::Error>(())
    /// ```
    pub fn terminate(&self, operation: OperationId, success: bool) -> Result<(), TerminateError> {
        self.shared.terminate(operation, success)
    }

    /// The current value of a point; `None` for an unknown one, and always from inside a command
    /// handler, which has the points as an argument.
    pub fn value(&self, ca: CommonAddress, ioa: Ioa) -> Option<Value> {
        self.shared.value(ca, ioa)
    }

    /// The station's time (its clock, corrected by clock synchronisation).
    pub fn time(&self) -> Cp56Time2a {
        self.shared.time()
    }

    /// The next station event, waiting at most `max_wait`. The last 1024 are kept.
    pub fn next_event(&self, max_wait: Duration) -> Option<ServerEvent> {
        self.next_event_with_peer(max_wait).map(|(event, _)| event)
    }

    /// Returns the event and its peer address captured before disconnection or queueing.
    pub fn next_event_with_peer(&self, max_wait: Duration) -> Option<(ServerEvent, Option<SocketAddr>)> {
        let until = StdInstant::now().checked_add(max_wait);
        if let Some(event) = self.shared.try_event() {
            return Some(event);
        }
        if self.shared.in_handler().is_some() {
            return None;
        }
        let mut state = self.shared.lock();
        loop {
            if let Some(e) = state.pop_event() {
                return Some(e);
            }
            let left = until.map_or(Duration::from_secs(3600), |at| at.saturating_duration_since(StdInstant::now()));
            if left.is_zero() {
                return None;
            }
            state = self.shared.events.wait_timeout(state, left).map_or_else(|e| e.into_inner().0, |(s, _)| s);
        }
    }

    /// Returns the remote socket address while this connection is registered.
    /// A command handler can use the request's connection ID to identify its peer.
    ///
    /// ```
    /// use iec60870::{ServerHandle, station::CommandRequest};
    ///
    /// fn log_peer(handle: &ServerHandle, request: &CommandRequest) {
    ///     if let Some(peer) = handle.peer(request.connection) {
    ///         eprintln!("{peer} {request}");
    ///     }
    /// }
    /// ```
    pub fn peer(&self, id: ConnectionId) -> Option<SocketAddr> {
        self.shared.peer(id)
    }

    /// The number of open connections.
    pub fn connections(&self) -> usize {
        self.shared.connections()
    }

    /// The connections refused because the server was full; see
    /// [`ServerBuilder::max_connections`].
    pub fn refused_connections(&self) -> u64 {
        self.shared.refused()
    }

    /// The certificate the peer of a TLS connection presented, verified against the trust
    /// anchors, as DER. A command handler can use it to decide who may operate what.
    #[cfg(feature = "tls")]
    pub fn peer_certificate(&self, id: ConnectionId) -> Option<rustls::pki_types::CertificateDer<'static>> {
        self.shared.peer_certificate(id)
    }

    /// Replaces the TLS configuration, say after its certificate, trust anchors or revocation
    /// lists were renewed. It applies to connections accepted from now on; open ones keep the
    /// one they were accepted with.
    #[cfg(feature = "tls")]
    pub fn set_tls(&self, tls: crate::tls::TlsServerConfig) {
        self.shared.set_tls(tls);
    }

    /// The address the server listens on.
    pub fn local_addr(&self) -> SocketAddr {
        self.shared.local
    }

    /// Stops accepting, closes every connection and ends [`Server::run`]. The connections and
    /// the commands still pending on them are reported as events.
    pub fn shutdown(&self) {
        self.shared.stop();
        // Wake the accept loop.
        let mut wake = self.shared.local;
        if wake.ip().is_unspecified() {
            wake.set_ip(if wake.is_ipv4() { IpAddr::from([127, 0, 0, 1]) } else { IpAddr::from([0u16, 0, 0, 0, 0, 0, 0, 1]) });
        }
        let _ = TcpStream::connect_timeout(&wake, Duration::from_millis(200));
    }
}
