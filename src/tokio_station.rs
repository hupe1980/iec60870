//! The Tokio client and server: [`AsyncClient`], [`AsyncServer`].

mod session;
#[cfg(feature = "tls")]
mod tls;

pub use session::{Backoff, Session, SessionBuilder, SessionEvent, SessionEvents};

use std::boxed::Box;
use std::io;
use std::net::SocketAddr;
use std::sync::Arc;
use std::sync::atomic::Ordering;
use std::time::Duration;
use std::vec::Vec;

use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::{TcpListener, ToSocketAddrs};
use tokio::sync::{Notify, mpsc};
use tokio::task::JoinSet;

use crate::client::call::{Call, Procedure, Reply, Request, Taken};
use crate::client::{Backlog, ClientBuilder, Collect, disconnected};
use crate::cs104::{self, Cs104Link};
use crate::driver::TokioDriver;
use crate::server::{ACCEPT_PAUSE, Admission, Certificate, ConnWriter, LAST_WRITES, ServerBuilder, Shared};
use crate::station::{Command, CommandHandler, ConnectionId, ControllingStation, Error, Event, Parameter, Point, ServerEvent, UpdateError, Value};
use crate::time::{Cp56Time2a, Instant};
use crate::transport::BoxedAsyncStream;
use crate::types::{CommonAddress, CounterInterrogation, Interrogation, Ioa, ResetProcess};

/// [`Client`](crate::Client) over Tokio: the same procedures as `async fn`s.
///
/// Dropping the future of a procedure (a `tokio::time::timeout` that expires, say) gives the
/// request up: what has not left the station is not sent, a select or file transfer the
/// outstation holds is deactivated. An execute that has left cannot be recalled.
///
/// ```no_run
/// use iec60870::prelude::*;
///
/// # async fn run() -> Result<(), iec60870::Error> {
/// let mut client = iec60870::AsyncClient::connect("10.0.0.5:2404").await?;
/// client.start().await?;
/// let mut replies = client.interrogate(CommonAddress(1))?;
/// while let Some(event) = replies.next().await {
///     println!("{:?}", event?);
/// }
/// # Ok(()) }
/// ```
#[derive(Debug)]
pub struct AsyncClient {
    driver: TokioDriver<ControllingStation<Cs104Link>, BoxedAsyncStream>,
    backlog: Backlog,
}

/// A call whose future may be dropped: what has not left then never will, and what the
/// outstation holds for it is given back.
struct Active<'a> {
    client: &'a mut AsyncClient,
    call: Call,
}

impl Drop for Active<'_> {
    fn drop(&mut self) {
        let id = self.call.id;
        if self.client.driver.protocol().is_pending(id) {
            self.client.driver.with(|station, now| station.cancel(id, now));
        }
    }
}

impl ClientBuilder {
    /// Connects over Tokio: TCP within the link's t0 (each resolved address is tried), then,
    /// with `tls` (feature `tls`), the handshake within t0. Data transfer is not started yet.
    ///
    /// ```no_run
    /// # async fn run() -> Result<(), iec60870::Error> {
    /// let client = iec60870::Client::builder()
    ///     .link(iec60870::cs104::Config { k: 24, ..Default::default() })
    ///     .connect_async("10.0.0.5:2404")
    ///     .await?;
    /// # let _ = client; Ok(()) }
    /// ```
    pub async fn connect_async(self, addr: impl ToSocketAddrs) -> Result<AsyncClient, Error> {
        let station = self.station()?;
        let (stream, _) = self.open(addr).await?;
        Ok(AsyncClient { driver: TokioDriver::new(station, stream), backlog: Backlog::new(self.backlog) })
    }

    /// TCP (and TLS) within t0 each; the transport of a fresh connection.
    pub(crate) async fn open(&self, addr: impl ToSocketAddrs) -> Result<(BoxedAsyncStream, SocketAddr), Error> {
        let stream = cs104::dial_async(addr, &self.link).await?;
        let peer = stream.peer_addr()?;
        #[cfg(feature = "tls")]
        if let Some((name, tls)) = &self.tls {
            return Ok((Box::new(tls.connect_async(stream, name, self.link.t0).await?), peer));
        }
        Ok((Box::new(stream), peer))
    }
}

impl AsyncClient {
    /// Connects to an outstation with the default configuration; see
    /// [`Client::builder`](crate::Client::builder) for others.
    pub async fn connect(addr: impl ToSocketAddrs) -> Result<AsyncClient, Error> {
        crate::Client::builder().connect_async(addr).await
    }

    /// The station core.
    pub fn station(&self) -> &ControllingStation<Cs104Link> {
        self.driver.protocol()
    }

    /// Works on the station core directly, for what this type has no method for: an ASDU of
    /// your own, several requests at once, every step of a command. Requests report as
    /// [`Event::Request`] through [`next_event`](Self::next_event), which also sends them.
    pub fn with_station<R>(&mut self, f: impl FnOnce(&mut ControllingStation<Cs104Link>, Instant) -> R) -> R {
        self.driver.with(f)
    }

    /// Events dropped because the [backlog](crate::ClientBuilder::backlog) was full.
    pub fn dropped_events(&self) -> u64 {
        self.backlog.dropped()
    }

    /// Starts data transfer and waits for the confirmation.
    pub async fn start(&mut self) -> Result<(), Error> {
        self.driver.with(ControllingStation::start)?;
        loop {
            match self.raw().await? {
                Event::Started => return Ok(()),
                Event::Disconnected(reason) => return Err(Error::Disconnected(reason)),
                other => self.backlog.push(other),
            }
        }
    }

    /// Stops data transfer and waits for the confirmation.
    pub async fn stop(&mut self) -> Result<(), Error> {
        self.driver.with(ControllingStation::stop)?;
        loop {
            match self.raw().await? {
                Event::Stopped => return Ok(()),
                Event::Disconnected(reason) => return Err(Error::Disconnected(reason)),
                other => self.backlog.push(other),
            }
        }
    }

    /// Station interrogation: sends it; the replies are awaited one by one.
    pub fn interrogate(&mut self, ca: CommonAddress) -> Result<AsyncReplies<'_>, Error> {
        self.replies(Request::Interrogate(ca, Interrogation::STATION), ca)
    }

    /// Group interrogation (group 1–16).
    pub fn interrogate_group(&mut self, ca: CommonAddress, group: u8) -> Result<AsyncReplies<'_>, Error> {
        self.replies(Request::group(ca, group)?, ca)
    }

    /// Counter interrogation.
    pub fn counter_interrogate(&mut self, ca: CommonAddress, qcc: CounterInterrogation) -> Result<AsyncReplies<'_>, Error> {
        self.replies(Request::Counter(ca, qcc), ca)
    }

    /// Download a record and verify its length and checksums.
    #[cfg(feature = "file-transfer")]
    pub async fn download(&mut self, ca: CommonAddress, ioa: Ioa, name: impl Into<crate::station::FileName>) -> Result<Vec<u8>, Error> {
        self.call(Request::Download(ca, ioa, name.into())).await?.file()
    }

    /// List the file records at one station.
    #[cfg(feature = "file-transfer")]
    pub async fn files(&mut self, ca: CommonAddress) -> Result<Vec<crate::station::FileInfo>, Error> {
        self.call(Request::Files(ca)).await?.files()
    }

    /// Reads one point.
    pub async fn read(&mut self, ca: CommonAddress, ioa: Ioa) -> Result<Point, Error> {
        self.call(Request::Read(ca, ioa)).await?.point()
    }

    /// Clock synchronisation with the clock's time.
    pub async fn clock_sync(&mut self, ca: CommonAddress) -> Result<(), Error> {
        self.done(Request::ClockSync(ca)).await
    }

    /// Executes a command, direct or after its [`select`](Self::select), and waits for its
    /// termination. [`Error::Timeout`] says how far it got.
    pub async fn command(&mut self, ca: CommonAddress, ioa: Ioa, command: impl Into<Command>) -> Result<(), Error> {
        self.done(Request::Command(Procedure::Execute, ca, ioa, command.into())).await
    }

    /// Select-before-operate in one go: selects, executes once the select is confirmed, and
    /// waits for the termination.
    pub async fn select_and_execute(&mut self, ca: CommonAddress, ioa: Ioa, command: impl Into<Command>) -> Result<(), Error> {
        self.done(Request::Command(Procedure::SelectAndExecute, ca, ioa, command.into())).await
    }

    /// Selects a command point and waits for the confirmation. [`command`](Self::command) with
    /// the same value then executes it, [`cancel_select`](Self::cancel_select) gives it up.
    pub async fn select(&mut self, ca: CommonAddress, ioa: Ioa, command: impl Into<Command>) -> Result<(), Error> {
        self.done(Request::Command(Procedure::Select, ca, ioa, command.into())).await
    }

    /// Gives up a [`select`](Self::select) of the same value and waits for the confirmation.
    pub async fn cancel_select(&mut self, ca: CommonAddress, ioa: Ioa, command: impl Into<Command>) -> Result<(), Error> {
        self.done(Request::Command(Procedure::CancelSelect, ca, ioa, command.into())).await
    }

    /// The test command.
    pub async fn test_command(&mut self, ca: CommonAddress) -> Result<(), Error> {
        self.done(Request::Test(ca)).await
    }

    /// Reset process.
    pub async fn reset_process(&mut self, ca: CommonAddress, qrp: ResetProcess) -> Result<(), Error> {
        self.done(Request::Reset(ca, qrp)).await
    }

    /// Parameter loading or activation.
    pub async fn parameter(&mut self, ca: CommonAddress, ioa: Ioa, parameter: impl Into<Parameter>) -> Result<(), Error> {
        self.done(Request::Parameter(ca, ioa, parameter.into())).await
    }

    /// The next event; `Ok(None)` once the connection is closed. Cancel-safe.
    pub async fn next_event(&mut self) -> Result<Option<Event>, Error> {
        if let Some(e) = self.backlog.pop() {
            return Ok(Some(e));
        }
        Ok(self.driver.next_event().await?)
    }

    /// Like [`next_event`](Self::next_event), but `Ok(None)` after `max_wait`;
    /// zero takes what is there. Once the connection is closed and every event read, it is an
    /// error, so a polling loop ends.
    pub async fn poll_event(&mut self, max_wait: Duration) -> Result<Option<Event>, Error> {
        if let Some(e) = self.backlog.pop() {
            return Ok(Some(e));
        }
        match tokio::time::timeout(max_wait, self.driver.next_event()).await {
            Ok(event) => event?.ok_or_else(disconnected).map(Some),
            Err(_) => Ok(None),
        }
    }

    fn issue(&mut self, request: Request) -> Result<Call, Error> {
        self.driver.with(|station, now| request.issue(station, now))
    }

    fn replies(&mut self, request: Request, ca: CommonAddress) -> Result<AsyncReplies<'_>, Error> {
        let call = self.issue(request)?;
        Ok(AsyncReplies { client: self, collect: Collect::new(call, ca) })
    }

    async fn call(&mut self, request: Request) -> Result<Reply, Error> {
        let call = self.issue(request)?;
        let Active { client, call } = &mut Active { client: self, call };
        loop {
            match call.take(client.raw().await?) {
                Taken::Not(event) => client.backlog.push(event),
                Taken::Part => {}
                Taken::End(result) => return result,
            }
        }
    }

    async fn done(&mut self, request: Request) -> Result<(), Error> {
        self.call(request).await.map(drop)
    }

    async fn raw(&mut self) -> Result<Event, Error> {
        self.driver.next_event().await?.ok_or_else(disconnected)
    }
}

/// The replies of an interrogation over Tokio; see [`Replies`](crate::Replies).
///
/// ```
/// # async fn run(client: &mut iec60870::AsyncClient) -> Result<(), iec60870::Error> {
/// let mut replies = client.interrogate(iec60870::CommonAddress(1))?;
/// while let Some(event) = replies.next().await {
///     println!("{:?}", event?);
/// }
/// # Ok(()) }
/// ```
#[derive(Debug)]
#[must_use = "the replies arrive as this is read"]
pub struct AsyncReplies<'a> {
    client: &'a mut AsyncClient,
    collect: Collect,
}

impl AsyncReplies<'_> {
    /// The next reply, `None` after the last.
    pub async fn next(&mut self) -> Option<Result<Event, Error>> {
        while !self.collect.done {
            let event = self.client.raw().await;
            if let Some(item) = self.collect.take(event, &mut self.client.backlog, self.client.driver.protocol()) {
                return Some(item);
            }
        }
        None
    }
}

/// The writing half of a connection's task; an empty buffer ends it.
struct TaskWriter {
    tx: mpsc::UnboundedSender<Vec<u8>>,
    abort: Arc<Notify>,
}

impl ConnWriter for TaskWriter {
    fn send(&self, bytes: Vec<u8>) {
        let _ = self.tx.send(bytes);
    }

    fn close(&self) {
        let _ = self.tx.send(Vec::new());
    }

    fn abort(&self) {
        self.abort.notify_one();
    }
}

/// [`Server`](crate::Server) over Tokio: connections are tasks on the current runtime.
///
/// ```no_run
/// use iec60870::prelude::*;
///
/// # async fn run() -> Result<(), Box<dyn std::error::Error>> {
/// let mut db = Database::new();
/// db.insert(CommonAddress(1), Ioa(100), false);
/// let server = iec60870::AsyncServer::bind("0.0.0.0:2404", db).await?;
/// let handle = server.handle();
/// tokio::spawn(server.run(|request: &CommandRequest| Decision::from(request.ioa == Ioa(5000))));
/// handle.update(CommonAddress(1), Ioa(100), true)?;
/// # Ok(()) }
/// ```
pub struct AsyncServer {
    listener: TcpListener,
    shared: Arc<Shared>,
    notify: Arc<Notify>,
    stop: Arc<Notify>,
}

impl core::fmt::Debug for AsyncServer {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("AsyncServer").field("local", &self.shared.local).finish_non_exhaustive()
    }
}

impl ServerBuilder {
    /// Binds a Tokio listener for an [`AsyncServer`].
    pub async fn bind_async(self, addr: impl ToSocketAddrs, database: impl crate::station::PointSource + 'static) -> io::Result<AsyncServer> {
        let listener = TcpListener::bind(addr).await?;
        let local = listener.local_addr()?;
        let notify = Arc::new(Notify::new());
        let wake = Arc::clone(&notify);
        let shared = self.into_shared(database, local, Box::new(move || wake.notify_waiters()))?;
        Ok(AsyncServer { listener, shared, notify, stop: Arc::new(Notify::new()) })
    }
}

impl AsyncServer {
    /// Binds a server for `database` with the default configuration; for others use
    /// [`Server::builder`](crate::Server::builder) and [`ServerBuilder::bind_async`].
    pub async fn bind(addr: impl ToSocketAddrs, database: impl crate::station::PointSource + 'static) -> io::Result<AsyncServer> {
        crate::Server::builder().bind_async(addr, database).await
    }

    /// The address the server listens on.
    pub fn local_addr(&self) -> SocketAddr {
        self.shared.local
    }

    /// A handle for updates and events.
    pub fn handle(&self) -> AsyncServerHandle {
        AsyncServerHandle { shared: Arc::clone(&self.shared), notify: Arc::clone(&self.notify), stop: Arc::clone(&self.stop) }
    }

    /// Serves until [`AsyncServerHandle::shutdown`], answering commands with `handler`.
    /// Dropping the future closes every connection too.
    pub async fn run(self, handler: impl CommandHandler + Send + 'static) -> io::Result<()> {
        self.shared.lock().handler = Box::new(handler);
        let stop = StopOnDrop(Arc::clone(&self.shared));
        let mut tasks = JoinSet::new();
        tasks.spawn(timer_task(Arc::clone(&self.shared), Arc::clone(&self.notify)));
        while !self.shared.shutdown.load(Ordering::SeqCst) {
            tokio::select! {
                accepted = self.listener.accept() => match accepted {
                    Ok((stream, peer)) => {
                        let Some(admission) = self.shared.admit(peer) else { continue };
                        let shared = Arc::clone(&self.shared);
                        #[cfg(feature = "tls")]
                        if let Some(tls) = self.shared.tls() {
                            tasks.spawn(async move {
                                let _ = stream.set_nodelay(true);
                                // A refused handshake was reported to the callback and closed; nothing is attached.
                                let Ok(stream) = tls.accept_async(stream, shared.link.t0).await else { return };
                                let certificate = Certificate(stream.get_ref().1.peer_certificates().and_then(<[_]>::first).cloned());
                                serve(shared, admission, peer, certificate, stream).await;
                            });
                            continue;
                        }
                        tasks.spawn(async move {
                            let _ = stream.set_nodelay(true);
                            serve(shared, admission, peer, Certificate::default(), stream).await;
                        });
                    }
                    Err(_) => tokio::time::sleep(ACCEPT_PAUSE).await,
                },
                Some(_) = tasks.join_next() => {}
                () = self.stop.notified() => {}
            }
        }
        drop(stop); // closes every connection through the station
        // The last frames and the ends of the streams; a peer that does not read them is cut off.
        let _ = tokio::time::timeout(LAST_WRITES, async { while tasks.join_next().await.is_some() {} }).await;
        Ok(())
    }
}

struct StopOnDrop(Arc<Shared>);

impl Drop for StopOnDrop {
    fn drop(&mut self) {
        self.0.stop();
    }
}

/// Runs one connection until it ends.
async fn serve(shared: Arc<Shared>, admission: Admission, peer: SocketAddr, certificate: Certificate, stream: impl AsyncRead + AsyncWrite + Unpin) {
    let (mut read, mut write) = tokio::io::split(stream);
    let (tx, mut rx) = mpsc::unbounded_channel::<Vec<u8>>();
    let abort = Arc::new(Notify::new());
    let writer = TaskWriter { tx, abort: Arc::clone(&abort) };
    // A peer that takes no octets for t1 is as dead as one that acknowledges none.
    let t1 = shared.link.t1;
    let Some(connection) = shared.attach(admission, peer, certificate, writer) else { return };
    let queued = connection.queued();
    let reading = async {
        let mut buf = [0u8; 4096];
        while let Ok(n @ 1..) = read.read(&mut buf).await {
            connection.receive(buf.get(..n).unwrap_or_default());
        }
    };
    let writing = async {
        while let Some(bytes) = rx.recv().await.filter(|b| !b.is_empty()) {
            let written = tokio::time::timeout(t1, async {
                write.write_all(&bytes).await?;
                write.flush().await
            });
            if !matches!(written.await, Ok(Ok(()))) {
                break;
            }
            queued.fetch_sub(bytes.len(), Ordering::Relaxed);
        }
    };
    let aborted = tokio::select! {
        () = reading => false,
        () = writing => false,
        () = abort.notified() => true,
    };
    drop(connection);
    if !aborted {
        // Sends close_notify on TLS, then ends the TCP stream.
        let _ = tokio::time::timeout(t1, write.shutdown()).await;
    }
}

async fn timer_task(shared: Arc<Shared>, notify: Arc<Notify>) {
    while !shared.shutdown.load(Ordering::SeqCst) {
        // Created before the deadline is read, so a change in between still wakes it.
        let notified = notify.notified();
        let now = shared.now();
        let deadline = shared.lock().deadline;
        match deadline {
            Some(at) if at <= now => {
                shared.lock().deadline = None;
                shared.with(|state, now| state.station.handle_timeout(now));
            }
            deadline => {
                let wait = deadline.map_or(Duration::from_secs(1), |at| at.saturating_duration_since(now)).max(Duration::from_millis(1));
                let _ = tokio::time::timeout(wait, notified).await;
            }
        }
    }
}

/// Updates the database of a running [`AsyncServer`] and awaits its events.
///
/// ```
/// # async fn run(handle: iec60870::AsyncServerHandle) {
/// use iec60870::prelude::*;
/// let _ = handle.update(CommonAddress(1), Ioa(100), true);
/// if let Some(event) = handle.next_event(std::time::Duration::from_secs(1)).await {
///     println!("{event:?}");
/// }
/// # }
/// ```
#[derive(Clone)]
pub struct AsyncServerHandle {
    shared: Arc<Shared>,
    notify: Arc<Notify>,
    stop: Arc<Notify>,
}

impl core::fmt::Debug for AsyncServerHandle {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("AsyncServerHandle").field("local", &self.shared.local).finish_non_exhaustive()
    }
}

impl AsyncServerHandle {
    /// Sets a point to `value`, time-tagged now (callable from the command handler too).
    pub fn update(&self, ca: CommonAddress, ioa: Ioa, value: impl Into<Value>) -> Result<(), UpdateError> {
        self.shared.apply(ca, ioa, value.into(), None)
    }

    /// Sets a point to `value` with an explicit time tag.
    pub fn update_at(&self, ca: CommonAddress, ioa: Ioa, value: impl Into<Value>, time: Cp56Time2a) -> Result<(), UpdateError> {
        self.shared.apply(ca, ioa, value.into(), Some(time))
    }

    /// The current value of a point; `None` for an unknown one, and always from inside a command
    /// handler, which has the points as an argument.
    pub fn value(&self, ca: CommonAddress, ioa: Ioa) -> Option<Value> {
        self.shared.value(ca, ioa)
    }

    /// Terminates a [pending](crate::Decision::Pending) execute, positively when `success`,
    /// on its own connection: as [`ServerHandle::terminate`](crate::ServerHandle::terminate).
    pub fn terminate(&self, operation: crate::station::OperationId, success: bool) -> Result<(), crate::station::TerminateError> {
        self.shared.terminate(operation, success)
    }

    /// The next station event, waiting at most `max_wait`.
    ///
    /// Every command the station decided is a [`ServerEvent::CommandDecision`], so a test can
    /// assert that a monitor-only client sent none:
    ///
    /// ```
    /// # async fn check(handle: iec60870::AsyncServerHandle) {
    /// use iec60870::station::ServerEvent;
    /// use std::time::Duration;
    ///
    /// while let Some(event) = handle.next_event(Duration::from_millis(100)).await {
    ///     assert!(!matches!(event, ServerEvent::CommandDecision { .. }), "unexpected {event:?}");
    /// }
    /// # }
    /// ```
    pub async fn next_event(&self, max_wait: Duration) -> Option<ServerEvent> {
        self.next_event_with_peer(max_wait).await.map(|(event, _)| event)
    }

    /// The next event with the remote address of its connection, also for a connection that
    /// ended since.
    pub async fn next_event_with_peer(&self, max_wait: Duration) -> Option<(ServerEvent, Option<SocketAddr>)> {
        let wait = async {
            loop {
                let notified = self.notify.notified();
                if let Some(event) = self.shared.try_event() {
                    return event;
                }
                notified.await;
            }
        };
        tokio::time::timeout(max_wait, wait).await.ok()
    }

    /// Returns the remote socket address while this connection is registered.
    /// A command handler can use the request's connection ID to identify its peer.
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

    /// The certificate the peer of a TLS connection presented, as
    /// [`ServerHandle::peer_certificate`](crate::ServerHandle::peer_certificate).
    #[cfg(feature = "tls")]
    pub fn peer_certificate(&self, id: ConnectionId) -> Option<rustls::pki_types::CertificateDer<'static>> {
        self.shared.peer_certificate(id)
    }

    /// Replaces the TLS configuration for connections accepted from now on; see
    /// [`ServerHandle::set_tls`](crate::ServerHandle::set_tls).
    #[cfg(feature = "tls")]
    pub fn set_tls(&self, tls: crate::tls::TlsServerConfig) {
        self.shared.set_tls(tls);
    }

    /// The address the server listens on.
    pub fn local_addr(&self) -> SocketAddr {
        self.shared.local
    }

    /// Stops accepting, closes every connection and ends [`AsyncServer::run`]. The connections
    /// and the commands still pending on them are reported as events.
    pub fn shutdown(&self) {
        self.shared.stop();
        self.stop.notify_one();
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]
    use super::*;
    use crate::station::{Database, ServerEvent};

    /// Only the write deadline can end this connection: the pipe is full after ten frames, far
    /// below the octet limit, and the link itself waits for nothing.
    #[tokio::test(start_paused = true)]
    async fn a_connection_that_takes_no_octets_for_t1_ends() {
        let shared = crate::Server::builder().into_shared(Database::new(), ([127, 0, 0, 1], 2404).into(), Box::new(|| {})).unwrap();
        let peer = SocketAddr::from(([127, 0, 0, 1], 50_000));
        let (stream, mut remote) = tokio::io::duplex(64);
        let admission = shared.admit(peer).unwrap();
        let begun = tokio::time::Instant::now();
        let connection = tokio::spawn(serve(Arc::clone(&shared), admission, peer, Certificate::default(), stream));
        for _ in 0..20 {
            remote.write_all(&[0x68, 4, 0x43, 0, 0, 0]).await.unwrap();
        }
        connection.await.unwrap();
        // t1 for the write, and t1 for ending the stream the peer does not read either.
        assert!((shared.link.t1..=shared.link.t1 * 2).contains(&begun.elapsed()), "{:?}", begun.elapsed());
        assert_eq!(shared.connections(), 0);
        let mut events = core::iter::from_fn(|| shared.try_event());
        assert!(events.any(|(e, _)| matches!(e, ServerEvent::Disconnected { .. })));
    }
}
