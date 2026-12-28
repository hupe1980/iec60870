//! The Tokio client and server: [`AsyncClient`], [`AsyncServer`].

mod session;
#[cfg(feature = "tls")]
mod tls;

pub use session::{Backoff, Session, SessionBuilder, SessionEvent, SessionEvents};

use std::boxed::Box;
use std::collections::VecDeque;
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

use crate::client::{ClientBuilder, disconnected, is_reply};
use crate::cs104::{self, Cs104Link};
use crate::driver::TokioDriver;
use crate::server::{ACCEPT_PAUSE, Admission, Certificate, ConnWriter, ServerBuilder, Shared};
use crate::station::{
    Command, CommandHandler, ConnectionId, ControllingStation, Error, Event, Parameter, Point, Progress, RequestId, ServerEvent, UpdateError, Value,
};
use crate::time::Cp56Time2a;
use crate::transport::BoxedAsyncStream;
use crate::types::{Cause, CommonAddress, CounterInterrogation, Interrogation, Ioa, ResetProcess};

/// [`Client`](crate::Client) over Tokio: the same procedures as `async fn`s.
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
    backlog: VecDeque<Event>,
}

#[cfg(feature = "file-transfer")]
struct ActiveDownload<'a> {
    client: &'a mut AsyncClient,
    id: RequestId,
}

#[cfg(feature = "file-transfer")]
impl Drop for ActiveDownload<'_> {
    fn drop(&mut self) {
        self.client.driver.with(|station, now| station.cancel_download(self.id, now));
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
        Ok(AsyncClient { driver: TokioDriver::new(station, stream), backlog: VecDeque::new() })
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

    /// Starts data transfer and waits for the confirmation.
    pub async fn start(&mut self) -> Result<(), Error> {
        self.driver.with(ControllingStation::start)?;
        loop {
            match self.raw().await? {
                Event::Started => return Ok(()),
                Event::Disconnected(reason) => return Err(Error::Disconnected(reason)),
                other => self.backlog.push_back(other),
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
                other => self.backlog.push_back(other),
            }
        }
    }

    /// Station interrogation: sends it; the replies are awaited one by one.
    pub fn interrogate(&mut self, ca: CommonAddress) -> Result<AsyncReplies<'_>, Error> {
        let id = self.driver.with(|s, now| s.interrogate(ca, Interrogation::STATION, now))?;
        Ok(AsyncReplies { client: self, id, ca, complete: None, done: false })
    }

    /// Group interrogation (group 1–16).
    pub fn interrogate_group(&mut self, ca: CommonAddress, group: u8) -> Result<AsyncReplies<'_>, Error> {
        let qoi = Interrogation::group(group).ok_or(Error::InvalidArgument("interrogation groups are 1 to 16"))?;
        let id = self.driver.with(|s, now| s.interrogate(ca, qoi, now))?;
        Ok(AsyncReplies { client: self, id, ca, complete: None, done: false })
    }

    /// Counter interrogation.
    pub fn counter_interrogate(&mut self, ca: CommonAddress, qcc: CounterInterrogation) -> Result<AsyncReplies<'_>, Error> {
        let id = self.driver.with(|s, now| s.counter_interrogate(ca, qcc, now))?;
        Ok(AsyncReplies { client: self, id, ca, complete: None, done: false })
    }

    /// Download a record and verify its length and checksums.
    #[cfg(feature = "file-transfer")]
    pub async fn download(&mut self, ca: CommonAddress, ioa: Ioa, name: impl Into<crate::station::FileName>) -> Result<Vec<u8>, Error> {
        let id = self.driver.with(|s, now| s.download(ca, ioa, name, now))?;
        let active = ActiveDownload { client: self, id };
        let mut result = None;
        loop {
            match active.client.raw().await? {
                Event::File { id: r, data, .. } if r == id => result = Some(data),
                Event::Request { id: r, progress: Progress::Failed(e) } if r == id => return Err(e),
                Event::Request { id: r, progress: Progress::Completed } if r == id => return result.ok_or(Error::InvalidArgument("missing file contents")),
                other => active.client.backlog.push_back(other),
            }
        }
    }

    /// List the file records at one station.
    #[cfg(feature = "file-transfer")]
    pub async fn files(&mut self, ca: CommonAddress) -> Result<Vec<crate::station::FileInfo>, Error> {
        let id = self.driver.with(|s, now| s.directory(ca, now))?;
        let mut result = None;
        loop {
            match self.raw().await? {
                Event::Directory { id: r, files, .. } if r == id => result = Some(files),
                Event::Request { id: r, progress: Progress::Failed(e) } if r == id => return Err(e),
                Event::Request { id: r, progress: Progress::Completed } if r == id => return result.ok_or(Error::InvalidDirectory),
                other => self.backlog.push_back(other),
            }
        }
    }

    /// Reads one point.
    pub async fn read(&mut self, ca: CommonAddress, ioa: Ioa) -> Result<Point, Error> {
        let id = self.driver.with(|s, now| s.read(ca, ioa, now))?;
        let mut point = None;
        loop {
            match self.raw().await? {
                Event::Point(p) if p.common_address == ca && p.ioa == ioa && p.cause.cause == Cause::REQUEST && point.is_none() => point = Some(p),
                Event::Request { id: r, progress } if r == id => match progress {
                    Progress::Completed => return point.ok_or(Error::Negative { cot: crate::types::Cot::REQUEST }),
                    Progress::Failed(e) => return Err(e),
                    Progress::Selected | Progress::Confirmed => {}
                },
                other => self.backlog.push_back(other),
            }
        }
    }

    /// Clock synchronisation with the clock's time.
    pub async fn clock_sync(&mut self, ca: CommonAddress) -> Result<(), Error> {
        let id = self.driver.with(|s, now| s.clock_sync(ca, now))?;
        AsyncCommandSteps { client: self, id, done: false }.wait().await
    }

    /// A direct command.
    pub fn command(&mut self, ca: CommonAddress, ioa: Ioa, command: impl Into<Command>) -> Result<AsyncCommandSteps<'_>, Error> {
        let command = command.into();
        let id = self.driver.with(|s, now| s.command(ca, ioa, command, now))?;
        Ok(AsyncCommandSteps { client: self, id, done: false })
    }

    /// Select-before-operate.
    pub fn select_and_execute(&mut self, ca: CommonAddress, ioa: Ioa, command: impl Into<Command>) -> Result<AsyncCommandSteps<'_>, Error> {
        let command = command.into();
        let id = self.driver.with(|s, now| s.select_and_execute(ca, ioa, command, now))?;
        Ok(AsyncCommandSteps { client: self, id, done: false })
    }

    /// The test command.
    pub async fn test_command(&mut self, ca: CommonAddress) -> Result<(), Error> {
        let id = self.driver.with(|s, now| s.test_command(ca, now))?;
        AsyncCommandSteps { client: self, id, done: false }.wait().await
    }

    /// Reset process.
    pub async fn reset_process(&mut self, ca: CommonAddress, qrp: ResetProcess) -> Result<(), Error> {
        let id = self.driver.with(|s, now| s.reset_process(ca, qrp, now))?;
        AsyncCommandSteps { client: self, id, done: false }.wait().await
    }

    /// Parameter loading or activation.
    pub async fn parameter(&mut self, ca: CommonAddress, ioa: Ioa, parameter: impl Into<Parameter>) -> Result<(), Error> {
        let parameter = parameter.into();
        let id = self.driver.with(|s, now| s.parameter(ca, ioa, parameter, now))?;
        AsyncCommandSteps { client: self, id, done: false }.wait().await
    }

    /// The next event; `Ok(None)` once the connection is closed. Cancel-safe.
    pub async fn next_event(&mut self) -> Result<Option<Event>, Error> {
        if let Some(e) = self.backlog.pop_front() {
            return Ok(Some(e));
        }
        Ok(self.driver.next_event().await?)
    }

    /// Like [`next_event`](Self::next_event), but `Ok(None)` after `max_wait` as well.
    pub async fn poll_event(&mut self, max_wait: Duration) -> Result<Option<Event>, Error> {
        if let Some(e) = self.backlog.pop_front() {
            return Ok(Some(e));
        }
        match tokio::time::timeout(max_wait, self.driver.next_event()).await {
            Ok(r) => Ok(r?),
            Err(_) => Ok(None),
        }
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
pub struct AsyncReplies<'a> {
    client: &'a mut AsyncClient,
    id: RequestId,
    ca: CommonAddress,
    complete: Option<Event>,
    done: bool,
}

impl AsyncReplies<'_> {
    /// The next reply, `None` after the last.
    pub async fn next(&mut self) -> Option<Result<Event, Error>> {
        while !self.done {
            let event = match self.client.raw().await {
                Ok(e) => e,
                Err(e) => {
                    self.done = true;
                    return Some(Err(e));
                }
            };
            match event {
                Event::Request { id, progress } if id == self.id => match progress {
                    Progress::Completed => {
                        self.done = true;
                        return self.complete.take().map(Ok);
                    }
                    Progress::Failed(e) => {
                        self.done = true;
                        return Some(Err(e));
                    }
                    Progress::Selected | Progress::Confirmed => {}
                },
                e @ (Event::InterrogationComplete { .. } | Event::CounterInterrogationComplete { .. }) if self.complete.is_none() => self.complete = Some(e),
                e if is_reply(&e, self.ca, self.client.station().config().profile.ca.max()) => return Some(Ok(e)),
                other => self.client.backlog.push_back(other),
            }
        }
        None
    }
}

/// The steps of a command over Tokio; see [`CommandSteps`](crate::CommandSteps).
///
/// ```
/// # async fn run(client: &mut iec60870::AsyncClient) -> Result<(), iec60870::Error> {
/// use iec60870::prelude::*;
/// client.select_and_execute(CommonAddress(1), Ioa(5000), Command::single(true))?.wait().await?;
/// # Ok(()) }
/// ```
#[derive(Debug)]
pub struct AsyncCommandSteps<'a> {
    client: &'a mut AsyncClient,
    id: RequestId,
    done: bool,
}

impl AsyncCommandSteps<'_> {
    /// The next step, `None` after `Completed` or an error.
    pub async fn next(&mut self) -> Option<Result<Progress, Error>> {
        while !self.done {
            let event = match self.client.raw().await {
                Ok(e) => e,
                Err(e) => {
                    self.done = true;
                    return Some(Err(e));
                }
            };
            match event {
                Event::Request { id, progress } if id == self.id => {
                    return Some(match progress {
                        Progress::Failed(e) => {
                            self.done = true;
                            Err(e)
                        }
                        Progress::Completed => {
                            self.done = true;
                            Ok(Progress::Completed)
                        }
                        p => Ok(p),
                    });
                }
                other => self.client.backlog.push_back(other),
            }
        }
        None
    }

    /// Drives the command to its end.
    pub async fn wait(mut self) -> Result<(), Error> {
        while let Some(step) = self.next().await {
            step?;
        }
        Ok(())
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
    #[cfg(feature = "tls")]
    tls: Option<crate::tls::TlsServerConfig>,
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
        #[cfg(feature = "tls")]
        let tls = self.tls.clone();
        let notify = Arc::new(Notify::new());
        let wake = Arc::clone(&notify);
        let shared = self.into_shared(database, local, Box::new(move || wake.notify_waiters()))?;
        Ok(AsyncServer {
            listener,
            shared,
            notify,
            stop: Arc::new(Notify::new()),
            #[cfg(feature = "tls")]
            tls,
        })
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
                        if let Some(tls) = self.tls.clone() {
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

/// How long [`AsyncServer::run`] waits for its connections' last frames.
const LAST_WRITES: Duration = Duration::from_secs(1);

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
