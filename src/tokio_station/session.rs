//! [`Session`]: a controlling station that stays connected.

use alloc::collections::VecDeque;
use alloc::string::{String, ToString};
use core::fmt;
use core::hash::BuildHasher;
use core::pin::Pin;
use core::task::{Context, Poll};
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;
use std::vec::Vec;

use tokio::sync::{mpsc, oneshot, watch};
use tokio::time::{Instant, Interval, MissedTickBehavior};

use crate::client::{ClientBuilder, disconnected};
use crate::driver::TokioDriver;
use crate::station::{Awaiting, Command, ControllingStation, Error, Event, Parameter, Point, Progress, RequestId};
#[cfg(feature = "file-transfer")]
use crate::station::{FileInfo, FileName};
use crate::transport::BoxedAsyncStream;
use crate::types::{Cause, CommonAddress, Cot, CounterInterrogation, Interrogation, Ioa, ResetProcess};

/// With requests under way the session reads on past a full event queue, to this many times its
/// capacity: their answers come behind the events.
const OVERDRAFT: usize = 64;

type Driver = TokioDriver<ControllingStation<crate::cs104::Cs104Link>, BoxedAsyncStream>;

/// How long a [`Session`] waits before reconnecting.
///
/// The nominal delay is `initial` after the first loss, doubles per failed attempt up to
/// `max`, and returns to `initial` once data transfer has started again. Each wait is the
/// nominal delay shortened by a random part of up to `jitter` of it (at least 1 ms), so
/// masters that lost the same outstation do not reconnect in lock-step. A jitter of 0 waits
/// exactly the nominal delay, 0.5 is "equal jitter", 1 is "full jitter".
///
/// ```
/// use std::time::Duration;
/// use iec60870::Backoff;
///
/// const QUICK: Backoff = Backoff::new(Duration::from_millis(20), Duration::from_millis(80)).with_jitter(0.0);
/// assert_eq!(Backoff::default().jitter(), 0.5);
/// ```
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct Backoff {
    initial: Duration,
    max: Duration,
    jitter: f64,
}

impl Default for Backoff {
    /// 1 s doubling to 60 s, jitter 0.5.
    fn default() -> Self {
        Backoff::new(Duration::from_secs(1), Duration::from_secs(60))
    }
}

impl Backoff {
    const FLOOR: Duration = Duration::from_millis(1);

    /// `initial` doubling to `max`, jitter 0.5. `initial` is at least 1 ms, `max` at least
    /// `initial`.
    #[must_use]
    pub const fn new(initial: Duration, max: Duration) -> Self {
        let initial = if initial.as_nanos() < Self::FLOOR.as_nanos() { Self::FLOOR } else { initial };
        let max = if max.as_nanos() < initial.as_nanos() { initial } else { max };
        Backoff { initial, max, jitter: 0.5 }
    }

    /// The part of each wait that is random, from 0 (none) to 1; NaN counts as 0.
    #[must_use]
    pub const fn with_jitter(mut self, jitter: f64) -> Self {
        self.jitter = if jitter.is_nan() { 0.0 } else { jitter.clamp(0.0, 1.0) };
        self
    }

    /// The first delay.
    #[must_use]
    pub const fn initial(&self) -> Duration {
        self.initial
    }

    /// The longest delay.
    #[must_use]
    pub const fn max(&self) -> Duration {
        self.max
    }

    /// The random part of each wait, 0 to 1.
    #[must_use]
    pub const fn jitter(&self) -> f64 {
        self.jitter
    }

    /// The nominal delay after `delay`.
    fn after(self, delay: Duration) -> Duration {
        delay.saturating_mul(2).min(self.max)
    }

    /// The wait for nominal `delay` and a uniformly random `random`.
    fn wait(self, delay: Duration, random: u64) -> Duration {
        #[allow(clippy::cast_precision_loss, clippy::cast_possible_truncation, clippy::cast_sign_loss)]
        let cut = {
            let nanos = u64::try_from(delay.as_nanos()).unwrap_or(u64::MAX);
            let fraction = (random >> 11) as f64 / (1_u64 << 53) as f64; // [0, 1)
            (nanos as f64 * self.jitter * fraction) as u64 // `as` saturates
        };
        let cut = cut - cut % 1_000_000; // whole milliseconds: a wait prints as `734ms`
        delay.saturating_sub(Duration::from_nanos(cut)).max(Self::FLOOR)
    }
}

/// What a [`Session`] reports, in order.
///
/// ```
/// use iec60870::SessionEvent;
///
/// fn show(event: &SessionEvent) {
///     match event {
///         SessionEvent::Connected { peer } => println!("up: {peer}"),
///         SessionEvent::Disconnected { reason, retry_in } => println!("down: {reason}, retry in {retry_in:?}"),
///         SessionEvent::Station(event) => println!("{event}"),
///         other => println!("{other}"),
///     }
/// }
/// # let _ = show;
/// ```
#[derive(Clone, Debug)]
#[non_exhaustive]
pub enum SessionEvent {
    /// Data transfer started; the configured interrogations follow.
    Connected {
        /// The outstation's address.
        peer: SocketAddr,
    },
    /// The connection, or an attempt to make one, failed; the next attempt is in `retry_in`.
    Disconnected {
        /// Why.
        reason: Error,
        /// The delay before the next attempt.
        retry_in: Duration,
    },
    /// An interrogation the session sent by itself (on start or periodically) failed.
    InterrogationFailed {
        /// The station interrogated.
        common_address: CommonAddress,
        /// Why.
        error: Error,
    },
    /// A station event: a point, the end of an interrogation, end of initialisation, …
    Station(Event),
}

impl fmt::Display for SessionEvent {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            SessionEvent::Connected { peer } => write!(f, "connected to {peer}"),
            SessionEvent::Disconnected { reason, retry_in } => write!(f, "disconnected: {reason}; retrying in {retry_in:?}"),
            SessionEvent::InterrogationFailed { common_address, error } => write!(f, "interrogation of CA {common_address} failed: {error}"),
            SessionEvent::Station(event) => write!(f, "{event}"),
        }
    }
}

/// Configures a [`Session`]; from [`Session::builder`], or from
/// [`ClientBuilder::session`] for a non-default link, station configuration, clock or TLS.
#[derive(Clone, Debug)]
pub struct SessionBuilder {
    client: ClientBuilder,
    addr: String,
    interrogate: Vec<CommonAddress>,
    period: Option<Duration>,
    backoff: Backoff,
    capacity: usize,
}

impl ClientBuilder {
    /// A supervised session to `addr` (`host:port`; every address the name resolves to is
    /// tried) with this builder's link, station configuration, clock and TLS.
    #[allow(clippy::needless_pass_by_value)] // takes `&str`, `String` and `SocketAddr` alike
    pub fn session(self, addr: impl ToString) -> SessionBuilder {
        SessionBuilder { client: self, addr: addr.to_string(), interrogate: Vec::new(), period: None, backoff: Backoff::default(), capacity: 1024 }
    }
}

impl SessionBuilder {
    /// Interrogates this station after every start of data transfer (repeatable).
    #[must_use]
    pub fn interrogate(mut self, common_address: CommonAddress) -> Self {
        if !self.interrogate.contains(&common_address) {
            self.interrogate.push(common_address);
        }
        self
    }

    /// Interrogates the configured stations again every `period` while connected.
    #[must_use]
    pub fn interrogation_period(mut self, period: Duration) -> Self {
        self.period = Some(period.max(Duration::from_millis(1)));
        self
    }

    /// The reconnect delays (default 1 s doubling to 60 s, jitter 0.5).
    #[must_use]
    pub fn backoff(mut self, backoff: Backoff) -> Self {
        self.backoff = backoff;
        self
    }

    /// How many events wait for the application before the session stops reading from the
    /// outstation (default 1024, at least 1). A consumer that stalls longer than the
    /// outstation's t1 loses the connection; the session then reconnects and interrogates.
    #[must_use]
    pub fn event_capacity(mut self, capacity: usize) -> Self {
        self.capacity = capacity.max(1);
        self
    }

    /// Starts the session on the current Tokio runtime. It runs until
    /// [`Session::shutdown`] or until the [`SessionEvents`] is dropped.
    pub fn spawn(self) -> (Session, SessionEvents) {
        let (ops, ops_rx) = mpsc::channel(64);
        let (events, rx) = mpsc::channel(self.capacity);
        let (stop, stop_rx) = watch::channel(false);
        tokio::spawn(Task { cfg: self, ops: ops_rx, ops_open: true, events: Outbox { tx: events, waiting: VecDeque::new() }, stop: stop_rx }.run());
        (Session { ops, stop: Arc::new(stop) }, SessionEvents { rx })
    }

    /// Starts the session without a [`Session`] handle: the application can read events but
    /// has nothing to send requests with, so a monitoring master cannot send a command.
    /// Configured interrogations still run. Dropping the events ends the session.
    ///
    /// ```no_run
    /// use iec60870::prelude::*;
    /// use iec60870::Session;
    ///
    /// # async fn run() {
    /// let mut events = Session::builder("10.0.0.5:2404").interrogate(CommonAddress(1)).listen();
    /// while let Some(event) = events.next().await {
    ///     println!("{event}");
    /// }
    /// # }
    /// ```
    pub fn listen(self) -> SessionEvents {
        self.spawn().1
    }
}

/// A controlling station that stays connected to one outstation.
///
/// It connects, starts data transfer, interrogates the configured stations, and after any
/// loss reconnects with [`Backoff`] — reporting all of it, and every point, on one
/// [`SessionEvents`] stream. The `Session` itself is a cheap, cloneable handle: any task can
/// send requests and await their outcome while another reads the events. Points answering a
/// request arrive on the stream like any other.
///
/// ```no_run
/// use iec60870::prelude::*;
/// use iec60870::{Session, SessionEvent};
///
/// # async fn run() {
/// let (session, mut events) = Session::builder("10.0.0.5:2404")
///     .interrogate(CommonAddress(1))
///     .interrogation_period(std::time::Duration::from_secs(900))
///     .spawn();
/// while let Some(event) = events.next().await {
///     if let SessionEvent::Station(Event::Point(point)) = &event {
///         println!("{point}");
///     }
/// }
/// # drop(session); }
/// ```
///
/// A monitoring master that must never send a command starts with
/// [`SessionBuilder::listen`] and holds no `Session` at all.
///
/// A request while the session is not connected fails at once with [`Error::NotStarted`];
/// one in flight when the connection drops fails with the disconnect. Requests are never
/// repeated on a later connection: a command is not idempotent. One whose future was dropped
/// before the session got to it is not sent.
///
/// No event is dropped. While the event queue is full the session stops reading, so the
/// outstation keeps its events. The task that reads the events may also await requests: their
/// answers are read past the full queue. After 64 times the event capacity it gives up on the
/// answers ([`Error::Timeout`]) and takes no request ([`Error::Busy`]) until events are read.
///
/// A configured station that reports its end of initialisation is interrogated again.
#[derive(Clone)]
pub struct Session {
    ops: mpsc::Sender<Op>,
    stop: Arc<watch::Sender<bool>>,
}

impl fmt::Debug for Session {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Session").field("running", &!self.ops.is_closed()).finish_non_exhaustive()
    }
}

impl Session {
    /// A session to `addr` with the default configuration; see [`SessionBuilder`].
    pub fn builder(addr: impl ToString) -> SessionBuilder {
        crate::Client::builder().session(addr)
    }

    /// Station interrogation; resolves when it terminates.
    pub async fn interrogate(&self, ca: CommonAddress) -> Result<(), Error> {
        self.done(Request::Interrogate(ca, Interrogation::STATION)).await
    }

    /// Group interrogation (group 1–16); resolves when it terminates.
    pub async fn interrogate_group(&self, ca: CommonAddress, group: u8) -> Result<(), Error> {
        let qoi = Interrogation::group(group).ok_or(Error::InvalidArgument("interrogation groups are 1 to 16"))?;
        self.done(Request::Interrogate(ca, qoi)).await
    }

    /// Counter interrogation; resolves when it terminates.
    pub async fn counter_interrogate(&self, ca: CommonAddress, qcc: CounterInterrogation) -> Result<(), Error> {
        self.done(Request::Counter(ca, qcc)).await
    }

    /// Reads one point.
    pub async fn read(&self, ca: CommonAddress, ioa: Ioa) -> Result<Point, Error> {
        let Reply::Point(point) = self.call(Request::Read(ca, ioa)).await? else { return Err(Error::Negative { cot: Cot::REQUEST }) };
        Ok(point)
    }

    /// Clock synchronisation with the clock's time; resolves on the confirmation.
    pub async fn clock_sync(&self, ca: CommonAddress) -> Result<(), Error> {
        self.done(Request::ClockSync(ca)).await
    }

    /// A direct command; resolves on its termination.
    pub async fn command(&self, ca: CommonAddress, ioa: Ioa, command: impl Into<Command>) -> Result<(), Error> {
        self.done(Request::Command { ca, ioa, command: command.into(), select: false }).await
    }

    /// Select-before-operate; resolves on the execute's termination.
    pub async fn select_and_execute(&self, ca: CommonAddress, ioa: Ioa, command: impl Into<Command>) -> Result<(), Error> {
        self.done(Request::Command { ca, ioa, command: command.into(), select: true }).await
    }

    /// The test command; resolves on the confirmation.
    pub async fn test_command(&self, ca: CommonAddress) -> Result<(), Error> {
        self.done(Request::Test(ca)).await
    }

    /// Reset process; resolves on the confirmation.
    pub async fn reset_process(&self, ca: CommonAddress, qrp: ResetProcess) -> Result<(), Error> {
        self.done(Request::Reset(ca, qrp)).await
    }

    /// Parameter loading or activation; resolves on the confirmation.
    pub async fn parameter(&self, ca: CommonAddress, ioa: Ioa, parameter: impl Into<Parameter>) -> Result<(), Error> {
        self.done(Request::Parameter(ca, ioa, parameter.into())).await
    }

    /// The file directory of a station.
    #[cfg(feature = "file-transfer")]
    pub async fn files(&self, ca: CommonAddress) -> Result<Vec<FileInfo>, Error> {
        match self.call(Request::Files(ca)).await? {
            Reply::Files(files) => Ok(files),
            _ => Err(Error::InvalidDirectory),
        }
    }

    /// Downloads one file and returns its verified contents.
    #[cfg(feature = "file-transfer")]
    pub async fn download(&self, ca: CommonAddress, ioa: Ioa, name: impl Into<FileName>) -> Result<Vec<u8>, Error> {
        match self.call(Request::Download(ca, ioa, name.into())).await? {
            Reply::File(data) => Ok(data),
            _ => Err(Error::InvalidArgument("missing file contents")),
        }
    }

    /// Closes the connection and ends the session; the event stream then ends.
    pub fn shutdown(&self) {
        self.stop.send_replace(true);
    }

    async fn done(&self, request: Request) -> Result<(), Error> {
        self.call(request).await.map(drop)
    }

    async fn call(&self, request: Request) -> Result<Reply, Error> {
        let (reply, answer) = oneshot::channel();
        self.ops.send(Op { request, reply }).await.map_err(|_| Error::NotStarted)?;
        answer.await.unwrap_or(Err(Error::NotStarted))
    }
}

/// The events of a [`Session`]: `next().await`, or any `Stream` adapter. Dropping it ends
/// the session.
#[derive(Debug)]
pub struct SessionEvents {
    rx: mpsc::Receiver<SessionEvent>,
}

impl SessionEvents {
    /// The next event; `None` once the session has ended.
    pub async fn next(&mut self) -> Option<SessionEvent> {
        self.rx.recv().await
    }
}

impl futures_core::Stream for SessionEvents {
    type Item = SessionEvent;

    fn poll_next(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Option<SessionEvent>> {
        self.get_mut().rx.poll_recv(cx)
    }
}

#[derive(Clone, Copy, Debug)]
enum Request {
    Interrogate(CommonAddress, Interrogation),
    Counter(CommonAddress, CounterInterrogation),
    Read(CommonAddress, Ioa),
    ClockSync(CommonAddress),
    Command {
        ca: CommonAddress,
        ioa: Ioa,
        command: Command,
        select: bool,
    },
    Test(CommonAddress),
    Reset(CommonAddress, ResetProcess),
    Parameter(CommonAddress, Ioa, Parameter),
    #[cfg(feature = "file-transfer")]
    Files(CommonAddress),
    #[cfg(feature = "file-transfer")]
    Download(CommonAddress, Ioa, FileName),
}

impl Request {
    fn issue(self, station: &mut ControllingStation<crate::cs104::Cs104Link>, now: crate::time::Instant) -> Result<RequestId, Error> {
        match self {
            Request::Interrogate(ca, qoi) => station.interrogate(ca, qoi, now),
            Request::Counter(ca, qcc) => station.counter_interrogate(ca, qcc, now),
            Request::Read(ca, ioa) => station.read(ca, ioa, now),
            Request::ClockSync(ca) => station.clock_sync(ca, now),
            Request::Command { ca, ioa, command, select: false } => station.command(ca, ioa, command, now),
            Request::Command { ca, ioa, command, select: true } => station.select_and_execute(ca, ioa, command, now),
            Request::Test(ca) => station.test_command(ca, now),
            Request::Reset(ca, qrp) => station.reset_process(ca, qrp, now),
            Request::Parameter(ca, ioa, parameter) => station.parameter(ca, ioa, parameter, now),
            #[cfg(feature = "file-transfer")]
            Request::Files(ca) => station.directory(ca, now),
            #[cfg(feature = "file-transfer")]
            Request::Download(ca, ioa, name) => station.download(ca, ioa, name, now),
        }
    }
}

/// What a request brought besides its completion.
#[derive(Debug)]
enum Reply {
    Done,
    Point(Point),
    #[cfg(feature = "file-transfer")]
    Files(Vec<FileInfo>),
    #[cfg(feature = "file-transfer")]
    File(Vec<u8>),
}

struct Op {
    request: Request,
    reply: oneshot::Sender<Result<Reply, Error>>,
}

struct InFlight {
    id: RequestId,
    request: Request,
    reply: oneshot::Sender<Result<Reply, Error>>,
    result: Reply,
}

enum End {
    Stop,
    Lost { reason: Error, started: bool },
}

enum Wake {
    Event(Result<Option<Event>, std::io::Error>),
    Op(Option<Op>),
    Tick,
    Stop,
}

struct Task {
    cfg: SessionBuilder,
    ops: mpsc::Receiver<Op>,
    ops_open: bool,
    events: Outbox,
    stop: watch::Receiver<bool>,
}

/// The event stream's sending end: events wait here, in order, while the stream is full.
struct Outbox {
    tx: mpsc::Sender<SessionEvent>,
    waiting: VecDeque<SessionEvent>,
}

impl Outbox {
    fn push(&mut self, event: SessionEvent) {
        self.waiting.push_back(event);
        while let Ok(permit) = self.tx.try_reserve() {
            let Some(event) = self.waiting.pop_front() else { return };
            permit.send(event);
        }
    }

    /// Hands over what waits, as the stream is read: true once nothing waits any more, false
    /// when the stream is dropped. With nothing waiting it is pending until then. Cancelling it
    /// loses nothing.
    async fn hand_over(&mut self) -> bool {
        if self.waiting.is_empty() {
            self.tx.closed().await;
            return false;
        }
        while !self.waiting.is_empty() {
            let Ok(permit) = self.tx.reserve().await else { return false };
            if let Some(event) = self.waiting.pop_front() {
                permit.send(event);
            }
        }
        true
    }

    /// Resolves when the stream is dropped, handing over events meanwhile.
    async fn closed(&mut self) {
        while self.hand_over().await {}
    }

    /// Hands over everything, however long the reader takes, unless the stream is dropped.
    async fn finish(mut self) {
        for event in self.waiting.drain(..) {
            if self.tx.send(event).await.is_err() {
                return;
            }
        }
    }
}

impl Task {
    async fn run(mut self) {
        let backoff = self.cfg.backoff;
        let random = std::hash::RandomState::new(); // per-session keys: sessions draw apart
        let mut delay = backoff.initial();
        for attempt in 0_u64.. {
            let End::Lost { reason, started } = self.attempt().await else { break };
            if started {
                delay = backoff.initial();
            }
            let wait = backoff.wait(delay, random.hash_one(attempt));
            self.events.push(SessionEvent::Disconnected { reason, retry_in: wait });
            if !self.idle(wait).await {
                break;
            }
            delay = backoff.after(delay);
        }
        drop(self.ops); // requests fail from here on
        self.events.finish().await;
    }

    /// Waits `delay`, refusing requests; `false` when the session ends meanwhile.
    async fn idle(&mut self, delay: Duration) -> bool {
        let until = Instant::now() + delay;
        loop {
            let wake = tokio::select! {
                () = tokio::time::sleep_until(until) => return true,
                op = self.ops.recv(), if self.ops_open => Wake::Op(op),
                () = stopped(&mut self.stop) => Wake::Stop,
                () = self.events.closed() => Wake::Stop,
            };
            if !self.refuse(wake) {
                return false;
            }
        }
    }

    /// Answers a request with "not started"; `false` for a stop.
    fn refuse(&mut self, wake: Wake) -> bool {
        match wake {
            Wake::Op(Some(op)) => {
                let _ = op.reply.send(Err(Error::NotStarted));
                true
            }
            Wake::Op(None) => {
                self.ops_open = false;
                true
            }
            Wake::Stop => false,
            Wake::Event(_) | Wake::Tick => true,
        }
    }

    async fn attempt(&mut self) -> End {
        let lost = |reason: Error| End::Lost { reason, started: false };
        let station = match self.cfg.client.station() {
            Ok(s) => s,
            Err(e) => return lost(e),
        };
        let client = self.cfg.client.clone();
        let addr = self.cfg.addr.clone();
        let connect = async move { client.open(addr.as_str()).await };
        tokio::pin!(connect);
        let (stream, peer) = loop {
            let wake = tokio::select! {
                r = &mut connect => match r {
                    Ok(c) => break c,
                    Err(e) => return lost(e),
                },
                op = self.ops.recv(), if self.ops_open => Wake::Op(op),
                () = stopped(&mut self.stop) => Wake::Stop,
                () = self.events.closed() => Wake::Stop,
            };
            if !self.refuse(wake) {
                return End::Stop;
            }
        };
        let mut driver: Driver = TokioDriver::new(station, stream);
        if let Err(e) = driver.with(ControllingStation::start) {
            return lost(e);
        }
        let mut early = Vec::new();
        loop {
            let wake = tokio::select! {
                e = driver.next_event() => Wake::Event(e),
                op = self.ops.recv(), if self.ops_open => Wake::Op(op),
                () = stopped(&mut self.stop) => Wake::Stop,
                () = self.events.closed() => Wake::Stop,
            };
            match wake {
                Wake::Event(Ok(Some(Event::Started))) => break,
                Wake::Event(Ok(Some(Event::Disconnected(r)))) => return lost(Error::Disconnected(r)),
                Wake::Event(Ok(Some(Event::Request { .. }))) => {}
                Wake::Event(Ok(Some(other))) => early.push(other),
                Wake::Event(Ok(None)) => return lost(disconnected()),
                Wake::Event(Err(e)) => return lost(e.into()),
                other => {
                    if !self.refuse(other) {
                        return End::Stop;
                    }
                }
            }
        }
        self.events.push(SessionEvent::Connected { peer });
        for event in early {
            self.events.push(SessionEvent::Station(event));
        }
        self.serve(driver).await
    }

    async fn serve(&mut self, mut driver: Driver) -> End {
        let mut in_flight: Vec<InFlight> = Vec::new();
        let mut automatic: Vec<(RequestId, CommonAddress)> = Vec::new();
        let mut tick = self.cfg.period.map(|p| {
            let mut t = tokio::time::interval_at(Instant::now() + p, p);
            t.set_missed_tick_behavior(MissedTickBehavior::Delay);
            t
        });
        for ca in self.cfg.interrogate.clone() {
            self.interrogate(ca, &mut driver, &mut automatic);
        }
        let end = loop {
            let overdrawn = self.events.waiting.len() >= self.cfg.capacity.saturating_mul(OVERDRAFT);
            if overdrawn {
                for request in in_flight.drain(..) {
                    let _ = request.reply.send(Err(Error::Timeout(Awaiting::Response)));
                }
            }
            let read = self.events.waiting.is_empty() || !in_flight.is_empty();
            let wake = tokio::select! {
                e = driver.next_event(), if read => Wake::Event(e),
                op = self.ops.recv(), if self.ops_open => Wake::Op(op),
                () = next_tick(&mut tick) => Wake::Tick,
                () = stopped(&mut self.stop) => Wake::Stop,
                open = self.events.hand_over() => if open { continue } else { Wake::Stop },
            };
            match wake {
                Wake::Stop => break End::Stop,
                Wake::Tick => {
                    for ca in self.cfg.interrogate.clone() {
                        self.interrogate(ca, &mut driver, &mut automatic);
                    }
                }
                Wake::Op(None) => self.ops_open = false,
                // Nobody waits for it any more: a command must not run behind its caller's back.
                Wake::Op(Some(op)) if op.reply.is_closed() => {}
                Wake::Op(Some(op)) if overdrawn => {
                    let _ = op.reply.send(Err(Error::Busy));
                }
                Wake::Op(Some(op)) => match driver.with(|s, now| op.request.issue(s, now)) {
                    Ok(id) => in_flight.push(InFlight { id, request: op.request, reply: op.reply, result: Reply::Done }),
                    Err(e) => {
                        let _ = op.reply.send(Err(e));
                    }
                },
                Wake::Event(Err(e)) => break End::Lost { reason: e.into(), started: true },
                Wake::Event(Ok(None)) => break End::Lost { reason: disconnected(), started: true },
                Wake::Event(Ok(Some(Event::Disconnected(reason)))) => break End::Lost { reason: Error::Disconnected(reason), started: true },
                Wake::Event(Ok(Some(event))) => {
                    let restarted = match &event {
                        Event::EndOfInitialization { common_address, .. } => Some(*common_address),
                        _ => None,
                    };
                    self.route(event, &mut in_flight, &mut automatic);
                    if let Some(ca) = restarted.filter(|ca| self.cfg.interrogate.contains(ca)) {
                        self.interrogate(ca, &mut driver, &mut automatic);
                    }
                }
            }
        };
        let reason = match &end {
            End::Lost { reason, .. } => reason.clone(),
            End::Stop => Error::NotStarted,
        };
        for request in in_flight {
            let _ = request.reply.send(Err(reason.clone()));
        }
        end
    }

    /// Resolves requests and forwards everything else.
    fn route(&mut self, event: Event, in_flight: &mut Vec<InFlight>, automatic: &mut Vec<(RequestId, CommonAddress)>) {
        let forward = match event {
            Event::Request { id, progress } => {
                let error = match progress {
                    Progress::Completed => None,
                    Progress::Failed(error) => Some(error),
                    Progress::Selected | Progress::Confirmed => return,
                };
                if let Some(i) = automatic.iter().position(|(r, _)| *r == id) {
                    let (_, common_address) = automatic.swap_remove(i);
                    if let Some(error) = error {
                        self.events.push(SessionEvent::InterrogationFailed { common_address, error });
                    }
                } else if let Some(i) = in_flight.iter().position(|r| r.id == id) {
                    let request = in_flight.swap_remove(i);
                    let _ = request.reply.send(error.map_or(Ok(request.result), Err));
                }
                return;
            }
            Event::Started => return,
            Event::Point(point) => {
                if point.cause.cause == Cause::REQUEST
                    && let Some(r) =
                        in_flight.iter_mut().find(|r| matches!(r.request, Request::Read(ca, ioa) if (ca, ioa) == (point.common_address, point.ioa)))
                    && matches!(r.result, Reply::Done)
                {
                    r.result = Reply::Point(point);
                }
                Event::Point(point)
            }
            #[cfg(feature = "file-transfer")]
            Event::Directory { id, files, .. } => {
                if let Some(r) = in_flight.iter_mut().find(|r| r.id == id) {
                    r.result = Reply::Files(files);
                }
                return;
            }
            #[cfg(feature = "file-transfer")]
            Event::File { id, data, .. } => {
                if let Some(r) = in_flight.iter_mut().find(|r| r.id == id) {
                    r.result = Reply::File(data);
                }
                return;
            }
            other => other,
        };
        self.events.push(SessionEvent::Station(forward));
    }

    /// Sends a station interrogation, unless one is still running: that one answers for both.
    fn interrogate(&mut self, ca: CommonAddress, driver: &mut Driver, automatic: &mut Vec<(RequestId, CommonAddress)>) {
        match driver.with(|s, now| s.interrogate(ca, Interrogation::STATION, now)) {
            Ok(id) => automatic.push((id, ca)),
            Err(Error::Busy) => {}
            Err(error) => self.events.push(SessionEvent::InterrogationFailed { common_address: ca, error }),
        }
    }
}

/// Resolves once shutdown is requested; never if every handle is gone without one.
async fn stopped(stop: &mut watch::Receiver<bool>) {
    if stop.wait_for(|s| *s).await.is_err() {
        core::future::pending::<()>().await;
    }
}

async fn next_tick(tick: &mut Option<Interval>) {
    match tick {
        Some(t) => {
            t.tick().await;
        }
        None => core::future::pending().await,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const MS: Duration = Duration::from_millis(1);

    #[test]
    fn backoff_without_jitter_is_the_doubling_sequence() {
        let b = Backoff::new(MS * 20, MS * 80).with_jitter(0.0);
        let mut delay = b.initial();
        let mut waits = Vec::new();
        for random in [0, 1 << 40, u64::MAX, 7, 99] {
            waits.push(b.wait(delay, random).as_millis());
            delay = b.after(delay);
        }
        assert_eq!(waits, [20, 40, 80, 80, 80]);
    }

    #[test]
    fn backoff_jitter_shortens_by_at_most_its_ratio() {
        let b = Backoff::default();
        let second = Duration::from_secs(1);
        assert_eq!(b.wait(second, 0), second);
        let shortest = b.wait(second, u64::MAX);
        assert!(shortest > second / 2 && shortest < second, "{shortest:?}");
        assert_eq!(b.wait(second, 1 << 63), second / 2 + second / 4, "u = 0.5 cuts 0.5·0.5");
        assert_eq!(b.wait(b.max(), u64::MAX).max(b.max()), b.max(), "never above max");
        assert_eq!(b.wait(second, 12_345_678_901_234_567_890).subsec_nanos() % 1_000_000, 0, "whole milliseconds");
    }

    #[test]
    fn backoff_waits_at_least_one_millisecond() {
        let b = Backoff::new(Duration::ZERO, MS).with_jitter(1.0);
        assert_eq!(b.initial(), MS);
        assert_eq!(b.wait(b.initial(), 0), MS);
        assert_eq!(b.wait(b.initial(), u64::MAX), MS);
        assert_eq!(Backoff::default().with_jitter(1.0).wait(Duration::from_secs(1), u64::MAX), MS);
    }

    #[test]
    fn backoff_normalises_any_input_without_panicking() {
        for (jitter, expected) in [(f64::NAN, 0.0), (-1.0, 0.0), (f64::NEG_INFINITY, 0.0), (2.0, 1.0), (f64::INFINITY, 1.0), (0.25, 0.25)] {
            assert_eq!(Backoff::default().with_jitter(jitter).jitter(), expected, "{jitter}");
        }
        assert_eq!(Backoff::new(MS * 50, MS * 10).max(), MS * 50, "max is at least initial");
        let b = Backoff::new(Duration::MAX, Duration::MAX).with_jitter(1.0);
        let mut delay = b.initial();
        for random in [0, u64::MAX, 1 << 63] {
            assert!(b.wait(delay, random) >= MS);
            delay = b.after(delay);
        }
        assert_eq!(delay, Duration::MAX);
    }
}
