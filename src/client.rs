//! The blocking 104 client: [`Client`].

pub(crate) mod call;
#[cfg(feature = "tls")]
mod tls;

use std::boxed::Box;
use std::collections::VecDeque;
use std::io;
use std::net::ToSocketAddrs;
use std::sync::Arc;
use std::time::Duration;

use crate::cs104::{self, CloseReason, Cs104Link, Role};
use crate::driver::{BlockingDriver, Protocol};
use crate::station::{ClientConfig, Command, ControllingStation, Error, Event, LinkClosed, Parameter, Point};
use crate::time::{Clock, Cp56Time2a, Instant};
use crate::transport::ClientStream;
use crate::types::{CommonAddress, CounterInterrogation, Interrogation, Ioa, ResetProcess};
use call::{Call, Procedure, Reply, Request, Taken};

/// The events that arrive while a procedure waits for its answer, up to a limit.
#[derive(Debug)]
pub(crate) struct Backlog {
    events: VecDeque<Event>,
    capacity: usize,
    dropped: u64,
}

impl Backlog {
    pub(crate) fn new(capacity: usize) -> Self {
        Backlog { events: VecDeque::new(), capacity, dropped: 0 }
    }

    pub(crate) fn push(&mut self, event: Event) {
        if self.events.len() >= self.capacity {
            self.dropped = self.dropped.saturating_add(1);
            if self.events.pop_front().is_none() {
                return;
            }
        }
        self.events.push_back(event);
    }

    pub(crate) fn pop(&mut self) -> Option<Event> {
        self.events.pop_front()
    }

    pub(crate) fn dropped(&self) -> u64 {
        self.dropped
    }
}

/// A clock behind a box, so builders can hold any clock.
pub(crate) struct BoxedClock(pub(crate) Box<dyn Clock + Send>);

impl Clock for BoxedClock {
    fn now(&self) -> Cp56Time2a {
        self.0.now()
    }
}

pub(crate) fn system_clock() -> BoxedClock {
    BoxedClock(Box::new(crate::time::SystemClock))
}

/// A clock shared by every connection a builder makes (a `Session` makes one per reconnect).
#[derive(Clone)]
pub(crate) struct SharedClock(pub(crate) Arc<dyn Clock + Send + Sync>);

impl Clock for SharedClock {
    fn now(&self) -> Cp56Time2a {
        self.0.now()
    }
}

pub(crate) fn disconnected() -> Error {
    Error::Disconnected(LinkClosed::new(CloseReason::PeerClosed))
}

/// A controlling station (master) over one TCP connection, blocking.
///
/// Every procedure is one method. Those with replies return an iterator that drives the
/// connection until the outstation terminates them; everything else that arrives meanwhile —
/// spontaneous points, other confirmations — waits for [`next_event`](Self::next_event).
///
/// ```no_run
/// use iec60870::prelude::*;
///
/// let mut client = iec60870::Client::connect("10.0.0.5:2404")?;
/// client.start()?;                                   // STARTDT
/// for event in client.interrogate(CommonAddress(1))? {
///     println!("{:?}", event?);
/// }
/// # Ok::<(), iec60870::Error>(())
/// ```
#[derive(Debug)]
pub struct Client {
    driver: BlockingDriver<ControllingStation<Cs104Link>, ClientStream>,
    backlog: Backlog,
}

/// Configures a controlling station once, then connects it: [`connect`](Self::connect)
/// (blocking [`Client`]), `connect_async` (Tokio `AsyncClient`) or `session` (a supervised
/// `Session` that reconnects by itself; both with feature `tokio`).
///
/// ```no_run
/// use iec60870::station::ClientConfig;
/// use iec60870::{cs104, Client};
///
/// let client = Client::builder()
///     .link(cs104::Config { k: 24, ..cs104::Config::default() })
///     .config(ClientConfig { time_tagged_commands: true, ..ClientConfig::default() })
///     .connect("10.0.0.5:2404")?;
/// # Ok::<(), iec60870::Error>(())
/// ```
#[derive(Clone)]
pub struct ClientBuilder {
    pub(crate) link: cs104::Config,
    pub(crate) config: ClientConfig,
    pub(crate) clock: SharedClock,
    pub(crate) backlog: usize,
    #[cfg(feature = "tls")]
    pub(crate) tls: Option<(alloc::string::String, crate::tls::TlsClientConfig)>,
}

impl core::fmt::Debug for ClientBuilder {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        let mut d = f.debug_struct("ClientBuilder");
        d.field("link", &self.link).field("config", &self.config);
        #[cfg(feature = "tls")]
        d.field("tls_server_name", &self.tls.as_ref().map(|(name, _)| name));
        d.finish_non_exhaustive()
    }
}

impl ClientBuilder {
    /// The 104 link parameters (k, w, t0–t3).
    #[must_use]
    pub fn link(mut self, link: cs104::Config) -> Self {
        self.link = link;
        self
    }

    /// The station configuration (timeouts, originator, time-tagged commands).
    #[must_use]
    pub fn config(mut self, config: ClientConfig) -> Self {
        self.config = config;
        self
    }

    /// The clock that time-tags clock synchronisation, test commands and time-tagged commands
    /// (default: the system clock, UTC).
    #[must_use]
    pub fn clock(mut self, clock: impl Clock + Send + Sync + 'static) -> Self {
        self.clock = SharedClock(Arc::new(clock));
        self
    }

    /// How many events a [`Client`] or `AsyncClient` keeps for
    /// [`next_event`](Client::next_event) while a procedure waits for its answer (default
    /// 65 536, about 8 MB). Past it the oldest go, counted in
    /// [`dropped_events`](Client::dropped_events); 0 keeps none. A `Session` has its own
    /// `event_capacity` and drops nothing.
    #[must_use]
    pub fn backlog(mut self, events: usize) -> Self {
        self.backlog = events;
        self
    }

    pub(crate) fn station(&self) -> Result<ControllingStation<Cs104Link>, Error> {
        let link = Cs104Link::new(Role::Controlling, self.link).map_err(|e| io::Error::new(io::ErrorKind::InvalidInput, e))?;
        Ok(ControllingStation::new(link, self.config, self.clock.clone()))
    }

    /// Connects within the link's t0 per address tried (then, with `tls` (feature `tls`), the
    /// handshake within t0). Data transfer is not started yet.
    pub fn connect(self, addr: impl ToSocketAddrs) -> Result<Client, Error> {
        let station = self.station()?;
        let stream = cs104::dial(addr, &self.link)?;
        #[cfg(feature = "tls")]
        if let Some((name, tls)) = &self.tls {
            let stream = ClientStream::Tls(Box::new(tls.connect(stream, name, self.link.t0)?));
            return Ok(Client { driver: BlockingDriver::new(station, stream), backlog: Backlog::new(self.backlog) });
        }
        Ok(Client { driver: BlockingDriver::new(station, ClientStream::Tcp(stream)), backlog: Backlog::new(self.backlog) })
    }
}

impl Client {
    /// Connects to an outstation with the default configuration.
    pub fn connect(addr: impl ToSocketAddrs) -> Result<Client, Error> {
        Self::builder().connect(addr)
    }

    /// A builder for a non-default configuration.
    pub fn builder() -> ClientBuilder {
        ClientBuilder {
            link: cs104::Config::default(),
            config: ClientConfig::default(),
            clock: SharedClock(Arc::new(crate::time::SystemClock)),
            backlog: 65_536,
            #[cfg(feature = "tls")]
            tls: None,
        }
    }

    /// The station core (its configuration, its link state).
    pub fn station(&self) -> &ControllingStation<Cs104Link> {
        self.driver.protocol()
    }

    /// Works on the station core directly, for what this type has no method for: an ASDU of
    /// your own, several requests at once, every step of a command. Requests report as
    /// [`Event::Request`] through [`next_event`](Self::next_event), which also sends them.
    ///
    /// ```no_run
    /// use iec60870::prelude::*;
    ///
    /// # fn run(client: &mut iec60870::Client) -> Result<(), iec60870::Error> {
    /// let breaker = client.with_station(|s, now| s.select_and_execute(CommonAddress(1), Ioa(5000), Command::single(true), now))?;
    /// while let Some(event) = client.next_event()? {
    ///     if let Event::Request { id, progress } = event && id == breaker {
    ///         println!("{progress}"); // selected, confirmed, completed
    ///         if matches!(progress, Progress::Completed | Progress::Failed(_)) { break }
    ///     }
    /// }
    /// # Ok(()) }
    /// ```
    pub fn with_station<R>(&mut self, f: impl FnOnce(&mut ControllingStation<Cs104Link>, Instant) -> R) -> R {
        self.driver.with(f)
    }

    /// Events dropped because the [backlog](ClientBuilder::backlog) was full.
    pub fn dropped_events(&self) -> u64 {
        self.backlog.dropped()
    }

    /// Starts data transfer (STARTDT) and waits for the confirmation.
    pub fn start(&mut self) -> Result<(), Error> {
        self.driver.with(ControllingStation::start)?;
        loop {
            match self.raw()? {
                Event::Started => return Ok(()),
                Event::Disconnected(reason) => return Err(Error::Disconnected(reason)),
                other => self.backlog.push(other),
            }
        }
    }

    /// Stops data transfer (STOPDT) and waits for the confirmation.
    pub fn stop(&mut self) -> Result<(), Error> {
        self.driver.with(ControllingStation::stop)?;
        loop {
            match self.raw()? {
                Event::Stopped => return Ok(()),
                Event::Disconnected(reason) => return Err(Error::Disconnected(reason)),
                other => self.backlog.push(other),
            }
        }
    }

    /// Station interrogation: the iterator yields every point the outstation reports for it,
    /// then [`Event::InterrogationComplete`], and ends.
    pub fn interrogate(&mut self, ca: CommonAddress) -> Result<Replies<'_>, Error> {
        self.replies(Request::Interrogate(ca, Interrogation::STATION), ca)
    }

    /// Group interrogation (group 1–16).
    pub fn interrogate_group(&mut self, ca: CommonAddress, group: u8) -> Result<Replies<'_>, Error> {
        self.replies(Request::group(ca, group)?, ca)
    }

    /// Counter interrogation: the counters (for a read qualifier), then
    /// [`Event::CounterInterrogationComplete`].
    pub fn counter_interrogate(&mut self, ca: CommonAddress, qcc: CounterInterrogation) -> Result<Replies<'_>, Error> {
        self.replies(Request::Counter(ca, qcc), ca)
    }

    /// Download a record and verify its length and checksums.
    #[cfg(feature = "file-transfer")]
    pub fn download(&mut self, ca: CommonAddress, ioa: Ioa, name: impl Into<crate::station::FileName>) -> Result<alloc::vec::Vec<u8>, Error> {
        self.call(Request::Download(ca, ioa, name.into()))?.file()
    }

    /// List the file records at one station.
    #[cfg(feature = "file-transfer")]
    pub fn files(&mut self, ca: CommonAddress) -> Result<alloc::vec::Vec<crate::station::FileInfo>, Error> {
        self.call(Request::Files(ca))?.files()
    }

    /// Reads one point.
    pub fn read(&mut self, ca: CommonAddress, ioa: Ioa) -> Result<Point, Error> {
        self.call(Request::Read(ca, ioa))?.point()
    }

    /// Clock synchronisation with the clock's time; waits for the confirmation.
    pub fn clock_sync(&mut self, ca: CommonAddress) -> Result<(), Error> {
        self.done(Request::ClockSync(ca))
    }

    /// Executes a command, direct or after its [`select`](Self::select), and waits for its
    /// termination.
    ///
    /// [`Error::Timeout`] says how far it got: with
    /// [`Awaiting::Transmission`](crate::station::Awaiting::Transmission) it never left, with
    /// [`Awaiting::Termination`](crate::station::Awaiting::Termination) the outstation had
    /// confirmed it.
    pub fn command(&mut self, ca: CommonAddress, ioa: Ioa, command: impl Into<Command>) -> Result<(), Error> {
        self.done(Request::Command(Procedure::Execute, ca, ioa, command.into()))
    }

    /// Select-before-operate in one go: selects, executes once the select is confirmed, and
    /// waits for the termination.
    pub fn select_and_execute(&mut self, ca: CommonAddress, ioa: Ioa, command: impl Into<Command>) -> Result<(), Error> {
        self.done(Request::Command(Procedure::SelectAndExecute, ca, ioa, command.into()))
    }

    /// Selects a command point and waits for the confirmation. [`command`](Self::command) with
    /// the same value then executes it, [`cancel_select`](Self::cancel_select) gives it up.
    ///
    /// ```no_run
    /// use iec60870::prelude::*;
    ///
    /// # fn run(client: &mut iec60870::Client, operator_agrees: bool) -> Result<(), iec60870::Error> {
    /// let (ca, breaker, close) = (CommonAddress(1), Ioa(5000), Command::single(true));
    /// client.select(ca, breaker, close)?;
    /// if operator_agrees {
    ///     client.command(ca, breaker, close)?;
    /// } else {
    ///     client.cancel_select(ca, breaker, close)?;
    /// }
    /// # Ok(()) }
    /// ```
    pub fn select(&mut self, ca: CommonAddress, ioa: Ioa, command: impl Into<Command>) -> Result<(), Error> {
        self.done(Request::Command(Procedure::Select, ca, ioa, command.into()))
    }

    /// Gives up a [`select`](Self::select) of the same value and waits for the confirmation.
    pub fn cancel_select(&mut self, ca: CommonAddress, ioa: Ioa, command: impl Into<Command>) -> Result<(), Error> {
        self.done(Request::Command(Procedure::CancelSelect, ca, ioa, command.into()))
    }

    /// The test command; waits for the confirmation.
    pub fn test_command(&mut self, ca: CommonAddress) -> Result<(), Error> {
        self.done(Request::Test(ca))
    }

    /// Reset process; waits for the confirmation.
    pub fn reset_process(&mut self, ca: CommonAddress, qrp: ResetProcess) -> Result<(), Error> {
        self.done(Request::Reset(ca, qrp))
    }

    /// Parameter loading or activation; waits for the confirmation.
    pub fn parameter(&mut self, ca: CommonAddress, ioa: Ioa, parameter: impl Into<Parameter>) -> Result<(), Error> {
        self.done(Request::Parameter(ca, ioa, parameter.into()))
    }

    /// The next event (spontaneous points, …); `Ok(None)` once the connection is closed.
    pub fn next_event(&mut self) -> Result<Option<Event>, Error> {
        if let Some(e) = self.backlog.pop() {
            return Ok(Some(e));
        }
        Ok(self.driver.next_event()?)
    }

    /// Like [`next_event`](Self::next_event), but gives up after `max_wait` with `Ok(None)`;
    /// zero takes what is there. Once the connection is closed and every event read, it is an
    /// error, so a polling loop ends.
    pub fn poll_event(&mut self, max_wait: Duration) -> Result<Option<Event>, Error> {
        if let Some(e) = self.backlog.pop() {
            return Ok(Some(e));
        }
        match self.driver.poll_event(max_wait)? {
            None if self.driver.protocol().is_closed() => Err(disconnected()),
            event => Ok(event),
        }
    }

    fn raw(&mut self) -> Result<Event, Error> {
        self.driver.next_event()?.ok_or_else(disconnected)
    }

    fn issue(&mut self, request: Request) -> Result<Call, Error> {
        self.driver.with(|station, now| request.issue(station, now))
    }

    fn replies(&mut self, request: Request, ca: CommonAddress) -> Result<Replies<'_>, Error> {
        let call = self.issue(request)?;
        Ok(Replies { client: self, collect: Collect::new(call, ca) })
    }

    fn call(&mut self, request: Request) -> Result<Reply, Error> {
        let mut call = self.issue(request)?;
        loop {
            match call.take(self.raw()?) {
                Taken::Not(event) => self.backlog.push(event),
                Taken::Part => {}
                Taken::End(result) => return result,
            }
        }
    }

    fn done(&mut self, request: Request) -> Result<(), Error> {
        self.call(request).map(drop)
    }
}

/// The replies of an interrogation: `Result<Event, Error>` items, ending after
/// [`Event::InterrogationComplete`] or [`Event::CounterInterrogationComplete`], or with the error
/// that failed it (a negative confirmation, [`Error::Timeout`]).
///
/// ```
/// # fn run(client: &mut iec60870::Client) -> Result<(), iec60870::Error> {
/// use iec60870::prelude::*;
///
/// let points: Vec<Point> = client
///     .interrogate(CommonAddress(1))?
///     .filter_map(|e| match e { Ok(Event::Point(p)) => Some(Ok(p)), Ok(_) => None, Err(e) => Some(Err(e)) })
///     .collect::<Result<_, _>>()?;
/// # let _ = points; Ok(()) }
/// ```
#[derive(Debug)]
#[must_use = "the replies arrive as this is read"]
pub struct Replies<'a> {
    client: &'a mut Client,
    collect: Collect,
}

impl Iterator for Replies<'_> {
    type Item = Result<Event, Error>;

    fn next(&mut self) -> Option<Self::Item> {
        while !self.collect.done {
            let event = self.client.raw();
            if let Some(item) = self.collect.take(event, &mut self.client.backlog, self.client.driver.protocol()) {
                return Some(item);
            }
        }
        None
    }
}

/// Collects the replies of an interrogation.
#[derive(Debug)]
pub(crate) struct Collect {
    call: Call,
    ca: CommonAddress,
    complete: Option<Event>,
    pub(crate) done: bool,
}

impl Collect {
    pub(crate) fn new(call: Call, ca: CommonAddress) -> Self {
        Collect { call, ca, complete: None, done: false }
    }

    /// The item `event` makes, if any; with none and `done` set, there are no more.
    pub(crate) fn take(&mut self, event: Result<Event, Error>, backlog: &mut Backlog, station: &ControllingStation<Cs104Link>) -> Option<Result<Event, Error>> {
        match event.map(|e| self.call.take(e)) {
            Err(e) | Ok(Taken::End(Err(e))) => {
                self.done = true;
                return Some(Err(e));
            }
            Ok(Taken::End(Ok(_))) => {
                self.done = true;
                return self.complete.take().map(Ok);
            }
            Ok(Taken::Part) => {}
            Ok(Taken::Not(event)) => {
                let broadcast = self.ca.0 == station.config().profile.ca.max();
                match event {
                    Event::InterrogationComplete { .. } | Event::CounterInterrogationComplete { .. } if self.complete.is_none() => {
                        self.complete = Some(event);
                    }
                    Event::Point(p) if (p.common_address == self.ca || broadcast) && (20..=41).contains(&p.cause.cause.value()) => {
                        return Some(Ok(event));
                    }
                    other => backlog.push(other),
                }
            }
        }
        None
    }
}
