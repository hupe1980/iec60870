//! The controlled station (outstation): [`ControlledStation`].

#[cfg(feature = "file-transfer")]
#[path = "serve_files.rs"]
mod serve_files;

use alloc::boxed::Box;
use alloc::collections::{BTreeMap, VecDeque};
use alloc::vec::Vec;
use core::fmt;
use core::time::Duration;

use super::command::{
    Command, CommandHandler, CommandKind, CommandMode, CommandRequest, Decision, OperationId, Parameter, ParameterRequest, Phase, RefuseCommands,
    TerminateError,
};
use super::database::{PointSource, UpdateError};
use super::link::{Class, LinkClosed, LinkEvent, StationLink};
use super::value::{self, TimeFormat, Value, ValueKind};
use crate::asdu::{Asdu, InformationObject, Objects, Profile};
use crate::driver::Output as LinkOutput;
use crate::time::{Clock, Cp56Time2a, Instant};
use crate::types::{Cause, CommonAddress, Cot, CounterInterrogation, EndOfInitialization, Interrogation, Ioa, ResetProcess, TypeId};

/// A connection of a [`ControlledStation`], as returned by [`ControlledStation::attach`].
///
/// ```
/// use iec60870::station::ConnectionId;
/// assert_eq!(ConnectionId(3).to_string(), "connection 3");
/// ```
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct ConnectionId(pub u32);

impl fmt::Display for ConnectionId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "connection {}", self.0)
    }
}

/// A redundancy group: connections sharing one event buffer, of which one at a time is started.
/// `GroupId(0)` always exists.
///
/// ```
/// use iec60870::station::GroupId;
/// assert_eq!(GroupId::default(), GroupId(0));
/// ```
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord, Default)]
pub struct GroupId(pub u8);

impl fmt::Display for GroupId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "group {}", self.0)
    }
}

/// The executes one connection may hold [pending](Decision::Pending) at once (16). While it
/// holds this many, its further executes are refused without asking the handler.
///
/// ```
/// assert_eq!(iec60870::station::MAX_PENDING_COMMANDS, 16);
/// ```
pub const MAX_PENDING_COMMANDS: usize = 16;

/// The confirmations and single answers one connection may leave unsent. A peer that keeps
/// asking without acknowledging is disconnected; interrogation replies do not count, as each
/// common address has at most one of each kind under way.
const MAX_REPLIES: usize = 1024;

/// How many abandoned operations a station remembers, to answer a late termination with
/// [`TerminateError::Abandoned`].
const ABANDONED_MEMORY: usize = 64;

/// How a controlled station behaves.
///
/// ```
/// use core::time::Duration;
/// use iec60870::station::ServerConfig;
///
/// let config = ServerConfig { event_capacity: 10_000, select_timeout: Duration::from_secs(5), ..ServerConfig::default() };
/// assert_eq!(config.profile, iec60870::Profile::IEC104);
/// ```
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct ServerConfig {
    /// File service size and idle limits.
    #[cfg(feature = "file-transfer")]
    pub files: super::FileConfig,
    /// The field widths and permitted types (default [`Profile::IEC104`]).
    pub profile: Profile,
    /// Events each redundancy group buffers, sent and unsent (default 1024). When full, the
    /// oldest unsent event is dropped (the new one, if all are transmitted and unacknowledged) and
    /// [`ServerEvent::EventsLost`] reports it.
    pub event_capacity: usize,
    /// How long an accepted select waits for its execute (default 10 s).
    pub select_timeout: Duration,
    /// How far the time tag of a command (types 58–64) may lie from the station's time, either
    /// way (default `None`: not checked). A command outside it, or whose tag or station time is
    /// invalid, is discarded without an answer and reported as [`ServerEvent::StaleCommand`].
    pub max_command_age: Option<Duration>,
    /// The period of cyclic transmission, COT 1 (default 60 s; zero sends none; only points
    /// marked cyclic).
    pub cyclic_period: Duration,
    /// The period of the background scan, COT 2 (default off, as is zero).
    pub background_period: Option<Duration>,
    /// The end of initialisation sent per common address before anything else (default
    /// local power on; `None` sends none).
    pub end_of_initialization: Option<EndOfInitialization>,
}

impl Default for ServerConfig {
    fn default() -> Self {
        ServerConfig {
            profile: Profile::IEC104,
            #[cfg(feature = "file-transfer")]
            files: super::FileConfig::default(),
            event_capacity: 1024,
            select_timeout: Duration::from_secs(10),
            max_command_age: None,
            cyclic_period: Duration::from_secs(60),
            background_period: None,
            end_of_initialization: Some(EndOfInitialization::LOCAL_POWER_ON),
        }
    }
}

/// What a controlled station reports to the application.
///
/// ```
/// use iec60870::station::{GroupId, ServerEvent};
///
/// fn log(event: &ServerEvent) {
///     if let ServerEvent::EventsLost { group, count } = event {
///         eprintln!("{group}: {count} events dropped, the master needs a general interrogation");
///     }
/// }
/// log(&ServerEvent::EventsLost { group: GroupId(0), count: 3 });
/// ```
#[derive(Clone, Debug)]
#[non_exhaustive]
pub enum ServerEvent {
    /// The server adapter dropped this many queued notifications before the observer read them.
    ObserverLagged {
        /// Number of overwritten notifications.
        count: usize,
    },
    /// The station decided a decoded command request.
    CommandDecision {
        /// Request including the command, address and connection.
        request: CommandRequest,
        /// Whether this is a deactivation of a selection.
        cancellation: bool,
        /// The decision returned to the controlling station.
        decision: Decision,
    },
    /// A time-tagged command outside [`ServerConfig::max_command_age`] was discarded: the handler
    /// was not asked and nothing was answered.
    StaleCommand {
        /// The request.
        request: CommandRequest,
    },
    /// The connection of a [pending](Decision::Pending) execute closed before the application
    /// terminated it: no termination was sent, and terminating it now fails with
    /// [`TerminateError::Abandoned`].
    CommandAbandoned {
        /// The request, with its connection and operation.
        request: CommandRequest,
    },
    /// The handler accepted an execute, but its [`feedback`](CommandHandler::feedback) named an
    /// unknown point or a value of another kind: the command is confirmed and its termination is
    /// negative.
    FeedbackFailed {
        /// The request.
        request: CommandRequest,
        /// Why the point was not updated.
        error: UpdateError,
    },
    /// A selected file transfer ended.
    #[cfg(feature = "file-transfer")]
    FileTransfer {
        /// Connection serving the transfer.
        connection: ConnectionId,
        /// Common address.
        common_address: CommonAddress,
        /// Record address.
        ioa: Ioa,
        /// Name of file.
        name: super::FileName,
        /// Reason the transfer ended.
        outcome: super::TransferOutcome,
    },
    /// A connection started data transfer.
    Started(ConnectionId),
    /// A connection stopped data transfer.
    Stopped(ConnectionId),
    /// A connection closed; its unacknowledged events are buffered again.
    Disconnected {
        /// The connection.
        connection: ConnectionId,
        /// Why.
        reason: LinkClosed,
    },
    /// Another connection of a redundancy group was started: `from` was closed and its
    /// unacknowledged events are re-sent on `to`.
    SwitchedOver {
        /// The group.
        group: GroupId,
        /// The connection closed.
        from: ConnectionId,
        /// The connection now started.
        to: ConnectionId,
    },
    /// `count` events of `group` were dropped: its buffer overflowed, a master reset it
    /// ([`ResetProcess::EVENT_BUFFER`]), or the link cannot carry them.
    EventsLost {
        /// The group.
        group: GroupId,
        /// How many since the last report.
        count: usize,
    },
    /// A clock synchronisation was accepted; time tags now follow `time`.
    ClockSynchronized {
        /// The connection it came from.
        connection: ConnectionId,
        /// The time received.
        time: Cp56Time2a,
    },
}

/// What a [`ControlledStation`] yields.
///
/// ```
/// use iec60870::station::Output;
///
/// fn route(output: Output) {
///     match output {
///         Output::Transmit { connection, bytes } => println!("{connection}: {} octets", bytes.len()),
///         Output::Event(event) => println!("{event:?}"),
///         Output::Deadline(at) => println!("wake at {at:?}"),
///     }
/// }
/// # let _ = route;
/// ```
#[derive(Clone, Debug)]
pub enum Output {
    /// Octets to write to `connection`.
    Transmit {
        /// The connection.
        connection: ConnectionId,
        /// One or more whole frames.
        bytes: Vec<u8>,
    },
    /// Something for the application.
    Event(ServerEvent),
    /// Call [`ControlledStation::handle_timeout`] at this instant (or earlier). Supersedes
    /// every earlier deadline. [`Instant::ZERO`] means "as soon as possible" (an update is
    /// waiting to be sent).
    Deadline(Instant),
}

/// What a buffered event carries.
#[derive(Clone, Copy, Debug, PartialEq)]
enum Item {
    Point { ioa: Ioa, value: Value, time: Cp56Time2a, format: TimeFormat },
    EndOfInit(EndOfInitialization),
}

#[derive(Clone, Copy, Debug, PartialEq)]
struct Buffered {
    ca: CommonAddress,
    cause: Cause,
    item: Item,
}

impl Buffered {
    /// Events with the same key go into one ASDU.
    fn key(&self) -> Option<(CommonAddress, Cause, ValueKind, TimeFormat)> {
        match self.item {
            Item::Point { value, format, .. } => Some((self.ca, self.cause, value.kind(), format)),
            Item::EndOfInit(_) => None,
        }
    }
}

#[derive(Debug)]
struct Group {
    pending: VecDeque<Buffered>,
    in_flight: usize,
    lost: usize,
    started: Option<ConnectionId>,
}

/// An ASDU submitted to the link and not acknowledged, with what it takes to send it again.
#[derive(Debug)]
struct InFlight {
    class: Class,
    bytes: Vec<u8>,
    content: Content,
}

#[derive(Debug)]
enum Content {
    Events(Vec<Buffered>),
    Confirmation,
    Reply { bulk: bool, terminates: Option<(TypeId, CommonAddress)> },
    Scan(Scan),
}

/// The points of one cyclic or background ASDU.
#[derive(Debug, Clone)]
struct Scan {
    cause: Cause,
    ca: CommonAddress,
    points: Vec<Ioa>,
}

#[derive(Debug)]
struct Reply {
    bytes: Vec<u8>,
    /// Part of an interrogation or directory, not a single answer.
    bulk: bool,
    /// The interrogation this reply terminates.
    terminates: Option<(TypeId, CommonAddress)>,
}

#[derive(Debug)]
struct Connection<L> {
    #[cfg(feature = "file-transfer")]
    transfer: Option<serve_files::Transfer>,
    /// The file `transfer` reads.
    #[cfg(feature = "file-transfer")]
    file: Option<super::OpenFile>,
    id: ConnectionId,
    link: L,
    group: usize,
    /// Confirmations and terminations (class 1), before everything else: a command must not
    /// wait for an interrogation or a file.
    confirmations: VecDeque<Vec<u8>>,
    /// Data asked for (class 1), before events: an event is newer than the data already read.
    replies: VecDeque<Reply>,
    /// Cyclic and background data (class 2), after events: the points of one ASDU each, read
    /// when it is sent, so that no value goes out after a newer event.
    cyclic: VecDeque<Scan>,
    in_flight: VecDeque<InFlight>,
    deadline: Option<Instant>,
    closed: bool,
}

impl<L> Connection<L> {
    /// The oldest submitted ASDU of `class`, or of any.
    fn oldest(&self, class: Option<Class>) -> Option<usize> {
        self.in_flight.iter().position(|e| class.is_none_or(|k| k == e.class))
    }

    /// Puts an ASDU's content back at the head of the queue it came from.
    fn put_back(&mut self, group: &mut Group, entry: InFlight) {
        match entry.content {
            Content::Events(events) => {
                group.in_flight = group.in_flight.saturating_sub(events.len());
                for e in events.into_iter().rev() {
                    group.pending.push_front(e);
                }
            }
            Content::Confirmation => self.confirmations.push_front(entry.bytes),
            Content::Reply { bulk, terminates } => self.replies.push_front(Reply { bytes: entry.bytes, bulk, terminates }),
            Content::Scan(scan) => self.cyclic.push_front(scan),
        }
    }
}

/// An execute answered [`Decision::Pending`], waiting for its termination.
#[derive(Debug)]
struct PendingCommand {
    request: CommandRequest,
    /// The execute as received, mirrored as its termination.
    asdu: Asdu,
}

#[derive(Clone, Copy, Debug)]
struct Selection {
    connection: ConnectionId,
    type_id: TypeId,
    originator: u8,
    command: Command,
    test: bool,
    deadline: Instant,
}

/// The controlled station (outstation) of IEC 60870-5-101/104, without I/O.
///
/// It owns the [`PointSource`], answers interrogations from it, buffers spontaneous events per
/// redundancy group until the master acknowledges them, enforces select-before-operate, and
/// asks the application's [`CommandHandler`] only about requests it has checked. A request with
/// the test bit is answered as if it had been accepted and changes nothing. Connections
/// are links ([`StationLink`]) attached with [`attach`](Self::attach); feed each its octets
/// with [`handle_input`](Self::handle_input) and drain [`poll_output`](Self::poll_output).
///
/// Most applications use `Server` (features `std` and `cs104`), which does all of this over TCP.
///
#[cfg_attr(feature = "cs104", doc = "```")]
#[cfg_attr(not(feature = "cs104"), doc = "```ignore")]
/// use iec60870::cs104::Cs104Link;
/// use iec60870::prelude::*;
/// use iec60870::station::{ControlledStation, Database, Output, ServerConfig, GroupId};
///
/// let ca = CommonAddress(1);
/// let mut db = Database::new();
/// db.insert(ca, Ioa(100), false);
/// let clock = || Cp56Time2a::from_unix_millis(1_795_000_000_000).unwrap();
/// let mut station = ControlledStation::<Cs104Link>::new(db, ServerConfig::default(), clock);
/// let conn = station.attach(Cs104Link::controlled(), GroupId(0));
///
/// // STARTDT act from the master: the station confirms and sends its end of initialisation.
/// let now = Instant::ZERO;
/// station.handle_input(conn, &[0x68, 0x04, 0x07, 0x00, 0x00, 0x00], now, &mut |_: &_| Decision::Refuse);
/// let mut wire = Vec::new();
/// while let Some(output) = station.poll_output() {
///     if let Output::Transmit { bytes, .. } = output {
///         wire.extend(bytes);
///     }
/// }
/// assert_eq!(&wire[..6], [0x68, 0x04, 0x0B, 0x00, 0x00, 0x00]); // STARTDT con
/// assert_eq!(wire[12], 70); // then M_EI_NA_1
///
/// station.update(ca, Ioa(100), true)?; // a spontaneous event, time-tagged from the clock
/// # Ok::<(), iec60870::station::UpdateError>(())
/// ```
pub struct ControlledStation<L> {
    database: Box<dyn PointSource>,
    #[cfg(feature = "file-transfer")]
    pub(crate) file_store: Option<Box<dyn super::FileStore + Send>>,
    config: ServerConfig,
    clock: Box<dyn Clock + Send>,
    offset_ms: i64,
    /// Whether the synchronised time and the clock disagree on summer time.
    summer_time_differs: bool,
    groups: Vec<Group>,
    connections: Vec<Connection<L>>,
    next_id: u32,
    selections: BTreeMap<(CommonAddress, Ioa), Selection>,
    next_operation: u64,
    pending_commands: BTreeMap<OperationId, PendingCommand>,
    abandoned: VecDeque<OperationId>,
    out: VecDeque<Output>,
    deadline_dirty: bool,
    flush_soon: bool,
    now: Instant,
    clock_started: bool,
    next_cyclic: Option<Instant>,
    next_background: Option<Instant>,
    dropped_asdus: u64,
}

impl<L> fmt::Debug for ControlledStation<L> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ControlledStation")
            .field("connections", &self.connections.iter().map(|c| c.id).collect::<Vec<_>>())
            .field("pending", &self.groups.iter().map(|g| g.pending.len()).collect::<Vec<_>>())
            .finish_non_exhaustive()
    }
}

impl<L: StationLink> ControlledStation<L> {
    /// A station serving `database`, with time tags from `clock`.
    pub fn new(database: impl PointSource + 'static, config: ServerConfig, clock: impl Clock + Send + 'static) -> Self {
        let mut station = ControlledStation {
            database: Box::new(database),
            #[cfg(feature = "file-transfer")]
            file_store: None,
            config,
            clock: Box::new(clock),
            offset_ms: 0,
            summer_time_differs: false,
            groups: Vec::new(),
            connections: Vec::new(),
            next_id: 1,
            selections: BTreeMap::new(),
            next_operation: 1,
            pending_commands: BTreeMap::new(),
            abandoned: VecDeque::new(),
            out: VecDeque::new(),
            deadline_dirty: false,
            flush_soon: false,
            now: Instant::ZERO,
            clock_started: false,
            next_cyclic: None,
            next_background: None,
            dropped_asdus: 0,
        };
        station.add_group();
        station
    }

    /// Serve directory requests from this catalog.
    #[cfg(feature = "file-transfer")]
    pub fn set_file_store(&mut self, store: impl super::FileStore + Send + 'static) {
        self.file_store = Some(Box::new(store));
    }

    /// The point database.
    pub fn database(&self) -> &dyn PointSource {
        self.database.as_ref()
    }

    /// The configuration.
    pub fn config(&self) -> &ServerConfig {
        &self.config
    }

    /// The station's time: the clock, corrected by the last accepted clock synchronisation.
    pub fn time(&self) -> Cp56Time2a {
        let now = self.clock.now();
        if now.is_invalid() {
            return now;
        }
        let now = now.with_summer_time(now.is_summer_time() != self.summer_time_differs);
        if self.offset_ms == 0 {
            return now;
        }
        now.to_unix_millis()
            .and_then(|ms| ms.checked_add_signed(self.offset_ms))
            .and_then(Cp56Time2a::from_unix_millis)
            .map_or_else(|| now.with_invalid(true), |t| t.with_substituted(now.is_substituted()).with_summer_time(now.is_summer_time()))
    }

    /// Sets a point to `value`, time-tagged now; a spontaneous point also produces an event
    /// for every redundancy group.
    pub fn update(&mut self, common_address: CommonAddress, ioa: Ioa, value: impl Into<Value>) -> Result<(), UpdateError> {
        let time = self.time();
        self.update_at(common_address, ioa, value, time)
    }

    /// Sets a point to `value` with an explicit time tag (an event time-stamped at its source).
    pub fn update_at(&mut self, common_address: CommonAddress, ioa: Ioa, value: impl Into<Value>, time: Cp56Time2a) -> Result<(), UpdateError> {
        self.set(common_address, ioa, value.into(), time, Cause::SPONTANEOUS)
    }

    /// The point a command changed: single and double points and step positions report it as
    /// return information (COT 11), the types the cause is defined for.
    fn apply_feedback(&mut self, ca: CommonAddress, (ioa, value): (Ioa, Value)) -> Result<(), UpdateError> {
        let returns = matches!(value.kind(), ValueKind::Single | ValueKind::Double | ValueKind::Step);
        let time = self.time();
        self.set(ca, ioa, value, time, if returns { Cause::RETURN_REMOTE } else { Cause::SPONTANEOUS })
    }

    fn set(&mut self, common_address: CommonAddress, ioa: Ioa, value: Value, time: Cp56Time2a, cause: Cause) -> Result<(), UpdateError> {
        let point = self.database.point_mut(common_address, ioa).ok_or(UpdateError::UnknownPoint { common_address, ioa })?;
        if point.value.kind() != value.kind() {
            return Err(UpdateError::KindMismatch { expected: point.value.kind(), found: value.kind() });
        }
        point.value = value;
        point.time = Some(time);
        if point.spontaneous {
            let format = value::event_format(value.kind(), point.format);
            let event = Buffered { ca: common_address, cause, item: Item::Point { ioa, value, time, format } };
            for g in 0..self.groups.len() {
                self.push_event(g, event);
            }
            self.flush_soon = true;
            self.deadline_dirty = true;
        }
        self.report_losses();
        Ok(())
    }

    /// Adds a redundancy group with its own event buffer and returns it.
    pub fn add_group(&mut self) -> GroupId {
        let mut group = Group { pending: VecDeque::new(), in_flight: 0, lost: 0, started: None };
        if let Some(coi) = self.config.end_of_initialization {
            for ca in self.database.addresses() {
                group.pending.push_back(Buffered { ca, cause: Cause::INITIALIZED, item: Item::EndOfInit(coi) });
            }
        }
        self.groups.push(group);
        GroupId(u8::try_from(self.groups.len() - 1).unwrap_or(u8::MAX))
    }

    /// Attaches a new connection's link to `group` (an unknown group means group 0).
    pub fn attach(&mut self, link: L, group: GroupId) -> ConnectionId {
        let id = ConnectionId(self.next_id);
        self.next_id = self.next_id.wrapping_add(1);
        let group = if usize::from(group.0) < self.groups.len() { usize::from(group.0) } else { 0 };
        self.connections.push(Connection {
            #[cfg(feature = "file-transfer")]
            transfer: None,
            #[cfg(feature = "file-transfer")]
            file: None,
            id,
            link,
            group,
            confirmations: VecDeque::new(),
            replies: VecDeque::new(),
            cyclic: VecDeque::new(),
            in_flight: VecDeque::new(),
            deadline: None,
            closed: false,
        });
        self.deadline_dirty = true;
        id
    }

    /// The link of a connection.
    pub fn link(&self, connection: ConnectionId) -> Option<&L> {
        self.connections.iter().find(|c| c.id == connection).map(|c| &c.link)
    }

    /// The open connections.
    pub fn connections(&self) -> impl Iterator<Item = ConnectionId> + '_ {
        self.connections.iter().filter(|c| !c.closed).map(|c| c.id)
    }

    /// The started connection of `group`.
    pub fn started(&self, group: GroupId) -> Option<ConnectionId> {
        self.groups.get(usize::from(group.0)).and_then(|g| g.started)
    }

    /// The events of `group` not yet acknowledged (unsent and in flight).
    pub fn pending_events(&self, group: GroupId) -> usize {
        self.groups.get(usize::from(group.0)).map_or(0, |g| g.pending.len() + g.in_flight)
    }

    /// The [pending](Decision::Pending) executes not yet terminated, oldest first.
    pub fn pending_commands(&self) -> impl Iterator<Item = &CommandRequest> + '_ {
        self.pending_commands.values().map(|p| &p.request)
    }

    /// Terminates an execute the handler answered [`Decision::Pending`]: positively when
    /// `success`, else negatively.
    ///
    /// On success the handler's [`feedback`](CommandHandler::feedback) is asked first, as for
    /// an accepted execute. The termination goes out on the connection the execute came from,
    /// with the next [`handle_timeout`](Self::handle_timeout) (the station asks for one with
    /// [`Output::Deadline`]). An operation terminates once: a second termination, or one after
    /// its connection closed, fails and sends nothing.
    ///
    #[cfg_attr(feature = "cs104", doc = "```")]
    #[cfg_attr(not(feature = "cs104"), doc = "```ignore")]
    /// use iec60870::cs104::Cs104Link;
    /// use iec60870::prelude::*;
    /// use iec60870::station::{ControlledStation, OperationId, ServerConfig, TerminateError};
    ///
    /// let clock = || Cp56Time2a::from_unix_millis(1_795_000_000_000).unwrap();
    /// let mut station = ControlledStation::<Cs104Link>::new(Database::new(), ServerConfig::default(), clock);
    /// let unknown = station.terminate(OperationId(1), true, &mut |_: &_| Decision::Refuse);
    /// assert_eq!(unknown, Err(TerminateError::NotPending(OperationId(1))));
    /// ```
    pub fn terminate(&mut self, operation: OperationId, success: bool, handler: &mut dyn CommandHandler) -> Result<(), TerminateError> {
        let Some(pending) = self.pending_commands.remove(&operation) else {
            return Err(if self.abandoned.contains(&operation) { TerminateError::Abandoned(operation) } else { TerminateError::NotPending(operation) });
        };
        let Some(i) = self.index(pending.request.connection) else {
            // Unreachable: a closing connection abandons its operations.
            self.abandon(pending.request);
            return Err(TerminateError::Abandoned(operation));
        };
        let request = pending.request;
        let feedback = if success { handler.feedback(&request, self.database.as_ref()) } else { None };
        let result = feedback.map_or(Ok(()), |update| self.apply_feedback(request.common_address, update).map_err(TerminateError::Feedback));
        self.mirror(i, &pending.asdu, Cause::ACTIVATION_TERMINATION, !success || result.is_err());
        self.flush_soon = true;
        self.deadline_dirty = true;
        result
    }

    fn abandon(&mut self, request: CommandRequest) {
        if self.abandoned.len() >= ABANDONED_MEMORY {
            self.abandoned.pop_front();
        }
        self.abandoned.push_back(request.operation);
        self.out.push_back(Output::Event(ServerEvent::CommandAbandoned { request }));
    }

    /// ASDUs dropped: received ones that did not decode, and replies the link cannot carry.
    pub fn dropped_asdus(&self) -> u64 {
        self.dropped_asdus
    }

    /// Octets received on `connection`; requests are checked and handed to `handler`.
    pub fn handle_input(&mut self, connection: ConnectionId, bytes: &[u8], now: Instant, handler: &mut dyn CommandHandler) {
        self.touch(now);
        if let Some(i) = self.index(connection) {
            if let Some(c) = self.connections.get_mut(i) {
                c.link.handle_input(bytes, now);
            }
            self.pump(i, handler);
        }
        self.finish();
    }

    /// Acts on every timer expired at `now`, and sends what updates queued.
    pub fn handle_timeout(&mut self, now: Instant) {
        self.touch(now);
        self.selections.retain(|_, s| s.deadline > now);
        self.cyclic_and_background(now);
        for i in 0..self.connections.len() {
            #[cfg(feature = "file-transfer")]
            if self.connections.get(i).and_then(|c| c.transfer).is_some_and(|t| t.deadline <= now) {
                self.end_file(i, super::TransferOutcome::TimedOut);
            }
            if let Some(c) = self.connections.get_mut(i) {
                c.link.handle_timeout(now);
            }
            self.pump(i, &mut RefuseCommands);
        }
        self.flush_soon = false;
        self.finish();
    }

    /// The transport of `connection` is gone.
    pub fn handle_disconnect(&mut self, connection: ConnectionId, now: Instant) {
        self.touch(now);
        if let Some(i) = self.index(connection) {
            if let Some(c) = self.connections.get_mut(i) {
                c.link.handle_disconnect(now);
            }
            self.pump(i, &mut RefuseCommands);
        }
        self.finish();
    }

    /// Closes `connection`.
    pub fn close(&mut self, connection: ConnectionId) {
        if let Some(i) = self.index(connection) {
            if let Some(c) = self.connections.get_mut(i) {
                c.link.close();
            }
            self.pump(i, &mut RefuseCommands);
        }
        self.finish();
    }

    /// The next output, or `None` when there is nothing more for now.
    pub fn poll_output(&mut self) -> Option<Output> {
        if let Some(o) = self.out.pop_front() {
            return Some(o);
        }
        if self.deadline_dirty {
            self.deadline_dirty = false;
            return self.next_deadline().map(Output::Deadline);
        }
        None
    }

    fn touch(&mut self, now: Instant) {
        self.now = now;
        self.deadline_dirty = true;
        if !self.clock_started {
            self.clock_started = true;
            if self.database.addresses().into_iter().any(|ca| self.database.points(ca).any(|(_, p)| p.cyclic)) && !self.config.cyclic_period.is_zero() {
                self.next_cyclic = Some(now + self.config.cyclic_period);
            }
            if let Some(period) = self.config.background_period.filter(|p| !p.is_zero())
                && self.database.addresses().into_iter().any(|ca| self.database.points(ca).any(|(_, p)| p.background))
            {
                self.next_background = Some(now + period);
            }
        }
    }

    fn finish(&mut self) {
        self.connections.retain(|c| !c.closed);
        self.report_losses();
        self.deadline_dirty = true;
    }

    fn next_deadline(&self) -> Option<Instant> {
        if self.flush_soon {
            return Some(Instant::ZERO);
        }
        let links = self.connections.iter().filter(|c| !c.closed).filter_map(|c| c.deadline);
        let selections = self.selections.values().map(|s| s.deadline);
        #[cfg(feature = "file-transfer")]
        let links = links.chain(self.connections.iter().filter_map(|c| c.transfer.map(|t| t.deadline)));
        links.chain(selections).chain(self.next_cyclic).chain(self.next_background).min()
    }

    fn index(&self, connection: ConnectionId) -> Option<usize> {
        self.connections.iter().position(|c| c.id == connection && !c.closed)
    }

    fn report_losses(&mut self) {
        for (g, group) in self.groups.iter_mut().enumerate() {
            if group.lost > 0 {
                let count = core::mem::take(&mut group.lost);
                self.out.push_back(Output::Event(ServerEvent::EventsLost { group: GroupId(u8::try_from(g).unwrap_or(u8::MAX)), count }));
            }
        }
    }

    fn push_event(&mut self, g: usize, event: Buffered) {
        let capacity = self.config.event_capacity.max(1);
        // Of the events a silent link still queues, the oldest goes, not the new one.
        if let Some(Group { started: Some(id), .. }) = self.groups.get(g).filter(|grp| grp.pending.is_empty() && grp.in_flight >= capacity)
            && let Some(i) = self.index(*id)
        {
            self.recall(i, |content| matches!(content, Content::Events(_)));
        }
        let Some(group) = self.groups.get_mut(g) else { return };
        if group.pending.len() + group.in_flight >= capacity {
            group.lost += 1;
            if group.pending.pop_front().is_none() {
                return;
            }
        }
        group.pending.push_back(event);
    }

    /// Drains the link of connection `i`, acting on its events, and sends what can be sent,
    /// until nothing changes.
    fn pump(&mut self, i: usize, handler: &mut dyn CommandHandler) {
        loop {
            let mut progressed = false;
            while let Some(output) = self.connections.get_mut(i).and_then(|c| c.link.poll_output()) {
                let Some(c) = self.connections.get_mut(i) else { return };
                match output {
                    LinkOutput::Transmit(bytes) => self.out.push_back(Output::Transmit { connection: c.id, bytes }),
                    LinkOutput::Deadline(at) => c.deadline = Some(at),
                    LinkOutput::Event(event) => {
                        progressed = true;
                        self.on_link_event(i, event, handler);
                    }
                }
            }
            if self.connections.get(i).is_none_or(|c| c.closed) {
                return;
            }
            if self.flush(i) {
                progressed = true;
            }
            if !progressed {
                return;
            }
        }
    }

    fn on_link_event(&mut self, i: usize, event: LinkEvent, handler: &mut dyn CommandHandler) {
        let Some(c) = self.connections.get(i) else { return };
        let (id, g) = (c.id, c.group);
        match event {
            LinkEvent::Started => {
                if self.groups.get(g).is_some_and(|grp| grp.started == Some(id)) {
                    // The master reset a 101 link: what it selected before is void.
                    #[cfg(feature = "file-transfer")]
                    self.end_file(i, super::TransferOutcome::Disconnected);
                    self.selections.retain(|_, s| s.connection != id);
                }
                let previous = self.groups.get(g).and_then(|grp| grp.started).filter(|p| *p != id);
                if let Some(previous) = previous
                    && let Some(j) = self.index(previous)
                {
                    if let Some(old) = self.connections.get_mut(j) {
                        old.link.close();
                    }
                    self.pump(j, handler);
                    self.out.push_back(Output::Event(ServerEvent::SwitchedOver { group: GroupId(u8::try_from(g).unwrap_or(u8::MAX)), from: previous, to: id }));
                }
                if let Some(grp) = self.groups.get_mut(g) {
                    grp.started = Some(id);
                }
                self.out.push_back(Output::Event(ServerEvent::Started(id)));
            }
            LinkEvent::Stopped => {
                #[cfg(feature = "file-transfer")]
                self.end_file(i, super::TransferOutcome::Disconnected);
                self.take_back(i, None);
                if let Some(grp) = self.groups.get_mut(g)
                    && grp.started == Some(id)
                {
                    grp.started = None;
                }
                self.selections.retain(|_, s| s.connection != id);
                if let Some(c) = self.connections.get_mut(i) {
                    c.confirmations.clear();
                    c.replies.clear();
                    c.cyclic.clear();
                }
                self.out.push_back(Output::Event(ServerEvent::Stopped(id)));
            }
            LinkEvent::Asdu(bytes) => {
                // A balanced 101 master may ask before this station's own half is up; the
                // replies wait for it.
                let serves = self.groups.get(g).is_some_and(|grp| grp.started.is_none_or(|started| started == id));
                if serves {
                    self.on_asdu(i, &bytes, handler);
                }
            }
            LinkEvent::Acknowledged { class, count } => self.acknowledge(i, class, count),
            LinkEvent::Unconfirmed { class } => self.unconfirmed(i, class),
            LinkEvent::Closed(reason) => {
                #[cfg(feature = "file-transfer")]
                self.end_file(i, super::TransferOutcome::Disconnected);
                self.take_back(i, None);
                if let Some(grp) = self.groups.get_mut(g)
                    && grp.started == Some(id)
                {
                    grp.started = None;
                }
                self.selections.retain(|_, s| s.connection != id);
                let abandoned: Vec<OperationId> = self.pending_commands.iter().filter(|(_, p)| p.request.connection == id).map(|(op, _)| *op).collect();
                for op in abandoned {
                    if let Some(p) = self.pending_commands.remove(&op) {
                        self.abandon(p.request);
                    }
                }
                if let Some(c) = self.connections.get_mut(i) {
                    c.closed = true;
                    c.confirmations.clear();
                    c.replies.clear();
                    c.cyclic.clear();
                }
                self.out.push_back(Output::Event(ServerEvent::Disconnected { connection: id, reason }));
            }
        }
    }

    fn acknowledge(&mut self, i: usize, class: Option<Class>, count: u16) {
        let Some(c) = self.connections.get_mut(i) else { return };
        let mut released = 0usize;
        for _ in 0..count {
            let Some(entry) = c.oldest(class).and_then(|p| c.in_flight.remove(p)) else { break };
            if let Content::Events(events) = entry.content {
                released += events.len();
            }
        }
        if let Some(grp) = self.groups.get_mut(c.group) {
            grp.in_flight = grp.in_flight.saturating_sub(released);
        }
    }

    /// The link gave up on its oldest ASDU of `class`. It and everything the link has not begun
    /// to transmit go back to the queues they came from, so the order stays.
    fn unconfirmed(&mut self, i: usize, class: Option<Class>) {
        if let Some(lost) = self.connections.get(i).and_then(|c| c.oldest(class)) {
            self.take_back(i, Some(lost));
        }
    }

    /// Puts what connection `i` submitted back at the head of its queues: everything if the
    /// link is down, or `lost` and what the link has not begun to transmit.
    fn take_back(&mut self, i: usize, lost: Option<usize>) {
        let Some(c) = self.connections.get_mut(i) else { return };
        let Some(grp) = self.groups.get_mut(c.group) else { return };
        let submitted = core::mem::take(&mut c.in_flight);
        for (n, entry) in submitted.into_iter().enumerate().rev() {
            let withdrawn = Some(n) != lost && c.link.withdraw(&entry.bytes);
            if lost.is_some_and(|l| l != n) && !withdrawn {
                c.in_flight.push_front(entry);
                continue;
            }
            c.put_back(grp, entry);
        }
    }

    /// Submits confirmations, then replies, then events (on the group's started connection),
    /// then file segments, then cyclic data. True if anything was submitted.
    fn flush(&mut self, i: usize) -> bool {
        let mut any = false;
        loop {
            let Some(c) = self.connections.get_mut(i) else { return any };
            if !c.link.is_started() {
                return any;
            }
            if c.link.can_send(Class::One) {
                if let Some(bytes) = c.confirmations.pop_front() {
                    self.submit(i, InFlight { class: Class::One, bytes, content: Content::Confirmation });
                } else if let Some(Reply { bytes, bulk, terminates }) = c.replies.pop_front() {
                    self.submit(i, InFlight { class: Class::One, bytes, content: Content::Reply { bulk, terminates } });
                } else if self.sends_events(i) {
                    self.send_events(i);
                } else if !self.next_file_segment(i) {
                    return self.send_scan(i) || any;
                }
                any = true;
            } else {
                let c = &*c;
                let waiting = !c.confirmations.is_empty() || !c.replies.is_empty() || self.sends_events(i);
                return !waiting && self.send_scan(i) || any;
            }
        }
    }

    /// Whether connection `i` has buffered events to send.
    fn sends_events(&self, i: usize) -> bool {
        self.connections.get(i).is_some_and(|c| self.groups.get(c.group).is_some_and(|grp| grp.started == Some(c.id) && !grp.pending.is_empty()))
    }

    #[cfg(feature = "file-transfer")]
    fn next_file_segment(&mut self, i: usize) -> bool {
        self.queue_file_segment(i)
    }

    #[cfg(not(feature = "file-transfer"))]
    #[allow(clippy::unused_self)]
    fn next_file_segment(&mut self, _: usize) -> bool {
        false
    }

    /// Submits the cyclic and background data the link takes; true if there was any.
    fn send_scan(&mut self, i: usize) -> bool {
        let mut any = false;
        while let Some(c) = self.connections.get_mut(i)
            && c.link.can_send(Class::Two)
            && let Some(scan) = c.cyclic.pop_front()
        {
            let points: Vec<_> = scan.points.iter().filter_map(|ioa| Some((*ioa, self.database.point(scan.ca, *ioa)?.value))).collect();
            for bytes in self.encode_points(&self.profile_of(i), scan.ca, Cot::new(scan.cause), &points) {
                self.submit(i, InFlight { class: Class::Two, bytes, content: Content::Scan(scan.clone()) });
            }
            any = true;
        }
        any
    }

    /// Takes back the scans the link has not begun to transmit: the event about to be submitted
    /// may be newer than they are, and is asked for first.
    fn recall_scans(&mut self, i: usize) {
        self.recall(i, |content| matches!(content, Content::Scan(_)));
    }

    /// Takes back what of the chosen content the link has not begun to transmit.
    fn recall(&mut self, i: usize, chosen: fn(&Content) -> bool) {
        let Some(c) = self.connections.get_mut(i) else { return };
        let Some(grp) = self.groups.get_mut(c.group) else { return };
        let submitted = core::mem::take(&mut c.in_flight);
        for entry in submitted.into_iter().rev() {
            if chosen(&entry.content) && c.link.withdraw(&entry.bytes) {
                c.put_back(grp, entry);
            } else {
                c.in_flight.push_front(entry);
            }
        }
    }

    /// Hands `entry` to the link. What the link can never carry is dropped and counted, so it
    /// does not block what follows.
    fn submit(&mut self, i: usize, entry: InFlight) {
        let Some(c) = self.connections.get_mut(i) else { return };
        let Some(grp) = self.groups.get_mut(c.group) else { return };
        let events = if let Content::Events(events) = &entry.content { events.len() } else { 0 };
        match c.link.submit(&entry.bytes, entry.class, self.now) {
            Ok(()) => {
                grp.in_flight += events;
                c.in_flight.push_back(entry);
            }
            Err(_) if events > 0 => grp.lost += events,
            Err(_) => self.dropped_asdus = self.dropped_asdus.saturating_add(1),
        }
    }

    /// The profile, with ASDUs no longer than the link of connection `i` carries.
    fn profile_of(&self, i: usize) -> Profile {
        let profile = self.config.profile;
        let link = self.connections.get(i).map_or(usize::from(u8::MAX), |c| c.link.max_asdu_len());
        profile.with_max_asdu_len(profile.max_asdu_len.min(u8::try_from(link).unwrap_or(u8::MAX)))
    }

    /// Packs the head of the group's buffer into one ASDU and submits it.
    fn send_events(&mut self, i: usize) {
        self.recall_scans(i);
        let profile = self.profile_of(i);
        let Some(c) = self.connections.get_mut(i) else { return };
        let Some(grp) = self.groups.get_mut(c.group) else { return };
        let Some(first) = grp.pending.front().copied() else { return };
        let (asdu, n) = match (first.item, first.key()) {
            (Item::EndOfInit(coi), _) => (Asdu::new(first.ca, first.cause, InformationObject::new(Ioa(0), coi)), 1),
            (Item::Point { value, format, .. }, Some(key)) => {
                let run: Vec<(Ioa, Value, Cp56Time2a)> = grp
                    .pending
                    .iter()
                    .take(max_objects(&profile, value.kind(), format))
                    .take_while(|e| e.key() == Some(key))
                    .filter_map(|e| match e.item {
                        Item::Point { ioa, value, time, .. } => Some((ioa, value, time)),
                        Item::EndOfInit(_) => None,
                    })
                    .collect();
                let n = run.len().max(1);
                let Some(objects) = value::pack(value.kind(), format, &run) else {
                    // A kind with no type in this format cannot be sent: drop it.
                    grp.pending.pop_front();
                    grp.lost += 1;
                    return;
                };
                (Asdu::new(first.ca, first.cause, objects), n)
            }
            (Item::Point { .. }, None) => return,
        };
        let Ok(bytes) = asdu.to_vec(&profile) else {
            grp.pending.pop_front();
            grp.lost += 1;
            return;
        };
        let events: Vec<Buffered> = grp.pending.drain(..n.min(grp.pending.len())).collect();
        self.submit(i, InFlight { class: Class::One, bytes, content: Content::Events(events) });
    }

    fn cyclic_and_background(&mut self, now: Instant) {
        if self.next_cyclic.is_some_and(|at| now >= at) {
            self.next_cyclic = Some(now + self.config.cyclic_period);
            self.queue_scan(Cause::PERIODIC, |p| p.cyclic);
        }
        if let Some(period) = self.config.background_period
            && self.next_background.is_some_and(|at| now >= at)
        {
            self.next_background = Some(now + period);
            self.queue_scan(Cause::BACKGROUND_SCAN, |p| p.background);
        }
    }

    fn queue_scan(&mut self, cause: Cause, select: fn(&super::database::PointEntry) -> bool) {
        let mut scans = Vec::new();
        // One encoding serves every connection, so the shortest link decides.
        let Some(profile) = (0..self.connections.len()).map(|i| self.profile_of(i)).min_by_key(|p| p.max_asdu_len) else { return };
        for ca in self.database.addresses() {
            let points: Vec<(Ioa, Value)> = self.database.points(ca).filter(|(_, p)| select(p)).map(|(ioa, p)| (ioa, p.value)).collect();
            for run in value_runs(&profile, &points) {
                scans.push(Scan { cause, ca, points: run.iter().map(|(ioa, _)| *ioa).collect() });
            }
        }
        // A line too slow for the period skips scans instead of queuing them.
        for c in self.connections.iter_mut().filter(|c| c.link.is_started() && c.cyclic.iter().all(|queued| queued.cause != cause)) {
            c.cyclic.extend(scans.iter().cloned());
        }
    }

    /// Encodes `points` (values without time tags) into as few ASDUs as fit, one type each.
    fn encode_points(&self, profile: &Profile, ca: CommonAddress, cot: Cot, points: &[(Ioa, Value)]) -> Vec<Vec<u8>> {
        let time = self.time();
        let mut asdus = Vec::new();
        for run in value_runs(profile, points) {
            let Some((_, first)) = run.first() else { continue };
            let kind = first.kind();
            let format = scan_format(kind);
            let items: Vec<(Ioa, Value, Cp56Time2a)> = run.iter().map(|(ioa, v)| (*ioa, *v, time)).collect();
            if let Some(objects) = value::pack(kind, format, &items)
                && let Ok(bytes) = Asdu::new(ca, cot, objects).to_vec(profile)
            {
                asdus.push(bytes);
            }
        }
        asdus
    }

    fn reply(&mut self, i: usize, asdu: &Asdu) {
        if let Ok(bytes) = asdu.to_vec(&self.config.profile)
            && let Some(c) = self.connections.get_mut(i)
        {
            c.replies.push_back(Reply { bytes, bulk: false, terminates: None });
        }
    }

    /// The data and the termination of the confirmed interrogation `asdu`.
    fn reply_interrogation(&mut self, i: usize, asdu: &Asdu, data: Vec<Vec<u8>>) {
        let mut termination = asdu.clone();
        termination.cot = Cot { cause: Cause::ACTIVATION_TERMINATION, negative: false, ..asdu.cot };
        self.reply_bytes(i, data);
        if let Ok(bytes) = termination.to_vec(&self.config.profile)
            && let Some(c) = self.connections.get_mut(i)
        {
            c.replies.push_back(Reply { bytes, bulk: true, terminates: Some((asdu.type_id(), asdu.common_address)) });
        }
    }

    /// Whether an interrogation of this type and common address is still being answered.
    fn interrogating(&self, i: usize, asdu: &Asdu) -> bool {
        let key = Some((asdu.type_id(), asdu.common_address));
        self.connections.get(i).is_some_and(|c| c.replies.iter().any(|r| r.terminates == key))
    }

    fn reply_bytes(&mut self, i: usize, replies: Vec<Vec<u8>>) {
        if let Some(c) = self.connections.get_mut(i) {
            c.replies.extend(replies.into_iter().map(|bytes| Reply { bytes, bulk: true, terminates: None }));
        }
    }

    /// Answers `asdu` mirrored with `cause` and P/N.
    fn mirror(&mut self, i: usize, asdu: &Asdu, cause: Cause, negative: bool) {
        let mut m = asdu.clone();
        m.cot = Cot { cause, negative, ..asdu.cot };
        if let Ok(bytes) = m.to_vec(&self.config.profile)
            && let Some(c) = self.connections.get_mut(i)
        {
            c.confirmations.push_back(bytes);
        }
    }

    fn on_asdu(&mut self, i: usize, bytes: &[u8], handler: &mut dyn CommandHandler) {
        if let Some(c) = self.connections.get_mut(i)
            && c.confirmations.len() + c.replies.len() >= MAX_REPLIES
            && c.confirmations.len() + c.replies.iter().filter(|r| !r.bulk).count() >= MAX_REPLIES
        {
            return c.link.close();
        }
        let Ok(asdu) = Asdu::decode(bytes, &self.config.profile) else {
            self.dropped_asdus = self.dropped_asdus.saturating_add(1);
            return;
        };
        let ca = asdu.common_address;
        let broadcast = ca.0 == self.config.profile.ca.max();
        let known_ca = self.database.has_common_address(ca);
        let type_id = asdu.type_id();
        #[cfg(feature = "file-transfer")]
        if self.file_store.is_some() && asdu.cot.cause == Cause::FILE_TRANSFER && matches!(asdu.objects, Objects::CallSelect(_) | Objects::FileAck(_)) {
            return self.file_call(i, &asdu);
        }
        #[cfg(feature = "file-transfer")]
        if let (Some(store), Objects::CallSelect(objects)) = (&self.file_store, &asdu.objects)
            && asdu.cot.cause == Cause::REQUEST
        {
            let canonical = matches!(objects.as_slice(), [entry] if entry.ioa == Ioa(0) && entry.element == super::file_store::DIRECTORY_CALL);
            if !canonical || asdu.cot.negative || broadcast {
                return self.mirror(i, &asdu, Cause::UNKNOWN_CAUSE, true);
            }
            let profile = self.profile_of(i);
            let per_frame = usize::from(profile.max_asdu_len).saturating_sub(profile.header_len()) / (profile.ioa.octets() + 13);
            if per_frame == 0 || !profile.permits(TypeId::F_DR_TA_1) {
                return self.mirror(i, &asdu, Cause::REQUEST, true);
            }
            let limit = super::file_store::DIRECTORY_LIMIT;
            // Stop queuing bulk replies when the link already has a full listing to drain.
            if self.connections.get(i).is_some_and(|c| c.replies.len() >= limit.div_ceil(per_frame)) {
                return self.mirror(i, &asdu, Cause::REQUEST, true);
            }
            let files = store.directory_with_limit(ca, limit + 1);
            if files.is_empty() {
                return self.mirror(i, &asdu, if known_ca { Cause::UNKNOWN_IOA } else { Cause::UNKNOWN_COMMON_ADDRESS }, true);
            }
            if files.len() > limit || files.iter().any(|f| f.length > 0xff_ffff || f.ioa.0 > profile.ioa.max()) {
                return self.mirror(i, &asdu, Cause::REQUEST, true);
            }
            let mut remaining = files.len();
            let mut listing = Vec::new();
            for chunk in files.chunks(per_frame) {
                let entries: Vec<_> = chunk
                    .iter()
                    .map(|f| {
                        remaining -= 1;
                        let status = (f.status.0 & !super::FileStatus::LAST_FILE) | if remaining == 0 { super::FileStatus::LAST_FILE } else { 0 };
                        InformationObject::new(f.ioa, crate::types::DirectoryEntry { name: f.name.0, length: f.length, status }).at(f.created)
                    })
                    .collect();
                listing.extend(Asdu::new(ca, asdu.cot, entries).to_vec(&profile));
            }
            return self.reply_bytes(i, listing);
        }
        let handled = matches!(type_id.0, 45..=51 | 58..=64 | 100..=107 | 110..=113) && !matches!(asdu.objects, Objects::Raw(_));
        if !handled {
            return self.mirror(i, &asdu, Cause::UNKNOWN_TYPE_ID, true);
        }
        let may_broadcast = matches!(type_id, TypeId::C_IC_NA_1 | TypeId::C_CI_NA_1 | TypeId::C_CS_NA_1 | TypeId::C_RP_NA_1);
        let is_command = matches!(type_id.0, 45..=51 | 58..=64) && asdu.len() == 1;
        if asdu.cot.negative && !is_command {
            return self.mirror(i, &asdu, Cause::UNKNOWN_CAUSE, true);
        }
        if !(known_ca || broadcast && may_broadcast || is_command) {
            return self.mirror(i, &asdu, Cause::UNKNOWN_COMMON_ADDRESS, true);
        }
        if asdu.len() != 1 {
            // Commands and system commands carry exactly one object.
            let cause = if asdu.cot.cause == Cause::DEACTIVATION { Cause::DEACTIVATION_CON } else { Cause::ACTIVATION_CON };
            return self.mirror(i, &asdu, cause, true);
        }
        let Some(c) = self.connections.get(i) else { return };
        let connection = c.id;
        match &asdu.objects {
            Objects::Interrogation(o) => self.on_interrogation(i, &asdu, o.first().map(|o| (o.ioa, o.element))),
            Objects::CounterInterrogation(o) => self.on_counter_interrogation(i, &asdu, o.first().map(|o| (o.ioa, o.element)), handler),
            Objects::Read(o) => self.on_read(i, &asdu, o.first().map(|o| o.ioa), broadcast),
            Objects::ClockSync(o) => self.on_clock_sync(i, connection, &asdu, o.first().map(|o| (o.ioa, o.time)), handler),
            Objects::TestCommand(o) => self.on_system(i, &asdu, o.first().map(|o| o.ioa), broadcast, &[Cause::ACTIVATION]),
            Objects::TestCommandCp56(o) => self.on_system(i, &asdu, o.first().map(|o| o.ioa), broadcast, &[Cause::ACTIVATION]),
            Objects::DelayAcquisition(o) => self.on_system(i, &asdu, o.first().map(|o| o.ioa), broadcast, &[Cause::ACTIVATION, Cause::SPONTANEOUS]),
            Objects::ResetProcess(o) => self.on_reset(i, &asdu, o.first().map(|o| (o.ioa, o.element)), handler),
            Objects::ParameterNormalized(o) => self.on_parameter(i, connection, &asdu, o.first().map(|o| (o.ioa, Parameter::Normalized(o.element))), handler),
            Objects::ParameterScaled(o) => self.on_parameter(i, connection, &asdu, o.first().map(|o| (o.ioa, Parameter::Scaled(o.element))), handler),
            Objects::ParameterFloat(o) => self.on_parameter(i, connection, &asdu, o.first().map(|o| (o.ioa, Parameter::Float(o.element))), handler),
            Objects::ParameterActivation(o) => self.on_parameter(i, connection, &asdu, o.first().map(|o| (o.ioa, Parameter::Activation(o.element))), handler),
            objects => match command_of(objects) {
                Some((ioa, command, time)) => self.on_command(i, connection, &asdu, ioa, command, time, handler),
                None => self.mirror(i, &asdu, Cause::UNKNOWN_TYPE_ID, true),
            },
        }
    }

    fn on_interrogation(&mut self, i: usize, asdu: &Asdu, object: Option<(Ioa, Interrogation)>) {
        let Some((ioa, qoi)) = object else { return };
        match asdu.cot.cause {
            Cause::ACTIVATION => {}
            Cause::DEACTIVATION => return self.mirror(i, asdu, Cause::DEACTIVATION_CON, true),
            _ => return self.mirror(i, asdu, Cause::UNKNOWN_CAUSE, true),
        }
        if ioa != Ioa(0) {
            return self.mirror(i, asdu, Cause::UNKNOWN_IOA, true);
        }
        let group = qoi.group_number();
        if qoi != Interrogation::STATION && group.is_none() {
            return self.mirror(i, asdu, Cause::ACTIVATION_CON, true);
        }
        for ca in self.targets(asdu.common_address) {
            let mut confirmation = asdu.clone();
            confirmation.common_address = ca;
            if self.interrogating(i, &confirmation) {
                self.mirror(i, &confirmation, Cause::ACTIVATION_CON, true);
                continue;
            }
            self.mirror(i, &confirmation, Cause::ACTIVATION_CON, false);
            let cause = group.and_then(Cause::interrogated_by_group).unwrap_or(Cause::INTERROGATED_BY_STATION);
            let points: Vec<(Ioa, Value)> = self
                .database
                .points(ca)
                .filter(|(_, p)| match group {
                    None => p.interrogation,
                    Some(g) => p.group == Some(g),
                })
                .filter(|(_, p)| value::has_untimed_type(p.value.kind()))
                .map(|(ioa, p)| (ioa, p.value))
                .collect();
            let replies = self.encode_points(&self.profile_of(i), ca, Cot { cause, negative: false, ..asdu.cot }, &points);
            self.reply_interrogation(i, &confirmation, replies);
        }
    }

    fn on_counter_interrogation(&mut self, i: usize, asdu: &Asdu, object: Option<(Ioa, CounterInterrogation)>, handler: &mut dyn CommandHandler) {
        let Some((ioa, qcc)) = object else { return };
        match asdu.cot.cause {
            Cause::ACTIVATION => {}
            Cause::DEACTIVATION => return self.mirror(i, asdu, Cause::DEACTIVATION_CON, true),
            _ => return self.mirror(i, asdu, Cause::UNKNOWN_CAUSE, true),
        }
        if ioa != Ioa(0) {
            return self.mirror(i, asdu, Cause::UNKNOWN_IOA, true);
        }
        let request = qcc.request();
        if !(1..=5).contains(&request) {
            return self.mirror(i, asdu, Cause::ACTIVATION_CON, true);
        }
        let group = (request != 5).then_some(request);
        for ca in self.targets(asdu.common_address) {
            let mut confirmation = asdu.clone();
            confirmation.common_address = ca;
            let test = asdu.cot.test;
            if self.interrogating(i, &confirmation) || !test && handler.counter_interrogation(ca, qcc) != Decision::Accept {
                self.mirror(i, &confirmation, Cause::ACTIVATION_CON, true);
                continue;
            }
            self.mirror(i, &confirmation, Cause::ACTIVATION_CON, false);
            let mut values = Vec::new();
            for (ioa, p) in self.database.points_mut(ca) {
                let Value::Counter(current) = p.value else { continue };
                if group.is_some_and(|g| p.counter_group != Some(g)) {
                    continue;
                }
                match qcc.freeze() {
                    CounterInterrogation::READ => values.push((ioa, Value::Counter(p.frozen.unwrap_or(current)))),
                    _ if test => {}
                    CounterInterrogation::FREEZE => p.frozen = Some(current),
                    CounterInterrogation::FREEZE_AND_RESET => {
                        p.frozen = Some(current);
                        p.value = Value::Counter(crate::types::BinaryCounterReading::new(0).with_sequence((current.sequence() + 1) & 0x1F));
                    }
                    _ => p.value = Value::Counter(crate::types::BinaryCounterReading::new(0).with_sequence(current.sequence())),
                }
            }
            let cause = group.and_then(Cause::requested_by_counter_group).unwrap_or(Cause::REQUESTED_BY_GENERAL_COUNTER);
            let replies = self.encode_points(&self.profile_of(i), ca, Cot { cause, negative: false, ..asdu.cot }, &values);
            self.reply_interrogation(i, &confirmation, replies);
        }
    }

    fn on_read(&mut self, i: usize, asdu: &Asdu, ioa: Option<Ioa>, broadcast: bool) {
        let Some(ioa) = ioa else { return };
        if asdu.cot.cause != Cause::REQUEST {
            return self.mirror(i, asdu, Cause::UNKNOWN_CAUSE, true);
        }
        if broadcast {
            return self.mirror(i, asdu, Cause::UNKNOWN_COMMON_ADDRESS, true);
        }
        let ca = asdu.common_address;
        let Some(point) = self.database.point(ca, ioa) else {
            return self.mirror(i, asdu, Cause::UNKNOWN_IOA, true);
        };
        let kind = point.value.kind();
        let format = if value::has_untimed_type(kind) { TimeFormat::None } else { TimeFormat::Cp56 };
        let time = point.time.unwrap_or_else(|| self.time());
        if let Some(objects) = value::pack(kind, format, &[(ioa, point.value, time)]) {
            let reply = Asdu::new(ca, Cot { negative: false, ..asdu.cot }, objects);
            self.reply(i, &reply);
        }
    }

    fn on_clock_sync(&mut self, i: usize, connection: ConnectionId, asdu: &Asdu, object: Option<(Ioa, Cp56Time2a)>, handler: &mut dyn CommandHandler) {
        let Some((ioa, time)) = object else { return };
        if asdu.cot.cause != Cause::ACTIVATION {
            return self.mirror(i, asdu, Cause::UNKNOWN_CAUSE, true);
        }
        if ioa != Ioa(0) {
            return self.mirror(i, asdu, Cause::UNKNOWN_IOA, true);
        }
        if asdu.cot.test {
            return self.mirror(i, asdu, Cause::ACTIVATION_CON, false);
        }
        let offset = time.clock_millis().and_then(|received| Some(received - self.clock.now().clock_millis()?));
        let accepted = if let Some(offset) = offset
            && handler.clock_sync(time) == Decision::Accept
        {
            self.offset_ms = offset;
            self.summer_time_differs = time.is_summer_time() != self.clock.now().is_summer_time();
            self.out.push_back(Output::Event(ServerEvent::ClockSynchronized { connection, time }));
            true
        } else {
            false
        };
        self.mirror(i, asdu, Cause::ACTIVATION_CON, !accepted);
    }

    fn on_system(&mut self, i: usize, asdu: &Asdu, ioa: Option<Ioa>, broadcast: bool, causes: &[Cause]) {
        let Some(ioa) = ioa else { return };
        if broadcast {
            return self.mirror(i, asdu, Cause::UNKNOWN_COMMON_ADDRESS, true);
        }
        if ioa != Ioa(0) {
            return self.mirror(i, asdu, Cause::UNKNOWN_IOA, true);
        }
        if !causes.contains(&asdu.cot.cause) {
            return self.mirror(i, asdu, Cause::UNKNOWN_CAUSE, true);
        }
        self.mirror(i, asdu, Cause::ACTIVATION_CON, false);
    }

    fn on_reset(&mut self, i: usize, asdu: &Asdu, object: Option<(Ioa, ResetProcess)>, handler: &mut dyn CommandHandler) {
        let Some((ioa, qrp)) = object else { return };
        if asdu.cot.cause != Cause::ACTIVATION {
            return self.mirror(i, asdu, Cause::UNKNOWN_CAUSE, true);
        }
        if ioa != Ioa(0) {
            return self.mirror(i, asdu, Cause::UNKNOWN_IOA, true);
        }
        let test = asdu.cot.test;
        let accepted = test || handler.reset_process(asdu.common_address, qrp) == Decision::Accept;
        if accepted && !test && qrp == ResetProcess::EVENT_BUFFER {
            // The requester's buffer only: the other groups belong to other masters.
            if let Some(grp) = self.connections.get(i).map(|c| c.group).and_then(|g| self.groups.get_mut(g)) {
                let before = grp.pending.len();
                grp.pending.retain(|e| matches!(e.item, Item::EndOfInit(_)));
                grp.lost += before - grp.pending.len();
            }
        }
        self.mirror(i, asdu, Cause::ACTIVATION_CON, !accepted);
    }

    fn on_parameter(&mut self, i: usize, connection: ConnectionId, asdu: &Asdu, object: Option<(Ioa, Parameter)>, handler: &mut dyn CommandHandler) {
        let Some((ioa, parameter)) = object else { return };
        let activation = matches!(parameter, Parameter::Activation(_));
        let cause = asdu.cot.cause;
        if !(cause == Cause::ACTIVATION || activation && cause == Cause::DEACTIVATION) {
            return self.mirror(i, asdu, Cause::UNKNOWN_CAUSE, true);
        }
        let confirm = if cause == Cause::DEACTIVATION { Cause::DEACTIVATION_CON } else { Cause::ACTIVATION_CON };
        let ca = asdu.common_address;
        let point_kind = self.database.point(ca, ioa).map(|p| p.value.kind());
        let known = match parameter {
            Parameter::Activation(qpa) => (qpa.0 == 1 && ioa == Ioa(0)) || point_kind.is_some(),
            _ => matches!(point_kind, Some(ValueKind::Normalized | ValueKind::Scaled | ValueKind::Float)),
        };
        if !known {
            return self.mirror(i, asdu, Cause::UNKNOWN_IOA, true);
        }
        let request = ParameterRequest { connection, common_address: ca, ioa, parameter };
        let accepted = asdu.cot.test || handler.parameter(&request) == Decision::Accept;
        self.mirror(i, asdu, confirm, !accepted);
    }

    #[allow(clippy::too_many_arguments)]
    fn on_command(
        &mut self,
        i: usize,
        connection: ConnectionId,
        asdu: &Asdu,
        ioa: Ioa,
        command: Command,
        time: Option<Cp56Time2a>,
        handler: &mut dyn CommandHandler,
    ) {
        let ca = asdu.common_address;
        let cause = asdu.cot.cause;
        let select = command.is_select();
        let originator = asdu.cot.originator;
        let test = asdu.cot.test;
        let type_id = asdu.type_id();
        let operation = OperationId(self.next_operation);
        self.next_operation = self.next_operation.saturating_add(1);
        let request = CommandRequest {
            connection,
            operation,
            common_address: ca,
            ioa,
            command: command.execute(),
            phase: if select { Phase::Select } else { Phase::Execute },
            originator,
            test,
            time,
        };
        if cause == Cause::ACTIVATION && time.is_some_and(|tag| self.is_stale(tag)) {
            return self.out.push_back(Output::Event(ServerEvent::StaleCommand { request }));
        }
        let decide = |station: &mut Self, reply, decision: Decision| {
            station.out.push_back(Output::Event(ServerEvent::CommandDecision { request, cancellation: cause == Cause::DEACTIVATION, decision }));
            station.mirror(i, asdu, reply, decision == Decision::Refuse);
        };
        let confirm = |station: &mut Self, reply, refused: bool| decide(station, reply, Decision::from(!refused));
        if !self.database.has_common_address(ca) {
            return confirm(self, Cause::UNKNOWN_COMMON_ADDRESS, true);
        }
        if asdu.cot.negative || cause != Cause::ACTIVATION && cause != Cause::DEACTIVATION {
            return confirm(self, Cause::UNKNOWN_CAUSE, true);
        }
        let Some((kind, mode)) = self.database.command_at(ca, ioa) else {
            return confirm(self, Cause::UNKNOWN_IOA, true);
        };
        if kind != command.kind() {
            return confirm(self, Cause::UNKNOWN_IOA, true);
        }
        let now = self.now;
        let selection = self.selections.get(&(ca, ioa)).copied().filter(|s| s.deadline > now);
        // Test and real commands do not see each other's selections.
        let live = selection.filter(|s| s.test == test);
        let matches =
            live.is_some_and(|s| s.connection == connection && s.type_id == type_id && s.originator == originator && s.command.same_as(&request.command));
        if cause == Cause::DEACTIVATION {
            if matches {
                self.selections.remove(&(ca, ioa));
                if !test {
                    handler.cancel(&request);
                }
            }
            return confirm(self, Cause::DEACTIVATION_CON, !matches);
        }
        if select {
            let owned_by_other = live.is_some_and(|s| s.connection != connection || s.originator != originator);
            let hides_a_real_one = test && selection.is_some_and(|s| !s.test);
            if mode == CommandMode::Direct || kind == CommandKind::Bitstring || owned_by_other || hides_a_real_one {
                return confirm(self, Cause::ACTIVATION_CON, true);
            }
            let accepted = test || handler.select(&request, self.database.as_ref()) == Decision::Accept;
            if accepted {
                let deadline = now + self.config.select_timeout;
                self.selections.insert((ca, ioa), Selection { connection, type_id, originator, command: request.command, test, deadline });
                self.deadline_dirty = true;
            } else {
                self.selections.remove(&(ca, ioa));
            }
            return confirm(self, Cause::ACTIVATION_CON, !accepted);
        }
        // Execute: a live selection is consumed whether or not it matches.
        if live.is_some() {
            self.selections.remove(&(ca, ioa));
        }
        let allowed = match mode {
            CommandMode::SelectBeforeOperate => matches,
            CommandMode::Direct => live.is_none(),
            CommandMode::DirectOrSelect => live.is_none() || matches,
        };
        if !allowed {
            return confirm(self, Cause::ACTIVATION_CON, true);
        }
        if test {
            confirm(self, Cause::ACTIVATION_CON, false);
            return self.mirror(i, asdu, Cause::ACTIVATION_TERMINATION, false);
        }
        self.on_execute(i, asdu, request, handler);
    }

    fn on_execute(&mut self, i: usize, asdu: &Asdu, request: CommandRequest, handler: &mut dyn CommandHandler) {
        let (ca, ioa, connection) = (request.common_address, request.ioa, request.connection);
        let decide = |station: &mut Self, decision: Decision| {
            station.out.push_back(Output::Event(ServerEvent::CommandDecision { request, cancellation: false, decision }));
            station.mirror(i, asdu, Cause::ACTIVATION_CON, decision == Decision::Refuse);
        };
        let under_way = self.pending_commands.values().any(|p| (p.request.common_address, p.request.ioa) == (ca, ioa));
        let pending = self.pending_commands.values().filter(|p| p.request.connection == connection).count();
        if under_way || pending >= MAX_PENDING_COMMANDS {
            return decide(self, Decision::Refuse);
        }
        match handler.execute(&request, self.database.as_ref()) {
            Decision::Accept => {
                // It has been operated, so it is confirmed; only its termination can still fail.
                decide(self, Decision::Accept);
                let feedback = handler.feedback(&request, self.database.as_ref());
                let result = feedback.map_or(Ok(()), |update| self.apply_feedback(ca, update));
                self.mirror(i, asdu, Cause::ACTIVATION_TERMINATION, result.is_err());
                if let Err(error) = result {
                    self.out.push_back(Output::Event(ServerEvent::FeedbackFailed { request, error }));
                }
            }
            Decision::Pending => {
                self.pending_commands.insert(request.operation, PendingCommand { request, asdu: asdu.clone() });
                decide(self, Decision::Pending);
            }
            Decision::Refuse => decide(self, Decision::Refuse),
        }
    }

    /// Whether a command's time tag lies outside the maximum age, or cannot be judged.
    fn is_stale(&self, tag: Cp56Time2a) -> bool {
        let Some(max) = self.config.max_command_age else { return false };
        let age = tag.clock_millis().and_then(|sent| Some(self.time().clock_millis()?.abs_diff(sent)));
        age.is_none_or(|age| u128::from(age) > max.as_millis())
    }

    /// The common addresses a request for `ca` addresses: all of them for the broadcast address.
    fn targets(&self, ca: CommonAddress) -> Vec<CommonAddress> {
        if ca.0 == self.config.profile.ca.max() { self.database.addresses() } else { alloc::vec![ca] }
    }
}

/// The format of a value that is not an event: without a time tag where the kind has such a type.
fn scan_format(kind: ValueKind) -> TimeFormat {
    if value::has_untimed_type(kind) { TimeFormat::None } else { TimeFormat::Cp56 }
}

/// Splits `points` into the runs that fit one ASDU of `profile` each.
fn value_runs<'a>(profile: &'a Profile, points: &'a [(Ioa, Value)]) -> impl Iterator<Item = &'a [(Ioa, Value)]> {
    let mut rest = points;
    core::iter::from_fn(move || {
        let kind = rest.first()?.1.kind();
        let max = max_objects(profile, kind, scan_format(kind));
        let n = rest.iter().take(max).take_while(|(_, v)| v.kind() == kind).count();
        let (run, tail) = rest.split_at(n);
        rest = tail;
        Some(run)
    })
}

/// The most objects of `kind` in `format` one ASDU of `profile` can carry.
fn max_objects(profile: &Profile, kind: ValueKind, format: TimeFormat) -> usize {
    let sample = match kind {
        ValueKind::Single => Value::from(false),
        ValueKind::Double => Value::from(crate::types::DoublePointValue::Off),
        ValueKind::Step => Value::from(crate::types::StepPosition::new(0)),
        ValueKind::Bitstring => Value::from(crate::types::Bitstring32::new(0)),
        ValueKind::Normalized => Value::from(crate::types::MeasuredNormalized::new(crate::types::Normalized(0))),
        ValueKind::Scaled => Value::from(0i16),
        ValueKind::Float => Value::from(0f32),
        ValueKind::Counter => Value::from(crate::types::BinaryCounterReading::new(0)),
        ValueKind::PackedSingle => Value::from(crate::types::PackedSinglePoints::new(0, 0)),
        ValueKind::NormalizedRaw => Value::from(crate::types::Normalized(0)),
        ValueKind::ProtectionEvent => Value::from(crate::types::ProtectionEvent::default()),
        ValueKind::StartEvents => Value::from(crate::types::PackedStartEvents::default()),
        ValueKind::OutputCircuits => Value::from(crate::types::PackedOutputCircuits::default()),
    };
    let t = Cp56Time2a::default();
    let Some(objects) = value::pack(kind, format, &[(Ioa(0), sample, t)]) else { return 1 };
    let one = Asdu::new(CommonAddress(0), Cot::SPONTANEOUS, objects).encoded_len(profile);
    let per_object = one.saturating_sub(profile.header_len()).max(1);
    (usize::from(profile.max_asdu_len).saturating_sub(profile.header_len()) / per_object).clamp(1, 127)
}

/// The single command of a command ASDU.
fn command_of(objects: &Objects) -> Option<(Ioa, Command, Option<Cp56Time2a>)> {
    macro_rules! one {
        ($v:expr, $time:expr) => {
            $v.first().map(|o| (o.ioa, Command::from(o.element), $time(o)))
        };
    }
    fn none<T>(_: &T) -> Option<Cp56Time2a> {
        None
    }
    match objects {
        Objects::SingleCommand(v) => one!(v, none),
        Objects::SingleCommandCp56(v) => one!(v, |o: &InformationObject<_, Cp56Time2a>| Some(o.time)),
        Objects::DoubleCommand(v) => one!(v, none),
        Objects::DoubleCommandCp56(v) => one!(v, |o: &InformationObject<_, Cp56Time2a>| Some(o.time)),
        Objects::StepCommand(v) => one!(v, none),
        Objects::StepCommandCp56(v) => one!(v, |o: &InformationObject<_, Cp56Time2a>| Some(o.time)),
        Objects::SetpointNormalized(v) => one!(v, none),
        Objects::SetpointNormalizedCp56(v) => one!(v, |o: &InformationObject<_, Cp56Time2a>| Some(o.time)),
        Objects::SetpointScaled(v) => one!(v, none),
        Objects::SetpointScaledCp56(v) => one!(v, |o: &InformationObject<_, Cp56Time2a>| Some(o.time)),
        Objects::SetpointFloat(v) => one!(v, none),
        Objects::SetpointFloatCp56(v) => one!(v, |o: &InformationObject<_, Cp56Time2a>| Some(o.time)),
        Objects::BitstringCommand(v) => one!(v, none),
        Objects::BitstringCommandCp56(v) => one!(v, |o: &InformationObject<_, Cp56Time2a>| Some(o.time)),
        _ => None,
    }
}
