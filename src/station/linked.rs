//! A controlled station with one link, for the drivers.

use super::{CommandHandler, ConnectionId, ControlledStation, GroupId, Output, PointSource, ServerConfig, ServerEvent, StationLink};
use crate::driver::{self, Protocol};
use crate::time::{Clock, Instant};

/// A [`ControlledStation`] with a single link and its command handler: an outstation on a serial
/// line, or a board that serves one connection at a time.
///
/// It is a [`Protocol`], so `BlockingDriver` and `TokioDriver` run it over any byte stream. For
/// many TCP connections use `Server` or `AsyncServer`.
///
#[cfg_attr(feature = "cs101", doc = "```")]
#[cfg_attr(not(feature = "cs101"), doc = "```ignore")]
/// use iec60870::cs101::{Config, Cs101Link, LinkAddress};
/// use iec60870::prelude::*;
/// use iec60870::station::{LinkedStation, ServerConfig};
///
/// let (ca, breaker) = (CommonAddress(1), Ioa(100));
/// let mut db = Database::new();
/// db.insert(ca, breaker, false);
/// let link = Cs101Link::secondary(LinkAddress(9), Config::default())?;
/// let config = ServerConfig { profile: Profile::IEC101, ..ServerConfig::default() };
/// # let clock = Cp56Time2a::default;
/// let mut station = LinkedStation::new(link, db, config, clock, RefuseCommands);
/// station.station_mut().update(ca, breaker, true)?;
/// # Ok::<(), Box<dyn core::error::Error>>(())
/// ```
#[derive(Debug)]
pub struct LinkedStation<L, H> {
    station: ControlledStation<L>,
    connection: ConnectionId,
    handler: H,
}

impl<L: StationLink, H: CommandHandler> LinkedStation<L, H> {
    /// A station serving `database` over `link`, deciding commands with `handler`.
    pub fn new(link: L, database: impl PointSource + 'static, config: ServerConfig, clock: impl Clock + Send + 'static, handler: H) -> Self {
        let mut station = ControlledStation::new(database, config, clock);
        let connection = station.attach(link, GroupId(0));
        LinkedStation { station, connection, handler }
    }

    /// The station: its points, its link, its pending commands.
    pub fn station(&self) -> &ControlledStation<L> {
        &self.station
    }

    /// The station, to update its points. What an update sends goes out as the driver runs on.
    pub fn station_mut(&mut self) -> &mut ControlledStation<L> {
        &mut self.station
    }

    /// Terminates a pending execute; see [`ControlledStation::terminate`].
    pub fn terminate(&mut self, operation: super::OperationId, success: bool) -> Result<(), super::TerminateError> {
        self.station.terminate(operation, success, &mut self.handler)
    }
}

impl<L: StationLink, H: CommandHandler> Protocol for LinkedStation<L, H> {
    type Event = ServerEvent;

    fn handle_input(&mut self, bytes: &[u8], now: Instant) {
        self.station.handle_input(self.connection, bytes, now, &mut self.handler);
    }

    fn handle_timeout(&mut self, now: Instant) {
        self.station.handle_timeout(now);
    }

    fn handle_disconnect(&mut self, now: Instant) {
        self.station.handle_disconnect(self.connection, now);
    }

    fn poll_output(&mut self) -> Option<driver::Output<ServerEvent>> {
        self.station.poll_output().map(|output| match output {
            Output::Transmit { bytes, .. } => driver::Output::Transmit(bytes),
            Output::Event(event) => driver::Output::Event(event),
            Output::Deadline(at) => driver::Output::Deadline(at),
        })
    }

    fn is_closed(&self) -> bool {
        self.station.connections().next().is_none()
    }
}
