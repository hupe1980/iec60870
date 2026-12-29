//! What the clients ask a station and how its events answer.

#[cfg(feature = "file-transfer")]
use alloc::vec::Vec;

use crate::cs104::Cs104Link;
use crate::station::{Command, ControllingStation, Error, Event, Parameter, Point, Progress, RequestId};
#[cfg(feature = "file-transfer")]
use crate::station::{FileInfo, FileName};
use crate::time::Instant;
use crate::types::{Cause, CommonAddress, Cot, CounterInterrogation, Interrogation, Ioa, ResetProcess};

/// How a command is given.
#[derive(Clone, Copy, Debug)]
pub(crate) enum Procedure {
    Execute,
    Select,
    CancelSelect,
    SelectAndExecute,
}

#[derive(Clone, Copy, Debug)]
pub(crate) enum Request {
    Interrogate(CommonAddress, Interrogation),
    Counter(CommonAddress, CounterInterrogation),
    Read(CommonAddress, Ioa),
    ClockSync(CommonAddress),
    Command(Procedure, CommonAddress, Ioa, Command),
    Test(CommonAddress),
    Reset(CommonAddress, ResetProcess),
    Parameter(CommonAddress, Ioa, Parameter),
    #[cfg(feature = "file-transfer")]
    Files(CommonAddress),
    #[cfg(feature = "file-transfer")]
    Download(CommonAddress, Ioa, FileName),
}

impl Request {
    pub(crate) fn group(ca: CommonAddress, group: u8) -> Result<Self, Error> {
        let qoi = Interrogation::group(group).ok_or(Error::InvalidArgument("interrogation groups are 1 to 16"))?;
        Ok(Request::Interrogate(ca, qoi))
    }

    pub(crate) fn issue(self, station: &mut ControllingStation<Cs104Link>, now: Instant) -> Result<Call, Error> {
        let id = match self {
            Request::Interrogate(ca, qoi) => station.interrogate(ca, qoi, now),
            Request::Counter(ca, qcc) => station.counter_interrogate(ca, qcc, now),
            Request::Read(ca, ioa) => station.read(ca, ioa, now),
            Request::ClockSync(ca) => station.clock_sync(ca, now),
            Request::Command(Procedure::Execute, ca, ioa, command) => station.command(ca, ioa, command, now),
            Request::Command(Procedure::Select, ca, ioa, command) => station.select(ca, ioa, command, now),
            Request::Command(Procedure::CancelSelect, ca, ioa, command) => station.cancel_select(ca, ioa, command, now),
            Request::Command(Procedure::SelectAndExecute, ca, ioa, command) => station.select_and_execute(ca, ioa, command, now),
            Request::Test(ca) => station.test_command(ca, now),
            Request::Reset(ca, qrp) => station.reset_process(ca, qrp, now),
            Request::Parameter(ca, ioa, parameter) => station.parameter(ca, ioa, parameter, now),
            #[cfg(feature = "file-transfer")]
            Request::Files(ca) => station.directory(ca, now),
            #[cfg(feature = "file-transfer")]
            Request::Download(ca, ioa, name) => station.download(ca, ioa, name, now),
        }?;
        Ok(Call { id, request: self, reply: Reply::Done })
    }
}

/// What a request brought besides its completion.
#[derive(Debug)]
pub(crate) enum Reply {
    Done,
    Point(Point),
    #[cfg(feature = "file-transfer")]
    Files(Vec<FileInfo>),
    #[cfg(feature = "file-transfer")]
    File(Vec<u8>),
}

impl Reply {
    pub(crate) fn point(self) -> Result<Point, Error> {
        if let Reply::Point(point) = self { Ok(point) } else { Err(Error::Negative { cot: Cot::REQUEST }) }
    }

    #[cfg(feature = "file-transfer")]
    pub(crate) fn files(self) -> Result<Vec<FileInfo>, Error> {
        match self {
            Reply::Files(files) => Ok(files),
            _ => Err(Error::InvalidDirectory),
        }
    }

    #[cfg(feature = "file-transfer")]
    pub(crate) fn file(self) -> Result<Vec<u8>, Error> {
        match self {
            Reply::File(data) => Ok(data),
            _ => Err(Error::InvalidArgument("missing file contents")),
        }
    }
}

/// A request under way.
#[derive(Debug)]
pub(crate) struct Call {
    pub(crate) id: RequestId,
    request: Request,
    reply: Reply,
}

/// What an event is to a [`Call`].
pub(crate) enum Taken {
    /// Nothing: here it is again.
    Not(Event),
    /// Part of its answer.
    Part,
    /// Its end.
    End(Result<Reply, Error>),
}

impl Call {
    pub(crate) fn take(&mut self, event: Event) -> Taken {
        match event {
            Event::Request { id, progress } if id == self.id => match progress {
                Progress::Completed => Taken::End(Ok(core::mem::replace(&mut self.reply, Reply::Done))),
                Progress::Failed(e) => Taken::End(Err(e)),
                Progress::Selected | Progress::Confirmed => Taken::Part,
            },
            Event::Point(p)
                if p.cause.cause == Cause::REQUEST
                    && matches!(self.reply, Reply::Done)
                    && matches!(self.request, Request::Read(ca, ioa) if (ca, ioa) == (p.common_address, p.ioa)) =>
            {
                self.reply = Reply::Point(p);
                Taken::Part
            }
            #[cfg(feature = "file-transfer")]
            Event::Directory { id, files, .. } if id == self.id => {
                self.reply = Reply::Files(files);
                Taken::Part
            }
            #[cfg(feature = "file-transfer")]
            Event::File { id, data, .. } if id == self.id => {
                self.reply = Reply::File(data);
                Taken::Part
            }
            other => Taken::Not(other),
        }
    }
}
