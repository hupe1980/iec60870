//! Local record catalogs addressed by common address, object address and name of file.

use alloc::boxed::Box;
use alloc::collections::BTreeMap;
use alloc::sync::Arc;
use alloc::vec::Vec;
use core::fmt;

use crate::time::Cp56Time2a;
use crate::types::{CallSelect, CommonAddress, Ioa};

pub(crate) const DIRECTORY_LIMIT: usize = 4096;
pub(crate) const DIRECTORY_CALL: CallSelect = CallSelect { name: 0, section: 0, qualifier: 0 };

/// The name of a file (NOF): what kind of file the object at an IOA is.
///
/// ```
/// use iec60870::station::FileName;
/// assert_eq!(FileName::from(2), FileName::DISTURBANCE_DATA);
/// assert_eq!(FileName::DISTURBANCE_DATA.to_string(), "disturbance data (2)");
/// ```
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord, Default)]
pub struct FileName(pub u16);

impl FileName {
    /// 0: in a select, whatever file is at the address.
    pub const DEFAULT: FileName = FileName(0);
    /// 1: a transparent file.
    pub const TRANSPARENT: FileName = FileName(1);
    /// 2: disturbance data of protection equipment.
    pub const DISTURBANCE_DATA: FileName = FileName(2);
    /// 3: sequences of events.
    pub const EVENTS: FileName = FileName(3);
    /// 4: sequences of recorded analogue values.
    pub const ANALOGUE_VALUES: FileName = FileName(4);
}

impl From<u16> for FileName {
    fn from(name: u16) -> Self {
        FileName(name)
    }
}

impl fmt::Display for FileName {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let name = match self.0 {
            0 => "default",
            1 => "transparent file",
            2 => "disturbance data",
            3 => "sequences of events",
            4 => "sequences of analogue values",
            _ => return write!(f, "file name {}", self.0),
        };
        write!(f, "{name} ({})", self.0)
    }
}

/// The status of a file in a directory entry (SOF).
///
/// ```
/// use iec60870::station::FileStatus;
/// let sof = FileStatus(FileStatus::LAST_FILE | 3);
/// assert!(sof.is_last() && !sof.is_directory() && !sof.is_active());
/// assert_eq!(sof.status(), 3);
/// ```
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Default)]
pub struct FileStatus(pub u8);

impl FileStatus {
    /// Bits 0–4: the status proper (application defined).
    pub const STATUS: u8 = 0x1F;
    /// LFD: the last file of the directory.
    pub const LAST_FILE: u8 = 0x20;
    /// FOR: the entry names a subdirectory.
    pub const DIRECTORY: u8 = 0x40;
    /// FA: the file is being transferred.
    pub const ACTIVE: u8 = 0x80;

    /// The status bits 0–4.
    pub const fn status(self) -> u8 {
        self.0 & Self::STATUS
    }
    /// Whether LFD is set.
    pub const fn is_last(self) -> bool {
        self.0 & Self::LAST_FILE != 0
    }
    /// Whether FOR is set.
    pub const fn is_directory(self) -> bool {
        self.0 & Self::DIRECTORY != 0
    }
    /// Whether FA is set.
    pub const fn is_active(self) -> bool {
        self.0 & Self::ACTIVE != 0
    }
}

/// A file as a directory lists it.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct FileInfo {
    /// The information object address of the file.
    pub ioa: Ioa,
    /// The name of file.
    pub name: FileName,
    /// The length in octets (at most `0xFF_FFFF` can be transferred).
    pub length: u32,
    /// The creation time.
    pub created: Cp56Time2a,
    /// The status of file.
    pub status: FileStatus,
}

/// A catalog of local file-transfer records.
///
/// A record is identified by its common address, IOA and [`FileName`]. List the metadata with
/// [`directory`](Self::directory); [`open`](Self::open) one to read it.
///
/// ```
/// use iec60870::{CommonAddress, Ioa};
/// use iec60870::station::{FileName, FileStore, MemoryFileStore};
///
/// let mut catalog = MemoryFileStore::new();
/// catalog.insert(CommonAddress(1), Ioa(200), FileName::EVENTS, [1, 2, 3]);
///
/// let mut file = catalog.open(CommonAddress(1), Ioa(200), FileName::EVENTS).unwrap();
/// let mut buf = [0; 2];
/// assert_eq!(file.length, 3);
/// assert_eq!(file.content.read_at(1, &mut buf), Some(2));
/// assert_eq!(buf, [2, 3]);
/// ```
pub trait FileStore {
    /// The files of `common_address` (empty if it has none).
    fn directory(&self, common_address: CommonAddress) -> Vec<FileInfo> {
        self.directory_with_limit(common_address, usize::MAX)
    }

    /// Enumerates at most `limit` records for one address. When the catalog exceeds the
    /// limit, any subset of exactly `limit` records suffices. The station requests one
    /// extra entry to distinguish a full directory from an oversized directory.
    fn directory_with_limit(&self, common_address: CommonAddress, limit: usize) -> Vec<FileInfo>;

    /// Opens a record. Name zero selects the lowest available name at the address. The station
    /// keeps the opened file for one transfer, so later changes to the catalog cannot mix two
    /// versions of it.
    fn open(&self, common_address: CommonAddress, ioa: Ioa, name: FileName) -> Option<OpenFile>;
}

/// A record opened with [`FileStore::open`].
pub struct OpenFile {
    /// Its name; the one found when name zero was asked for.
    pub name: FileName,
    /// Its length in octets.
    pub length: u32,
    /// Its octets.
    pub content: Box<dyn FileContent + Send>,
}

impl fmt::Debug for OpenFile {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("OpenFile").field("name", &self.name).field("length", &self.length).finish_non_exhaustive()
    }
}

/// The octets of one opened record.
pub trait FileContent {
    /// Copies octets from `offset` into `buf`; the count copied (0 at the end), or `None` if
    /// the record can no longer be read as it was when opened.
    fn read_at(&mut self, offset: u32, buf: &mut [u8]) -> Option<usize>;
}

impl FileContent for Arc<[u8]> {
    fn read_at(&mut self, offset: u32, buf: &mut [u8]) -> Option<usize> {
        let rest = self.get(usize::try_from(offset).ok()?..).unwrap_or_default();
        let n = rest.len().min(buf.len());
        buf.get_mut(..n)?.copy_from_slice(rest.get(..n)?);
        Some(n)
    }
}

/// Files held in memory: for tests, simulators, and outstations that build their records in RAM.
///
/// ```
/// use iec60870::prelude::*;
/// use iec60870::station::{FileName, FileStore, MemoryFileStore};
///
/// let mut files = MemoryFileStore::new();
/// files.insert(CommonAddress(1), Ioa(30000), FileName::DISTURBANCE_DATA, vec![1, 2, 3]);
/// let list = files.directory(CommonAddress(1));
/// assert_eq!((list[0].ioa, list[0].length), (Ioa(30000), 3));
/// ```
#[derive(Clone, Debug, Default)]
pub struct MemoryFileStore {
    files: BTreeMap<(CommonAddress, Ioa, FileName), Record>,
}

type Record = (Cp56Time2a, Arc<[u8]>);

impl MemoryFileStore {
    /// An empty store.
    pub fn new() -> Self {
        Self::default()
    }

    /// Adds or replaces the file at (`common_address`, `ioa`, `name`), its creation time unknown
    /// (the invalid bit set).
    pub fn insert(&mut self, common_address: CommonAddress, ioa: Ioa, name: FileName, data: impl Into<Arc<[u8]>>) -> &mut Self {
        self.insert_at(common_address, ioa, name, data, Cp56Time2a::default().with_invalid(true))
    }

    /// Adds or replaces the file at (`common_address`, `ioa`, `name`) with its creation time.
    pub fn insert_at(&mut self, common_address: CommonAddress, ioa: Ioa, name: FileName, data: impl Into<Arc<[u8]>>, created: Cp56Time2a) -> &mut Self {
        self.files.insert((common_address, ioa, name), (created, data.into()));
        self
    }

    /// Removes the file at (`common_address`, `ioa`, `name`), returning its octets.
    pub fn remove(&mut self, common_address: CommonAddress, ioa: Ioa, name: FileName) -> Option<Arc<[u8]>> {
        self.files.remove(&(common_address, ioa, name)).map(|(_, data)| data)
    }
}

impl FileStore for MemoryFileStore {
    fn open(&self, ca: CommonAddress, ioa: Ioa, name: FileName) -> Option<OpenFile> {
        let last = if name.0 == 0 { FileName(u16::MAX) } else { name };
        let ((_, _, name), (_, data)) = self.files.range((ca, ioa, name)..=(ca, ioa, last)).next()?;
        Some(OpenFile { name: *name, length: u32::try_from(data.len()).unwrap_or(u32::MAX), content: Box::new(Arc::clone(data)) })
    }

    fn directory_with_limit(&self, common_address: CommonAddress, limit: usize) -> Vec<FileInfo> {
        self.files
            .range((common_address, Ioa(0), FileName(0))..=(common_address, Ioa(u32::MAX), FileName(u16::MAX)))
            .take(limit)
            .map(|((_, ioa, name), (created, data))| FileInfo {
                ioa: *ioa,
                name: *name,
                length: u32::try_from(data.len()).unwrap_or(u32::MAX),
                created: *created,
                status: FileStatus::default(),
            })
            .collect()
    }
}

/// The sum of `octets` modulo 256: the checksum (CHS) of a section and of a file.
///
/// ```
/// assert_eq!(iec60870::station::checksum(&[0xFF, 0x02]), 0x01);
/// ```
pub fn checksum(octets: &[u8]) -> u8 {
    octets.iter().fold(0u8, |sum, b| sum.wrapping_add(*b))
}

/// File service resource limits.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct FileConfig {
    /// Octets in each outgoing section, clamped to the wire range.
    pub section_size: u32,
    /// Maximum length of a file in octets.
    pub max_length: u32,
    /// Maximum idle time for a selected file.
    pub timeout: core::time::Duration,
}
impl Default for FileConfig {
    fn default() -> Self {
        Self { section_size: 65536, max_length: 0xff_ffff, timeout: core::time::Duration::from_secs(30) }
    }
}
/// Final status of a selected file.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum TransferOutcome {
    /// Peer acknowledged the complete file.
    Completed,
    /// Peer rejected or deactivated the transfer.
    Rejected,
    /// Transfer deadline expired.
    TimedOut,
    /// Connection closed.
    Disconnected,
    /// Another select replaced this transfer.
    Superseded,
    /// The catalog could no longer provide the announced data.
    StoreFailed,
}

/// Reason a file could not be downloaded.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum FileError {
    /// Peer rejected the selected record.
    NotReady,
    /// The announced file exceeds the receive limit.
    TooLarge {
        /// Announced size in octets.
        length: u32,
    },
    /// Checksum verification failed.
    Checksum {
        /// Section number, or None for the whole file.
        section: Option<u8>,
    },
    /// Peer deactivated the transfer.
    Aborted,
    /// The local application cancelled the download.
    Cancelled,
    /// Unexpected sequence or invalid length.
    Protocol(&'static str),
}
impl fmt::Display for FileError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::NotReady => f.write_str("file is not ready"),
            Self::TooLarge { length } => write!(f, "file length {length} exceeds the receive limit"),
            Self::Checksum { section: Some(n) } => write!(f, "checksum mismatch in section {n}"),
            Self::Checksum { section: None } => f.write_str("file checksum mismatch"),
            Self::Cancelled => f.write_str("file download cancelled"),
            Self::Aborted => f.write_str("peer aborted file transfer"),
            Self::Protocol(reason) => f.write_str(reason),
        }
    }
}
impl core::error::Error for FileError {}
impl From<FileError> for super::Error {
    fn from(e: FileError) -> Self {
        Self::File(e)
    }
}
