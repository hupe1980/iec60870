//! Record lookup, isolation and bounded reads through the public store API.
#![allow(clippy::unwrap_used)]

use iec60870::station::{FileName, FileStore, MemoryFileStore};
use iec60870::{CommonAddress, Ioa};

const CA: CommonAddress = CommonAddress(1);
const IOA: Ioa = Ioa(200);

fn read(store: &dyn FileStore, ca: CommonAddress, ioa: Ioa, name: FileName, offset: u32, buf: &mut [u8]) -> Option<usize> {
    store.open(ca, ioa, name)?.content.read_at(offset, buf)
}

fn check_records(store: &dyn FileStore) {
    let rows: Vec<_> = store.directory(CA).into_iter().map(|file| (file.ioa, file.name, file.length)).collect();
    assert_eq!(rows, [(IOA, FileName(1), 3), (IOA, FileName(2), 1)]);
    let mut buf = [99; 2];
    assert_eq!(read(store, CA, IOA, FileName(1), 1, &mut buf), Some(2));
    assert_eq!(buf, [2, 3]);
    assert_eq!(read(store, CA, IOA, FileName(2), 0, &mut buf), Some(1));
    assert_eq!(buf, [4, 3]);
    for offset in [3, u32::MAX] {
        assert_eq!(read(store, CA, IOA, FileName(1), offset, &mut buf), Some(0));
    }
    assert_eq!(read(store, CA, IOA, FileName(9), 0, &mut buf), None);
    assert_eq!(store.directory(CommonAddress(9)), []);
    assert_eq!(read(store, CommonAddress(9), IOA, FileName(1), 0, &mut buf), None);
    let lowest = store.open(CA, IOA, FileName(0)).unwrap();
    assert_eq!((lowest.name, lowest.length), (FileName(1), 3));
}

#[test]
fn memory_files_are_addressed_by_station_object_and_name() {
    let mut store = MemoryFileStore::new();
    store.insert(CA, IOA, FileName(2), [4]);
    store.insert(CA, IOA, FileName(1), [1, 2, 3]);
    store.insert(CommonAddress(2), IOA, FileName(1), [9]);
    check_records(&store);
    store.insert(CA, IOA, FileName(1), []);
    assert_eq!(store.remove(CA, IOA, FileName(1)), Some([].into()));
    assert_eq!(store.remove(CA, IOA, FileName(2)), Some([4].into()));
    assert_eq!(store.remove(CommonAddress(2), IOA, FileName(1)), Some([9].into()));
}

#[cfg(feature = "file-store-fs")]
#[test]
fn directory_lists_and_reads_only_canonical_regular_files() {
    use iec60870::station::DirectoryFileStore;
    use std::fs;

    let root = tempfile::tempdir().unwrap();
    fs::create_dir(root.path().join("7.1")).unwrap();
    for name in ["200.01", "00020.2", "notes", "+1.0", "16777216.0", "3.65536"] {
        fs::write(root.path().join(name), [0]).unwrap();
    }
    fs::write(root.path().join("200.1"), [1, 2, 3]).unwrap();
    fs::write(root.path().join("200.2"), [4]).unwrap();
    #[cfg(unix)]
    std::os::unix::fs::symlink("200.1", root.path().join("4.1")).unwrap();
    let store = DirectoryFileStore::open(root.path(), CA).unwrap();
    check_records(&store);
    let mut buf = [0];
    assert_eq!(read(&store, CA, Ioa(7), FileName(1), 0, &mut buf), None);
    assert_eq!(read(&store, CA, Ioa(4), FileName(1), 0, &mut buf), None);
    assert_eq!(read(&store, CA, Ioa(16_777_216), FileName(0), 0, &mut buf), None);
}

#[cfg(all(unix, feature = "file-store-fs"))]
#[test]
fn directory_handle_keeps_its_identity_after_rename() {
    use iec60870::station::DirectoryFileStore;
    use std::fs;

    let parent = tempfile::tempdir().unwrap();
    let root = parent.path().join("records");
    fs::create_dir(&root).unwrap();
    fs::write(root.join("200.1"), [7]).unwrap();
    let store = DirectoryFileStore::open(&root, CA).unwrap();
    fs::rename(&root, parent.path().join("previous")).unwrap();
    fs::create_dir(&root).unwrap();
    fs::write(root.join("200.1"), [9, 9]).unwrap();
    assert_eq!(store.directory(CA).first().unwrap().length, 1);
    let mut buf = [0];
    assert_eq!(read(&store, CA, IOA, FileName(1), 0, &mut buf), Some(1));
    assert_eq!(buf, [7]);
}

#[test]
fn an_open_memory_file_keeps_its_octets() {
    let mut store = MemoryFileStore::new();
    store.insert(CA, IOA, FileName(1), [1, 2, 3]);
    let mut file = store.open(CA, IOA, FileName(1)).unwrap();
    store.insert(CA, IOA, FileName(1), [9, 9, 9]);
    let mut buf = [0; 3];
    assert_eq!(file.content.read_at(0, &mut buf), Some(3));
    assert_eq!(buf, [1, 2, 3]);
}

#[cfg(feature = "file-store-fs")]
#[test]
fn a_file_rewritten_after_it_was_opened_no_longer_reads() {
    use iec60870::station::DirectoryFileStore;
    use std::fs;

    let root = tempfile::tempdir().unwrap();
    let path = root.path().join("200.1");
    fs::write(&path, [1, 2, 3, 4]).unwrap();
    let store = DirectoryFileStore::open(root.path(), CA).unwrap();
    let mut buf = [0; 2];

    let mut file = store.open(CA, IOA, FileName(1)).unwrap();
    assert_eq!(file.content.read_at(0, &mut buf), Some(2));
    // Same length, so only the modification time tells.
    let rewritten = fs::File::options().write(true).open(&path).unwrap();
    std::io::Write::write_all(&mut &rewritten, &[9, 9, 9, 9]).unwrap();
    rewritten.set_modified(std::time::SystemTime::now() + std::time::Duration::from_secs(2)).unwrap();
    assert_eq!(file.content.read_at(2, &mut buf), None);

    // Replacing the name leaves the opened file intact.
    let mut file = store.open(CA, IOA, FileName(1)).unwrap();
    fs::write(root.path().join("new"), [5, 5, 5, 5]).unwrap();
    fs::rename(root.path().join("new"), &path).unwrap();
    assert_eq!(file.content.read_at(2, &mut buf), Some(2));
    assert_eq!(buf, [9, 9]);
    assert_eq!(store.open(CA, IOA, FileName(1)).unwrap().content.read_at(0, &mut buf), Some(2));
    assert_eq!(buf, [5, 5]);
}
