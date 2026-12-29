+++
title = "List and download IEC 104 station files in Rust"
description = "Publish, list and download station files such as disturbance records over IEC 60870-5-104 and -101."
weight = 6
[extra]
nav_title = "File transfer"
+++

## Identify a record

A record has three identifiers: the station's common address, its information object address (IOA), and the IEC name of file (NOF). Two records can share an IOA. Use all three identifiers to open or remove one.

Enable `file-transfer` for the `FileStore` trait and `MemoryFileStore`. The memory catalog works on embedded targets with an allocator.

```rust
use iec60870::{CommonAddress, Ioa};
use iec60870::station::{FileName, FileStore, MemoryFileStore};

let mut records = MemoryFileStore::new();
let station = CommonAddress(1);
let point = Ioa(30000);
let name = FileName::DISTURBANCE_DATA;
records.insert(station, point, name, [10, 20, 30]);

let mut file = records.open(station, point, name).unwrap();
let mut buf = [0; 2];
assert_eq!(file.content.read_at(1, &mut buf), Some(2));
assert_eq!(buf, [20, 30]);
```

`directory(station)` returns metadata in IOA and NOF order for the built-in stores. `open` returns `None` for a missing record. `read_at` returns the number of bytes copied, zero at the end of the file, and `None` if the record can no longer be read. The station keeps the opened record for one transfer, so replacing it in the catalog does not disturb a download.

## List records from a station

Run the loopback example to publish a disturbance record and list it from a second station in the same process.

```sh
cargo run --locked --example files --features file-transfer
```

With the installed CLI, run `iec60870 client HOST files` to list a published catalog, then `iec60870 client HOST get 30000 2 -o record.bin` to save one record. [CLI file retrieval](../cli/#list-and-download-station-files)

Pass your populated store to `Server::builder().files(records)` before calling `bind` or `bind_async`. On a connected blocking client, start data transfer and request the catalog.

```rust
client.start()?;
for file in client.files(station)? {
    println!("{} · {} · {} bytes", file.ioa, file.name, file.length);
}
```

`AsyncClient` and `Session` have the same methods; await them. Without I/O, use `ControllingStation::directory`, which answers with `Event::Directory`.

A request lists one common address, up to 4,096 records. An empty catalog gives an empty vector, an unknown address `Error::Negative`.

## Download a record

Use the IOA and file name from a directory entry.

```rust
let bytes = client.download(station, file.ioa, file.name)?;
```

Lengths and checksums are verified before the bytes are returned; a section with a wrong checksum is asked for once more. `ClientConfig::files.max_length` limits the memory (default 16,777,215 bytes). A connection transfers one file at a time.

### Cancel a download

Drop the future, for example with a timeout. The client deactivates the transfer at the outstation and stays usable.

```rust
let budget = std::time::Duration::from_secs(5);
let result = tokio::time::timeout(budget, client.download(station, file.ioa, file.name)).await;
```

Before the next download, the client waits for a test command to be confirmed, so late data of the cancelled file cannot mix in. An outstation that does not answer test commands needs a new connection. Without I/O, call `cancel(id, now)`.

## Read from a host directory

Enable `file-store-fs` to include the host filesystem adapter. It opens the configured directory once. A regular file named `30000.2` represents IOA 30000 and NOF 2. Use unsigned decimal components without leading zeros. Subdirectories, symlinks and unrelated filenames are ignored. The directory entry's timestamp comes from the file's modification time. A file that is written to during its transfer fails that transfer; write a new file and rename it over the old one to avoid this.

```rust
use iec60870::CommonAddress;
use iec60870::station::{DirectoryFileStore, FileStore};

fn list_records() -> std::io::Result<()> {
    let station = CommonAddress(1);
    let records = DirectoryFileStore::open("records", station)?;
    for file in records.directory(station) {
        println!("{} · {} · {} bytes", file.ioa, file.name, file.length);
    }
    Ok(())
}
```
