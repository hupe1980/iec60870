+++
title = "IEC 60870-5-101 and -104 conformance evidence"
description = "Which test, independent peer and dissector checks back each IEC 101 and 104 procedure."
weight = 5
[extra]
nav_title = "Conformance"
conformance_report = true
+++

## Read the evidence

Search by case ID, role, procedure or test name. The Role column identifies which side of the protocol the procedure describes. Use the evidence columns to see which implementations were exercised. The Wireshark column identifies checks of the encoded fields. The lib60870-C column identifies exchanges with an independent peer. The Gap column names what a case does not cover.

The case IDs belong to this project. They are not IEC test-suite case numbers, and the stack is not laboratory-certified.

The [interoperability statement](@/docs/pics.md) lists what each station reports for an individual ASDU type and the defaults used to configure a peer.

## Reproduce the report

```sh
cargo test --locked --test conformance -- --nocapture
```

This checks the case list and writes `target/conformance/coverage.md`. To exercise the referenced tests with Docker and tshark 4.6 or newer, run the full suite from a checkout.

```sh
IEC60870_REQUIRE_INTEROP=1 IEC60870_REQUIRE_TSHARK=1 cargo test --locked --all-features
```

For field-by-field checks of packed status, protection events, parameter activation and file transfer, run `scripts/test-field-oracle.sh`. The first run builds the pinned Wireshark source with Docker. Subsequent runs reuse Docker's build cache. The check fails if any typed IEC 104 ASDU except the read command falls back to raw bytes. The read command carries only an information object address.

## Procedure coverage

[Download the Markdown table](../../conformance.md). On a narrow screen, scroll the evidence table horizontally.
