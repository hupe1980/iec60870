+++
title = "iec60870 · IEC 60870-5-104 and -101 library for Rust"
description = "Open-source Rust library and CLI for IEC 60870-5-104 and -101: SCADA clients and outstations over TCP, mutual TLS or serial, blocking, Tokio or no_std."

[[extra.faq]]
q = "What is iec60870?"
a = "A Rust library and command-line tool for the telecontrol protocols IEC 60870-5-104 (TCP/IP) and IEC 60870-5-101 (serial). It implements the controlling station (SCADA master, client) and the controlled station (outstation, RTU, server)."

[[extra.faq]]
q = "What is the difference between IEC 101 and IEC 104?"
a = "Both carry the same station messages: interrogations, events and commands. IEC 60870-5-101 sends them over a serial line in FT 1.2 frames, IEC 60870-5-104 over TCP, by default on port 2404, or 19998 with TLS."

[[extra.faq]]
q = "How do I decode an IEC 104 frame?"
a = "Install the CLI with brew install hupe1980/tap/iec60870 and run iec60870 decode followed by the hex octets. --explain annotates every field, and iec60870 pcap reads whole captures."

[[extra.faq]]
q = "Can one master poll several IEC 101 outstations on one serial line?"
a = "Yes. Cs101Link::primary takes the link address of every outstation and polls them in turn. A silent outstation does not stall the others."

[[extra.faq]]
q = "Is a command that timed out still executed?"
a = "Not if the error is Timeout(Transmission): that command never left and is not sent later. After any other timeout the outstation may have executed it, so read the point back. Commands are never repeated automatically."

[[extra.faq]]
q = "Does it support TLS?"
a = "Yes. IEC 104 runs over mutual TLS 1.3 or 1.2 as IEC 62351-3 describes, with certificate revocation lists. aws-lc-rs adds FIPS mode and post-quantum key exchange. IEC 62351-5 application authentication is not implemented."

[[extra.faq]]
q = "Does it run without std?"
a = "Yes. The codec, both links and both stations are no_std with an allocator, and build for targets such as Cortex-M4F."

[[extra.faq]]
q = "What is it tested against?"
a = "lib60870-C as client and server over IEC 104, TLS and IEC 101, and Wireshark as an independent dissector. It is not laboratory-certified."

[[extra.faq]]
q = "Can I use it in a commercial product?"
a = "Yes. It is licensed MIT or Apache-2.0, at your option."
+++
