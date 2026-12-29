+++
title = "IEC 104 over mutual TLS (IEC 62351-3)"
description = "Secure IEC 60870-5-104 with mutual TLS 1.3 or 1.2, certificate revocation, FIPS and post-quantum key exchange."
weight = 7
[extra]
nav_title = "Mutual TLS"
+++

Run a complete interrogation against a loopback outstation with fresh certificates.

```sh
cargo run --features tls-aws-lc-rs --example tls_client
```

From a checkout, query a station directly with the CLI:

```sh
cargo run --locked --features cli,tls-aws-lc-rs -- client rtu.example --tls ca.pem master.pem master.key gi
```

For an existing outstation in a Rust application, load the trusted CA, the client's certificate chain and its private key. Pass the expected DNS name or IP address from the server certificate separately from the TCP destination.

```rust
use iec60870::{Client, tls::TlsClientConfig};

let tls = TlsClientConfig::from_pem_files("ca.pem", "master.pem", "master.key")?;
let mut client = Client::connect_tls("127.0.0.1:19998", "rtu.example", &tls)?;
client.start()?;
```

For a Tokio service that stays connected, call `Client::builder().tls("rtu.example", tls).session("127.0.0.1:19998")`. A failed handshake counts as a failed connection attempt and never falls back to plain TCP.

On the outstation, load its identity with `TlsServerConfig::from_pem_files` and pass it to `Server::builder().tls(config)` before binding. Set `on_event` before connecting or binding to record accepted and rejected handshakes. The built-in PEM configurations negotiate TLS 1.2 or 1.3 and require peer authentication.

## Revoke a certificate

Append the CA's certificate revocation list to the trust anchor file:

```sh
cat ca.pem ca-crl.pem > trust.pem
```

Both roles then refuse a revoked peer, and a peer whose issuer has no list in the file. An expired list still counts, so a missed renewal does not cut off every station. When a list or certificate is renewed, `handle.set_tls(config)` applies it to the connections accepted from then on, without a restart. Sessions are never resumed, so every reconnection checks the certificate again.

## Decide by identity

`handle.peer_certificate(request.connection)` gives a command handler the verified certificate of the station that sent the command.

## Crypto provider: FIPS and post-quantum

Choose the provider with a feature:

| Feature | Provider |
|---|---|
| `tls-aws-lc-rs` | aws-lc-rs, X25519MLKEM768 first over TLS 1.3 |
| `tls-ring` | ring |
| `tls` | none linked; the application installs one |

A provider installed for the process always wins, and the crate never installs one. With `tls` alone and nothing installed, building a configuration fails with `TlsError::NoCryptoProvider`. For one provider in the binary, enable `tls` and install it at startup:

```rust
rustls::crypto::aws_lc_rs::default_provider().install_default().ok();
```

For FIPS, add `rustls = { version = "0.23", features = ["fips"] }` to the application. `tls-aws-lc-rs` then uses only FIPS-approved algorithms.

Either way, only the IEC 62351-3 suites in `tls::CIPHER_SUITES` are offered. `SecurityEvent::Established` names the negotiated `key_exchange`, and `config.rustls_config().fips()` reports FIPS status.

## Tested interoperability

The integration suite runs lib60870-C with mbedTLS 3.6.6 as both master and outstation. It checks STARTDT, general interrogation and command completion with each peer restricted to TLS 1.2 and then TLS 1.3. The peer trusts a temporary CA and uses ECDSA P-256 certificates.
