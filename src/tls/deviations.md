| Profile item | This crate | Instead |
|---|---|---|
| TLS 1.2 renegotiation for session-key refresh | not supported; a renegotiation request from the peer is refused with a `no_renegotiation` alert | a new connection; an application that drives the `TlsStream` itself can update TLS 1.3 keys (`TlsStream::refresh_keys`) |
| `TLS_RSA_WITH_AES_128_CBC_SHA256` (RSA key transport, CBC) | not offered | the ECDHE suites |
| `TLS_DHE_RSA_WITH_AES_128_GCM_SHA256` (finite-field DHE) | not offered | `TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256` |
| TLS 1.3 `TLS_AES_128_CCM_SHA256`, `TLS_AES_128_CCM_8_SHA256` | not offered | `TLS_AES_128_GCM_SHA256` |
| TLS 1.1 and older | refused | TLS 1.2 or 1.3 |
| Session resumption | not offered, so every connection checks certificate and revocation | a full handshake |
| Certificate revocation | lists (`X509 CRL`) from the trust anchor PEM, read once; an expired list still counts; no OCSP | a new configuration when a list is renewed |
| Key exchange groups | the crypto provider's, in its order (X25519, P-256 and P-384; aws-lc-rs puts X25519MLKEM768 first) | install a provider with the groups the profile requires |
