//! [`Client`] over TLS (IEC 62351-3, feature `tls`).

use alloc::string::ToString;
use std::net::ToSocketAddrs;

use super::{Client, ClientBuilder};
use crate::station::Error;
use crate::tls::TlsClientConfig;

impl ClientBuilder {
    /// Connects over TLS from now on: after TCP, the handshake runs within the link's t0,
    /// verifying the outstation's certificate against the trust anchors and `server_name` (the
    /// DNS name or IP address in its certificate) and presenting the client's own. A failed
    /// handshake fails the connection; there is no fallback to plain TCP.
    #[must_use]
    pub fn tls(mut self, server_name: &str, config: TlsClientConfig) -> Self {
        self.tls = Some((server_name.to_string(), config));
        self
    }
}

impl Client {
    /// Connects to an outstation over TLS with the default configuration.
    ///
    /// ```no_run
    /// use iec60870::prelude::*;
    /// use iec60870::tls::TlsClientConfig;
    ///
    /// let tls = TlsClientConfig::from_pem_files("ca.pem", "master.pem", "master.key")?;
    /// let mut client = iec60870::Client::connect_tls("rtu1.example:19998", "rtu1.example", &tls)?;
    /// client.start()?;
    /// for event in client.interrogate(CommonAddress(1))? {
    ///     println!("{:?}", event?);
    /// }
    /// # Ok::<(), Box<dyn std::error::Error>>(())
    /// ```
    pub fn connect_tls(addr: impl ToSocketAddrs, server_name: &str, tls: &TlsClientConfig) -> Result<Client, Error> {
        Self::builder().tls(server_name, tls.clone()).connect(addr)
    }
}
