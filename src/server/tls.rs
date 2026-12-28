//! [`Server`](super::Server) over TLS (IEC 62351-3, feature `tls`).

use super::ServerBuilder;
use crate::tls::TlsServerConfig;

impl ServerBuilder {
    /// Serves IEC 62351-3 TLS instead of plain TCP: every client must present a certificate
    /// that chains to the trust anchors of `tls`, and the handshake must complete within the
    /// link's t0, before the connection is attached to the station. Refusals reach the
    /// configuration's `on_event` callback. Bind to [`DEFAULT_TLS_PORT`](crate::cs104::DEFAULT_TLS_PORT)
    /// (19998) unless the deployment says otherwise.
    ///
    /// ```no_run
    /// use iec60870::prelude::*;
    /// use iec60870::tls::TlsServerConfig;
    ///
    /// let tls = TlsServerConfig::from_pem_files("ca.pem", "rtu1.pem", "rtu1.key")?
    ///     .on_event(|event| eprintln!("security: {event:?}"));
    /// let server = iec60870::Server::builder().tls(tls).bind("0.0.0.0:19998", Database::new())?;
    /// # Ok::<(), Box<dyn std::error::Error>>(())
    /// ```
    #[must_use]
    pub fn tls(mut self, tls: TlsServerConfig) -> Self {
        self.tls = Some(tls);
        self
    }
}
