//! [`AsyncClient`] over TLS (IEC 62351-3, features `tls` and `tokio`).

use tokio::net::ToSocketAddrs;

use super::AsyncClient;
use crate::station::Error;
use crate::tls::TlsClientConfig;

impl AsyncClient {
    /// [`Client::connect_tls`](crate::Client::connect_tls) over Tokio; for other options use
    /// [`ClientBuilder::tls`](crate::ClientBuilder::tls) and `connect_async`.
    pub async fn connect_tls(addr: impl ToSocketAddrs, server_name: &str, tls: &TlsClientConfig) -> Result<AsyncClient, Error> {
        crate::Client::builder().tls(server_name, tls.clone()).connect_async(addr).await
    }
}
