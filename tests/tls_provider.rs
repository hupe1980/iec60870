//! The application's crypto provider: with aws-lc-rs installed for the process, the PEM
//! configurations negotiate the post-quantum hybrid X25519MLKEM768 over TLS 1.3, stay
//! restricted to the IEC 62351-3 suites, and still require a client certificate. Its own test
//! binary, because the installed provider is process-wide.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic, clippy::indexing_slicing)]

mod tls_support;

use std::net::TcpListener;
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::Duration;

use iec60870::cs104::{self, Config};
use iec60870::tls::{CIPHER_SUITES, SecurityEvent, TlsClientConfig, TlsServerConfig, rustls};
use tls_support::Pki;

fn quick() -> Config {
    Config { t0: Duration::from_secs(2), ..Config::default() }
}

#[test]
fn an_installed_provider_brings_post_quantum_key_exchange_and_keeps_the_profile() {
    rustls::crypto::aws_lc_rs::default_provider().install_default().unwrap();
    let pki = Pki::new();
    let events = Arc::new(Mutex::new(Vec::new()));
    let sink = Arc::clone(&events);
    let server = TlsServerConfig::from_pem(pki.ca.cert.as_bytes(), pki.server.cert.as_bytes(), pki.server.key.as_bytes())
        .unwrap()
        .on_event(move |e| sink.lock().unwrap().push(e.clone()));
    let client = TlsClientConfig::from_pem(pki.ca.cert.as_bytes(), pki.client.cert.as_bytes(), pki.client.key.as_bytes()).unwrap();
    let suites: Vec<_> = client.rustls_config().crypto_provider().cipher_suites.iter().map(rustls::SupportedCipherSuite::suite).collect();
    assert_eq!(suites, CIPHER_SUITES);

    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    let accepting = server.clone();
    let outstation = thread::spawn(move || {
        let (link, _) = cs104::accept_tls(&listener, &accepting, quick()).unwrap();
        drop(link);
        // A client without a certificate is refused by the same configuration.
        assert!(cs104::accept_tls(&listener, &accepting, quick()).is_err());
    });
    drop(cs104::connect_tls(("127.0.0.1", port), "localhost", &client, quick()).unwrap());

    let mut roots = rustls::RootCertStore::empty();
    for cert in rustls::pki_types::pem::PemObject::pem_slice_iter(pki.ca.cert.as_bytes()) {
        roots.add(cert.unwrap()).unwrap();
    }
    let provider = Arc::clone(client.rustls_config().crypto_provider());
    let anonymous = rustls::ClientConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_root_certificates(roots)
        .with_no_client_auth();
    // TLS 1.3 may let the client finish before the server refuses; the server side asserts.
    drop(cs104::connect_tls(("127.0.0.1", port), "localhost", &TlsClientConfig::from_rustls(Arc::new(anonymous)), quick()).map(|mut l| l.start()));
    outstation.join().unwrap();

    match &events.lock().unwrap()[0] {
        SecurityEvent::Established { version, suite, key_exchange, .. } => {
            assert_eq!(*version, "TLSv1_3");
            assert_eq!(*key_exchange, "X25519MLKEM768");
            assert!(CIPHER_SUITES.iter().any(|s| s.as_str() == Some(suite)), "{suite}");
        }
        other => panic!("{other:?}"),
    }
}
