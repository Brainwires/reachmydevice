//! The TLS client configuration every outbound TLS connection uses: the
//! rendezvous signaling WebSocket (`wss://`, tokio-tungstenite), the pairing
//! mailbox (`wss://…/pair`) and the account REST API (ureq).
//!
//! rustls 0.23's own ring provider offers only X25519, P-256 and P-384: a
//! recorded handshake is open to a future quantum computer. The provider here is
//! the WebRTC engine's (`rtci_dtls::rustls_provider::ring_crypto_provider`, rtci
//! 0.7.0): ring's cipher suites and verifiers with the key exchange groups
//! `[X25519MLKEM768, SecP384r1MLKEM1024, X25519, secp256r1, secp384r1]`. X25519MLKEM768
//! (draft-ietf-tls-ecdhe-mlkem, code point `0x11ec`) is ring's X25519 beside
//! RustCrypto's pure-Rust ML-KEM-768, tested in rtci against the NIST ACVP vectors
//! and other providers; it is the same group the engine's DTLS 1.3 uses for media.
//!
//! SecP384r1MLKEM1024 (RFC 10024, code point `0x11ed`: P-384 ECDH and ML-KEM-1024)
//! is listed second without a key share, so a server that prefers it can pick it
//! (after a HelloRetryRequest); it stays second because the reachmy.dev edge does
//! not negotiate it (ADR-0008 addendum, 2026-12-05).
//!
//! rustls sends two key shares, X25519MLKEM768's and X25519's (the hybrid's own
//! X25519 key, since rtci 0.6.6): a server without the hybrid completes on X25519
//! with no HelloRetryRequest.

use std::sync::{Arc, OnceLock};

/// The X25519MLKEM768 hybrid key exchange (the engine's, see the module docs).
pub use rtci_dtls::rustls_provider::X25519MLKEM768;

/// The engine's rustls provider on ring: X25519MLKEM768 first, then
/// SecP384r1MLKEM1024, then ring's X25519, P-256 and P-384.
pub fn crypto_provider() -> rustls::crypto::CryptoProvider {
    rtci_dtls::rustls_provider::ring_crypto_provider()
}

/// The client configuration every TLS connection of the app uses: the provider of
/// [`crypto_provider`], the safe default protocol versions (TLS 1.3 and 1.2) and
/// the Mozilla root store (webpki-roots, as tokio-tungstenite and ureq used).
pub fn client_config() -> Arc<rustls::ClientConfig> {
    static CONFIG: OnceLock<Arc<rustls::ClientConfig>> = OnceLock::new();
    CONFIG
        .get_or_init(|| {
            let mut roots = rustls::RootCertStore::empty();
            roots.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
            let mut config =
                rustls::ClientConfig::builder_with_provider(Arc::new(crypto_provider()))
                    .with_safe_default_protocol_versions()
                    .expect("the ring provider supports the default TLS versions")
                    .with_root_certificates(roots)
                    .with_no_client_auth();
            config.kx_selector = &rtci_dtls::rustls_provider::HybridKeyShareSelector;
            Arc::new(config)
        })
        .clone()
}

/// The [`client_config`] as a tokio-tungstenite connector, for `wss://` URLs (a
/// `ws://` URL ignores it).
pub fn ws_connector() -> tokio_tungstenite::Connector {
    tokio_tungstenite::Connector::Rustls(client_config())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::pairing::{ML_KEM_768_CT_LEN, ML_KEM_768_EK_LEN};
    use rustls::NamedGroup;
    use rustls::crypto::SupportedKxGroup;

    const X25519_LEN: usize = 32;
    /// SecP384r1MLKEM1024 (RFC 10024): rustls has no name for it.
    const SECP384R1MLKEM1024: u16 = 0x11ed;
    use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer, ServerName};
    use std::io::{Read, Write};

    #[test]
    fn client_config_offers_x25519mlkem768_first() {
        let config = client_config();
        let groups: Vec<NamedGroup> = config
            .crypto_provider()
            .kx_groups
            .iter()
            .map(|g| g.name())
            .collect();
        assert_eq!(groups.first(), Some(&NamedGroup::X25519MLKEM768));
        assert_eq!(
            &groups[1..],
            &[
                NamedGroup::from(SECP384R1MLKEM1024),
                NamedGroup::X25519,
                NamedGroup::secp256r1,
                NamedGroup::secp384r1
            ]
        );
    }

    #[test]
    fn hybrid_group_agrees_and_has_the_draft_layout() {
        let client = X25519MLKEM768.start().unwrap();
        assert_eq!(client.pub_key().len(), ML_KEM_768_EK_LEN + X25519_LEN);
        assert_eq!(client.group(), NamedGroup::X25519MLKEM768);

        let server = X25519MLKEM768.start_and_complete(client.pub_key()).unwrap();
        assert_eq!(server.pub_key.len(), ML_KEM_768_CT_LEN + X25519_LEN);
        assert_eq!(server.secret.secret_bytes().len(), 64);
        let client_secret = client.complete(&server.pub_key).unwrap();
        assert_eq!(client_secret.secret_bytes(), server.secret.secret_bytes());
    }

    #[test]
    fn hybrid_group_refuses_bad_shares() {
        let client = X25519MLKEM768.start().unwrap();
        let share = client.pub_key().to_vec();
        // Wrong length.
        assert!(X25519MLKEM768.start_and_complete(&share[1..]).is_err());
        // An encapsulation key that fails the FIPS 203 section 7.2 modulus check.
        let mut bad = share.clone();
        bad[0] = 0xFF;
        bad[1] |= 0x0F;
        assert!(X25519MLKEM768.start_and_complete(&bad).is_err());
        // A server share of the wrong length.
        assert!(client.complete(&[0u8; 10]).is_err());
    }

    fn server_config(
        groups: Vec<&'static dyn SupportedKxGroup>,
    ) -> (Arc<rustls::ServerConfig>, CertificateDer<'static>) {
        let cert = rcgen::generate_simple_self_signed(vec!["localhost".to_string()]).unwrap();
        let der = cert.cert.der().clone();
        let key = PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(cert.signing_key.serialize_der()));
        let mut provider = crypto_provider();
        provider.kx_groups = groups;
        let config = rustls::ServerConfig::builder_with_provider(Arc::new(provider))
            .with_safe_default_protocol_versions()
            .unwrap()
            .with_no_client_auth()
            .with_single_cert(vec![der.clone()], key)
            .unwrap();
        (Arc::new(config), der)
    }

    /// The app's client provider against a server; returns the negotiated group.
    fn handshake(server: Arc<rustls::ServerConfig>, cert: CertificateDer<'static>) -> NamedGroup {
        let mut roots = rustls::RootCertStore::empty();
        roots.add(cert).unwrap();
        let mut client_config =
            rustls::ClientConfig::builder_with_provider(Arc::new(crypto_provider()))
                .with_safe_default_protocol_versions()
                .unwrap()
                .with_root_certificates(roots)
                .with_no_client_auth();
        client_config.kx_selector = &rtci_dtls::rustls_provider::HybridKeyShareSelector;
        let mut client = rustls::ClientConnection::new(
            Arc::new(client_config),
            ServerName::try_from("localhost").unwrap(),
        )
        .unwrap();
        let mut server = rustls::ServerConnection::new(server).unwrap();
        for _ in 0..10 {
            if !client.is_handshaking() && !server.is_handshaking() {
                break;
            }
            let mut buf = Vec::new();
            client.write_tls(&mut buf).unwrap();
            server.read_tls(&mut &buf[..]).unwrap();
            server.process_new_packets().unwrap();
            let mut buf = Vec::new();
            server.write_tls(&mut buf).unwrap();
            client.read_tls(&mut &buf[..]).unwrap();
            client.process_new_packets().unwrap();
        }
        assert!(!client.is_handshaking() && !server.is_handshaking());
        // Application data flows both ways under the negotiated keys.
        client.writer().write_all(b"ping").unwrap();
        let mut buf = Vec::new();
        client.write_tls(&mut buf).unwrap();
        server.read_tls(&mut &buf[..]).unwrap();
        server.process_new_packets().unwrap();
        let mut got = [0u8; 4];
        server.reader().read_exact(&mut got).unwrap();
        assert_eq!(&got, b"ping");
        assert_eq!(
            server.negotiated_key_exchange_group().unwrap().name(),
            client.negotiated_key_exchange_group().unwrap().name()
        );
        client.negotiated_key_exchange_group().unwrap().name()
    }

    #[test]
    fn tls13_handshake_negotiates_x25519mlkem768() {
        let (server, cert) = server_config(crypto_provider().kx_groups);
        assert_eq!(handshake(server, cert), NamedGroup::X25519MLKEM768);
    }

    #[test]
    fn classical_server_still_gets_x25519() {
        // A classical-only server offering X25519 and P-256 gets X25519 in 1 RTT from
        // the X25519 share the ClientHello carries beside the hybrid's. (P-384 is
        // omitted because rustls 0.23.49 servers rank secp384r1 ahead of X25519
        // regardless of client key-share preference.)
        let classical_groups: Vec<&'static dyn SupportedKxGroup> = crypto_provider()
            .kx_groups
            .into_iter()
            .filter(|g| {
                !rtci_dtls::rustls_provider::is_post_quantum_hybrid(g.name())
                    && g.name() != NamedGroup::secp384r1
            })
            .collect();
        let (server, cert) = server_config(classical_groups);
        assert_eq!(handshake(server, cert), NamedGroup::X25519);
    }
}
