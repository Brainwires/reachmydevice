//! The TLS client configuration every outbound TLS connection uses: the
//! rendezvous signaling WebSocket (`wss://`, tokio-tungstenite), the pairing
//! mailbox (`wss://…/pair`) and the account REST API (ureq).
//!
//! rustls 0.23 with the **ring** provider (the provider already in the tree)
//! offers only X25519, P-256 and P-384: a recorded handshake is open to a future
//! quantum computer. This module adds the hybrid group **X25519MLKEM768**
//! (draft-ietf-tls-ecdhe-mlkem, code point `0x11ec`; the group Chrome, Firefox,
//! Cloudflare, OpenSSL 3.5 and rustls's aws-lc-rs provider default to) built from
//! ring's X25519 and RustCrypto's pure-Rust ML-KEM-768, and offers it **first**.
//! A server without it answers with X25519 from the same ClientHello (the hybrid
//! share carries a separate X25519 share, so no HelloRetryRequest is needed).
//!
//! Layout (draft-ietf-tls-ecdhe-mlkem section 4.1): the client share is
//! `ek (1184) ‖ x25519 (32)`, the server share `ct (1088) ‖ x25519 (32)` and the
//! secret `mlkem_ss (32) ‖ x25519_ss (32)`. The group is TLS 1.3 only.

use crate::pairing::{ML_KEM_768_CT_LEN, ML_KEM_768_EK_LEN, OsRng010};
use ml_kem::kem::{Decapsulate, Encapsulate, KeyExport};
use ml_kem::{DecapsulationKey, EncapsulationKey, MlKem768, Seed};
use rustls::crypto::{
    ActiveKeyExchange, CompletedKeyExchange, CryptoProvider, SharedSecret, SupportedKxGroup,
};
use rustls::{Error, NamedGroup, PeerMisbehaved, ProtocolVersion};
use std::sync::{Arc, OnceLock};
use zeroize::{Zeroize, Zeroizing};

const X25519_LEN: usize = 32;

fn invalid_share() -> Error {
    Error::PeerMisbehaved(PeerMisbehaved::InvalidKeyShare)
}

/// The X25519MLKEM768 hybrid key exchange (ML-KEM-768 + X25519), pure Rust on the
/// ML-KEM side, ring on the X25519 side.
pub static X25519MLKEM768: &dyn SupportedKxGroup = &X25519MlKem768;

#[derive(Debug)]
struct X25519MlKem768;

fn classical() -> &'static dyn SupportedKxGroup {
    rustls::crypto::ring::kx_group::X25519
}

impl SupportedKxGroup for X25519MlKem768 {
    fn start(&self) -> Result<Box<dyn ActiveKeyExchange>, Error> {
        let x25519 = classical().start()?;
        let mut seed = Zeroizing::new([0u8; 64]);
        getrandom::getrandom(seed.as_mut())
            .map_err(|_| Error::General("getrandom failed".into()))?;
        let dk = DecapsulationKey::<MlKem768>::from_seed(Seed::from(*seed));
        let mut share = dk.encapsulation_key().to_bytes().to_vec();
        share.extend_from_slice(x25519.pub_key());
        Ok(Box::new(ActiveX25519MlKem768 { dk, x25519, share }))
    }

    /// The server side: check and encapsulate to the client's ML-KEM key, and
    /// answer its X25519 share.
    fn start_and_complete(&self, client_share: &[u8]) -> Result<CompletedKeyExchange, Error> {
        if client_share.len() != ML_KEM_768_EK_LEN + X25519_LEN {
            return Err(invalid_share());
        }
        let (ek, x_share) = client_share.split_at(ML_KEM_768_EK_LEN);
        let ek: [u8; ML_KEM_768_EK_LEN] = ek.try_into().map_err(|_| invalid_share())?;
        // FIPS 203 section 7.2: type and modulus check before encapsulating.
        let ek = EncapsulationKey::<MlKem768>::new(&ek.into()).map_err(|_| invalid_share())?;
        let x = classical().start_and_complete(x_share)?;
        let (ct, mut ss) = ek.encapsulate_with_rng(&mut OsRng010);
        let mut pub_key = ct.to_vec();
        pub_key.extend_from_slice(&x.pub_key);
        let mut secret = Zeroizing::new(ss.to_vec());
        AsMut::<[u8]>::as_mut(&mut ss).zeroize();
        secret.extend_from_slice(x.secret.secret_bytes());
        Ok(CompletedKeyExchange {
            group: NamedGroup::X25519MLKEM768,
            pub_key,
            secret: SharedSecret::from(&secret[..]),
        })
    }

    fn ffdhe_group(&self) -> Option<rustls::ffdhe_groups::FfdheGroup<'static>> {
        None
    }

    fn name(&self) -> NamedGroup {
        NamedGroup::X25519MLKEM768
    }

    fn usable_for_version(&self, version: ProtocolVersion) -> bool {
        version == ProtocolVersion::TLSv1_3
    }
}

struct ActiveX25519MlKem768 {
    /// Zeroized on drop (`ml-kem/zeroize`).
    dk: DecapsulationKey<MlKem768>,
    x25519: Box<dyn ActiveKeyExchange>,
    share: Vec<u8>,
}

impl ActiveKeyExchange for ActiveX25519MlKem768 {
    fn complete(self: Box<Self>, server_share: &[u8]) -> Result<SharedSecret, Error> {
        if server_share.len() != ML_KEM_768_CT_LEN + X25519_LEN {
            return Err(invalid_share());
        }
        let (ct, x_share) = server_share.split_at(ML_KEM_768_CT_LEN);
        let ct: [u8; ML_KEM_768_CT_LEN] = ct.try_into().map_err(|_| invalid_share())?;
        let mut ss = self.dk.decapsulate(&ct.into());
        let x = self.x25519.complete(x_share)?;
        let mut secret = Zeroizing::new(ss.to_vec());
        AsMut::<[u8]>::as_mut(&mut ss).zeroize();
        secret.extend_from_slice(x.secret_bytes());
        Ok(SharedSecret::from(&secret[..]))
    }

    /// Lets rustls send the X25519 share on its own as well, so a server without
    /// the hybrid group picks X25519 without a HelloRetryRequest.
    fn hybrid_component(&self) -> Option<(NamedGroup, &[u8])> {
        Some((self.x25519.group(), self.x25519.pub_key()))
    }

    fn complete_hybrid_component(
        self: Box<Self>,
        peer_pub_key: &[u8],
    ) -> Result<SharedSecret, Error> {
        self.x25519.complete(peer_pub_key)
    }

    fn pub_key(&self) -> &[u8] {
        &self.share
    }

    fn ffdhe_group(&self) -> Option<rustls::ffdhe_groups::FfdheGroup<'static>> {
        None
    }

    fn group(&self) -> NamedGroup {
        NamedGroup::X25519MLKEM768
    }
}

/// The ring provider with X25519MLKEM768 offered first, then ring's own groups
/// (X25519, P-256, P-384) in ring's order.
pub fn crypto_provider() -> CryptoProvider {
    let mut provider = rustls::crypto::ring::default_provider();
    let mut groups: Vec<&'static dyn SupportedKxGroup> = vec![X25519MLKEM768];
    groups.extend(provider.kx_groups.iter().copied());
    provider.kx_groups = groups;
    provider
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
            let config = rustls::ClientConfig::builder_with_provider(Arc::new(crypto_provider()))
                .with_safe_default_protocol_versions()
                .expect("the ring provider supports the default TLS versions")
                .with_root_certificates(roots)
                .with_no_client_auth();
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
        let (cl_group, cl_share) = client.hybrid_component().unwrap();
        assert_eq!(cl_group, NamedGroup::X25519);
        assert_eq!(cl_share, &client.pub_key()[ML_KEM_768_EK_LEN..]);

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
        let mut provider = rustls::crypto::ring::default_provider();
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
        let client_config =
            rustls::ClientConfig::builder_with_provider(Arc::new(crypto_provider()))
                .with_safe_default_protocol_versions()
                .unwrap()
                .with_root_certificates(roots)
                .with_no_client_auth();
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
        // A server without the hybrid (rustls ring default) picks X25519 from the
        // same ClientHello.
        let (server, cert) = server_config(rustls::crypto::ring::default_provider().kx_groups);
        assert_eq!(handshake(server, cert), NamedGroup::X25519);
    }
}
