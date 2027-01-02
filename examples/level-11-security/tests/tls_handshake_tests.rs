#![cfg(test)]

use std::io::{Read, Write};
use std::sync::Arc;

use ed25519_dalek::SigningKey as Ed25519SigningKey;
use level_11_security::tls_signer::VaultEd25519Key;
use rcgen::{CertificateParams, KeyPair, PKCS_ED25519};
use rustls::crypto::ring;
use rustls::server::ResolvesServerCertUsingSni;
use rustls::sign::CertifiedKey;
use rustls::{ClientConfig, ClientConnection, RootCertStore, ServerConfig, ServerConnection};
use rustls_pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer, ServerName};

/// يبني شهادة X.509 ذاتية التوقيع لـ `localhost` ومفتاح `Ed25519` متطابق لتجربة مصافحة TLS 1.3 حقيقية.
fn generate_ed25519_cert_and_key(seed: [u8; 32]) -> (CertificateDer<'static>, Ed25519SigningKey) {
    // تغليف بذرة Ed25519 داخل PKCS#8 v1 القياسي (RFC 8410) لتمريرها إلى rcgen
    const ED25519_PKCS8_PREFIX: [u8; 16] = [
        0x30, 0x2e, 0x02, 0x01, 0x00, 0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x70, 0x04, 0x22, 0x04,
        0x20,
    ];
    let mut pkcs8 = Vec::with_capacity(48);
    pkcs8.extend_from_slice(&ED25519_PKCS8_PREFIX);
    pkcs8.extend_from_slice(&seed);

    let key_pair = KeyPair::from_der_and_sign_algo(
        &PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(pkcs8)),
        &PKCS_ED25519,
    )
    .expect("valid Ed25519 PKCS#8 key");
    let params = CertificateParams::new(vec!["localhost".to_string()]).expect("cert params");
    let cert = params
        .self_signed(&key_pair)
        .expect("self-signed Ed25519 cert");
    (cert.der().clone(), Ed25519SigningKey::from_bytes(&seed))
}

fn drive_tls_pair(
    client: &mut ClientConnection,
    server: &mut ServerConnection,
) -> Result<(), rustls::Error> {
    let mut buf = Vec::new();
    for _ in 0..16 {
        buf.clear();
        if client.wants_write() {
            client.write_tls(&mut buf).expect("client write_tls");
            let mut slice = buf.as_slice();
            server.read_tls(&mut slice).expect("server read_tls");
            server.process_new_packets()?;
        }
        buf.clear();
        if server.wants_write() {
            server.write_tls(&mut buf).expect("server write_tls");
            let mut slice = buf.as_slice();
            client.read_tls(&mut slice).expect("client read_tls");
            client.process_new_packets()?;
        }
        if !client.is_handshaking() && !server.is_handshaking() {
            break;
        }
    }
    Ok(())
}

#[allow(deprecated)]
fn build_server_and_client(
    cert: CertificateDer<'static>,
    signer_key: Ed25519SigningKey,
) -> (ServerConnection, ClientConnection) {
    let provider = Arc::new(ring::default_provider());
    let custom_key = Arc::new(VaultEd25519Key::new("tls-server-ed25519", signer_key));
    let certified = CertifiedKey::new(vec![cert.clone()], custom_key);

    let mut resolver = ResolvesServerCertUsingSni::new();
    resolver
        .add("localhost", certified)
        .expect("register localhost SNI cert");

    let server_cfg = ServerConfig::builder_with_provider(Arc::clone(&provider))
        .with_protocol_versions(&[&rustls::version::TLS13])
        .expect("TLS 1.3 version")
        .with_no_client_auth()
        .with_cert_resolver(Arc::new(resolver));

    let mut roots = RootCertStore::empty();
    roots.add(cert).expect("trust self-signed root");
    let client_cfg = ClientConfig::builder_with_provider(provider)
        .with_protocol_versions(&[&rustls::version::TLS13])
        .expect("TLS 1.3 version")
        .with_root_certificates(roots)
        .with_no_client_auth();

    let server = ServerConnection::new(Arc::new(server_cfg)).expect("server conn");
    let server_name = ServerName::try_from("localhost").expect("valid SNI");
    let client = ClientConnection::new(Arc::new(client_cfg), server_name).expect("client conn");
    (server, client)
}

#[test]
fn rustls_custom_vault_ed25519_signer_completes_real_tls13_handshake() {
    let (cert, signing_key) = generate_ed25519_cert_and_key([0x42u8; 32]);
    let vault_debug = format!(
        "{:?}",
        VaultEd25519Key::new("tls-server-ed25519", signing_key.clone())
    );
    assert!(vault_debug.contains("[REDACTED]"));

    let (mut server, mut client) = build_server_and_client(cert, signing_key);
    drive_tls_pair(&mut client, &mut server).expect("real TLS 1.3 handshake must succeed");
    assert!(!client.is_handshaking());
    assert!(!server.is_handshaking());
    assert_eq!(
        client.protocol_version(),
        Some(rustls::ProtocolVersion::TLSv1_3)
    );

    // تبادل رسالة تطبيقية مشفّرة عبر جلسة TLS 1.3 المكتملة
    let msg = b"hello over TLS 1.3 with real VaultEd25519Key signer";
    client
        .writer()
        .write_all(msg)
        .expect("client write app data");
    drive_tls_pair(&mut client, &mut server).expect("deliver app data");
    let mut received = vec![0u8; msg.len()];
    server
        .reader()
        .read_exact(&mut received)
        .expect("server read app data");
    assert_eq!(received.as_slice(), msg);
}

#[test]
fn rustls_custom_signer_with_mismatched_key_fails_tls13_handshake() {
    let (cert, _matching_key) = generate_ed25519_cert_and_key([0x42u8; 32]);
    let wrong_key = Ed25519SigningKey::from_bytes(&[0x99u8; 32]);
    let (mut server, mut client) = build_server_and_client(cert, wrong_key);

    let err = drive_tls_pair(&mut client, &mut server)
        .expect_err("mismatched Ed25519 signing key must fail TLS 1.3 CertificateVerify");
    assert!(
        matches!(err, rustls::Error::InvalidCertificate(_)),
        "expected InvalidCertificate error, got: {err:?}"
    );
}
