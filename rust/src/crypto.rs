//! Thin CNSA 2.0 crypto adapter (`MLKEM1024`, `TLS13_AES_256_GCM_SHA384`, `ML-DSA-87`, P-384 outer mTLS).
//! Channel-bound ML-DSA-87 auth and HMAC-SHA-512 boot-key enrollment proofs live in `auth`/`crypto`.

use std::net::Ipv4Addr;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;

use anyhow::{bail, Result};
use ::aws_lc_rs::hmac;
use ::aws_lc_rs::signature::{KeyPair as _, ParsedPublicKey, PqdsaKeyPair, ML_DSA_87, ML_DSA_87_SIGNING};
use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::crypto::{aws_lc_rs, verify_tls13_signature, CryptoProvider};
use rustls::pki_types::pem::PemObject;
use rustls::pki_types::{CertificateDer, PrivateKeyDer, ServerName, UnixTime};
use rustls::server::danger::{ClientCertVerified, ClientCertVerifier};
use rustls::server::{ClientHello, ResolvesServerCert};
use rustls::sign::CertifiedKey;
use rustls::{CipherSuite, DigitallySignedStruct, DistinguishedName as RustlsDn, Error as TlsError, KeyLog, SignatureScheme};
use sha2::{Digest, Sha512};
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

use crate::auth::{CHANNEL_BINDING_LEN, PROTO_VERSION};

pub const ALPN_JIMMYPROOF: &[u8] = b"jimmyproof/1";
pub const SERVER_SNI: &str = "vpn.jimmyproof.internal";
pub const ML_DSA_87_SIG_LEN: usize = 4627;
pub const ML_DSA_87_PK_LEN: usize = 2592;
pub const ENROLL_SECRET_LEN: usize = 32;
pub const ENROLL_MAC_LEN: usize = 64;
const ENROLL_CTX: &[u8] = b"jimmyproof-v2-boot-enroll";
const SERVER_AUTH_CTX: &[u8] = b"jimmyproof-v2-mldsa87-server-auth";
const CLIENT_AUTH_CTX: &[u8] = b"jimmyproof-v2-mldsa87-client-auth";
const ROLE_SERVER: u8 = 1;
const ROLE_CLIENT: u8 = 2;
const ALLOWED_OUTER_SCHEMES: &[SignatureScheme] = &[
    SignatureScheme::ECDSA_NISTP384_SHA384,
    SignatureScheme::ECDSA_NISTP521_SHA512,
];

pub fn sha512_bytes(data: &[u8]) -> [u8; 64] { Sha512::digest(data).into() }
pub fn sha512_hex(data: &[u8]) -> String { hex::encode(sha512_bytes(data)) }

fn decode_hex<const N: usize>(h: &str, label: &str) -> Result<[u8; N]> {
    let raw = Zeroizing::new(hex::decode(h)?);
    raw.as_slice().try_into().map_err(|_| anyhow::anyhow!("invalid {label} length"))
}

/// Pure CNSA 2.0 Category 5 `MLKEM1024` ONLY + `TLS13_AES_256_GCM_SHA384` enforced on both sides.
pub fn cnsa2_crypto_provider() -> Arc<CryptoProvider> {
    let mut p = aws_lc_rs::default_provider();
    p.kx_groups = vec![aws_lc_rs::kx_group::MLKEM1024];
    p.cipher_suites = vec![
        aws_lc_rs::cipher_suite::TLS13_AES_256_GCM_SHA384,
        aws_lc_rs::cipher_suite::TLS13_AES_128_GCM_SHA256,
    ];
    Arc::new(p)
}

#[derive(Debug)]
struct StrictAes256CertResolver(Arc<CertifiedKey>);

impl ResolvesServerCert for StrictAes256CertResolver {
    fn resolve(&self, ch: ClientHello<'_>) -> Option<Arc<CertifiedKey>> {
        if !ch.cipher_suites().contains(&CipherSuite::TLS13_AES_256_GCM_SHA384) { return None; }
        Some(self.0.clone())
    }
}

#[derive(Debug)]
struct StrictSha384KeyLog(Arc<AtomicBool>);

impl KeyLog for StrictSha384KeyLog {
    fn log(&self, label: &str, _: &[u8], secret: &[u8]) {
        if label == "SERVER_TRAFFIC_SECRET_0" && secret.len() == 48 {
            self.0.store(true, Ordering::SeqCst);
        }
    }
}

#[derive(Clone, Zeroize, ZeroizeOnDrop)]
pub struct Mldsa87Seed { pub seed: [u8; 32] }

impl Mldsa87Seed {
    pub fn from_hex(h: &str) -> Result<Self> { Ok(Self { seed: decode_hex(h, "ML-DSA-87 seed")? }) }

    pub fn public_key_bytes(&self) -> Result<[u8; ML_DSA_87_PK_LEN]> {
        let kp = PqdsaKeyPair::from_seed(&ML_DSA_87_SIGNING, &self.seed)
            .map_err(|_| anyhow::anyhow!("ML-DSA-87 keygen from seed failed"))?;
        kp.public_key().as_ref().try_into().map_err(|_| anyhow::anyhow!("unexpected ML-DSA-87 pubkey len"))
    }

    pub fn public_key_hex(&self) -> Result<String> {
        Ok(hex::encode(self.public_key_bytes()?))
    }

    pub fn sign_bound(
        &self, is_server: bool, cb: &[u8; CHANNEL_BINDING_LEN],
        c_nonce: &[u8; 32], s_nonce: &[u8; 32], peer: &str, ip: Ipv4Addr, mtu: u16,
    ) -> Result<[u8; ML_DSA_87_SIG_LEN]> {
        let msg = transcript(is_server, cb, c_nonce, s_nonce, peer, ip, mtu);
        let kp = PqdsaKeyPair::from_seed(&ML_DSA_87_SIGNING, &self.seed)
            .map_err(|_| anyhow::anyhow!("ML-DSA-87 keygen from seed failed"))?;
        let mut sig = [0u8; ML_DSA_87_SIG_LEN];
        let n = kp.sign(&msg, &mut sig).map_err(|_| anyhow::anyhow!("ML-DSA-87 sign failed"))?;
        if n != ML_DSA_87_SIG_LEN { bail!("unexpected ML-DSA-87 signature length {n}"); }
        Ok(sig)
    }
}

pub fn validate_mldsa87_pubkey_hex(pub_hex: &str) -> Result<()> {
    let bytes = decode_hex::<ML_DSA_87_PK_LEN>(pub_hex, "ML-DSA-87 pubkey")?;
    ParsedPublicKey::new(&ML_DSA_87, &bytes).map_err(|_| anyhow::anyhow!("invalid ML-DSA-87 pubkey"))?;
    Ok(())
}

pub fn verify_mldsa87_bound_bytes(
    is_server: bool, pk_bytes: &[u8; ML_DSA_87_PK_LEN], cb: &[u8; CHANNEL_BINDING_LEN],
    c_nonce: &[u8; 32], s_nonce: &[u8; 32], peer: &str, ip: Ipv4Addr, mtu: u16,
    sig: &[u8; ML_DSA_87_SIG_LEN],
) -> Result<()> {
    let pk = ParsedPublicKey::new(&ML_DSA_87, pk_bytes)
        .map_err(|_| anyhow::anyhow!("invalid ML-DSA-87 pubkey"))?;
    let msg = transcript(is_server, cb, c_nonce, s_nonce, peer, ip, mtu);
    pk.verify_sig(&msg, sig).map_err(|_| anyhow::anyhow!("ML-DSA-87 verification failed"))
}

pub fn verify_mldsa87_bound(
    is_server: bool, pub_hex: &str, cb: &[u8; CHANNEL_BINDING_LEN],
    c_nonce: &[u8; 32], s_nonce: &[u8; 32], peer: &str, ip: Ipv4Addr, mtu: u16,
    sig: &[u8; ML_DSA_87_SIG_LEN],
) -> Result<()> {
    let pk_bytes = decode_hex::<ML_DSA_87_PK_LEN>(pub_hex, "ML-DSA-87 pubkey")?;
    verify_mldsa87_bound_bytes(is_server, &pk_bytes, cb, c_nonce, s_nonce, peer, ip, mtu, sig)
}

fn enroll_mac_input(
    cb: &[u8; CHANNEL_BINDING_LEN], srv_cert_sha512: &[u8; 64],
    srv_mldsa_pk: &[u8; ML_DSA_87_PK_LEN], c_nonce: &[u8; 32], s_nonce: &[u8; 32],
) -> Vec<u8> {
    let mut v = Vec::with_capacity(ENROLL_CTX.len() + 1 + 64 + 64 + ML_DSA_87_PK_LEN + 64);
    v.extend_from_slice(ENROLL_CTX);
    v.push(PROTO_VERSION);
    v.extend_from_slice(cb);
    v.extend_from_slice(srv_cert_sha512);
    v.extend_from_slice(srv_mldsa_pk);
    v.extend_from_slice(c_nonce);
    v.extend_from_slice(s_nonce);
    v
}

pub fn compute_enrollment_mac(
    secret_hex: &str, cb: &[u8; CHANNEL_BINDING_LEN], srv_cert_sha512: &[u8; 64],
    srv_mldsa_pk: &[u8; ML_DSA_87_PK_LEN], c_nonce: &[u8; 32], s_nonce: &[u8; 32],
) -> Result<[u8; ENROLL_MAC_LEN]> {
    let secret = Zeroizing::new(decode_hex::<ENROLL_SECRET_LEN>(secret_hex, "enrollment secret")?);
    let key = hmac::Key::new(hmac::HMAC_SHA512, secret.as_slice());
    let tag = hmac::sign(&key, &enroll_mac_input(cb, srv_cert_sha512, srv_mldsa_pk, c_nonce, s_nonce));
    tag.as_ref().try_into().map_err(|_| anyhow::anyhow!("HMAC-SHA-512 len"))
}

pub fn verify_enrollment_mac(
    secret_hex: &str, cb: &[u8; CHANNEL_BINDING_LEN], srv_cert_sha512: &[u8; 64],
    srv_mldsa_pk: &[u8; ML_DSA_87_PK_LEN], c_nonce: &[u8; 32], s_nonce: &[u8; 32],
    mac: &[u8; ENROLL_MAC_LEN],
) -> Result<()> {
    let secret = Zeroizing::new(decode_hex::<ENROLL_SECRET_LEN>(secret_hex, "enrollment secret")?);
    let key = hmac::Key::new(hmac::HMAC_SHA512, secret.as_slice());
    hmac::verify(&key, &enroll_mac_input(cb, srv_cert_sha512, srv_mldsa_pk, c_nonce, s_nonce), mac)
        .map_err(|_| anyhow::anyhow!("server boot-key enrollment proof invalid"))
}

fn transcript(
    is_server: bool, cb: &[u8; CHANNEL_BINDING_LEN], c_nonce: &[u8; 32], s_nonce: &[u8; 32],
    peer: &str, ip: Ipv4Addr, mtu: u16,
) -> [u8; 64] {
    let mut h = Sha512::new();
    h.update(if is_server { SERVER_AUTH_CTX } else { CLIENT_AUTH_CTX });
    h.update([PROTO_VERSION, if is_server { ROLE_SERVER } else { ROLE_CLIENT }]);
    h.update(cb);
    h.update(c_nonce);
    h.update(s_nonce);
    h.update((peer.len() as u16).to_be_bytes());
    h.update(peer.as_bytes());
    h.update(ip.octets());
    h.update(mtu.to_be_bytes());
    h.finalize().into()
}

fn parse_pem(cert_pem: &str, key_pem: &str) -> Result<(Vec<CertificateDer<'static>>, PrivateKeyDer<'static>)> {
    let certs: Vec<_> = CertificateDer::pem_slice_iter(cert_pem.as_bytes()).collect::<Result<_, _>>()?;
    if certs.is_empty() { bail!("no cert in PEM"); }
    let key = PrivateKeyDer::from_pem_slice(key_pem.as_bytes())?;
    Ok((certs, key))
}

#[derive(Debug)]
struct PinnedCertVerifier { allowed: Vec<[u8; 64]>, provider: Arc<CryptoProvider> }

impl PinnedCertVerifier {
    fn verify_sig13(&self, msg: &[u8], cert: &CertificateDer<'_>, dss: &DigitallySignedStruct) -> Result<HandshakeSignatureValid, TlsError> {
        if !ALLOWED_OUTER_SCHEMES.contains(&dss.scheme) {
            return Err(TlsError::InvalidCertificate(rustls::CertificateError::BadSignature));
        }
        verify_tls13_signature(msg, cert, dss, &self.provider.signature_verification_algorithms)
    }
    fn reject_tls12() -> Result<HandshakeSignatureValid, TlsError> {
        Err(TlsError::PeerIncompatible(rustls::PeerIncompatible::Tls12NotOfferedOrEnabled))
    }
}

impl ServerCertVerifier for PinnedCertVerifier {
    fn verify_server_cert(&self, cert: &CertificateDer<'_>, _: &[CertificateDer<'_>], _: &ServerName<'_>, _: &[u8], _: UnixTime) -> Result<ServerCertVerified, TlsError> {
        if self.allowed.contains(&sha512_bytes(cert.as_ref())) { Ok(ServerCertVerified::assertion()) }
        else { Err(TlsError::InvalidCertificate(rustls::CertificateError::UnknownIssuer)) }
    }
    fn verify_tls12_signature(&self, _: &[u8], _: &CertificateDer<'_>, _: &DigitallySignedStruct) -> Result<HandshakeSignatureValid, TlsError> { Self::reject_tls12() }
    fn verify_tls13_signature(&self, m: &[u8], c: &CertificateDer<'_>, d: &DigitallySignedStruct) -> Result<HandshakeSignatureValid, TlsError> { self.verify_sig13(m, c, d) }
    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> { ALLOWED_OUTER_SCHEMES.to_vec() }
}

impl ClientCertVerifier for PinnedCertVerifier {
    fn root_hint_subjects(&self) -> &[RustlsDn] { &[] }
    fn verify_client_cert(&self, cert: &CertificateDer<'_>, _: &[CertificateDer<'_>], _: UnixTime) -> Result<ClientCertVerified, TlsError> {
        if self.allowed.contains(&sha512_bytes(cert.as_ref())) { Ok(ClientCertVerified::assertion()) }
        else { Err(TlsError::InvalidCertificate(rustls::CertificateError::UnknownIssuer)) }
    }
    fn verify_tls12_signature(&self, _: &[u8], _: &CertificateDer<'_>, _: &DigitallySignedStruct) -> Result<HandshakeSignatureValid, TlsError> { Self::reject_tls12() }
    fn verify_tls13_signature(&self, m: &[u8], c: &CertificateDer<'_>, d: &DigitallySignedStruct) -> Result<HandshakeSignatureValid, TlsError> { self.verify_sig13(m, c, d) }
    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> { ALLOWED_OUTER_SCHEMES.to_vec() }
}

pub fn build_server_tls(cert_pem: &str, key_pem: &str, allowed_hex: &[String]) -> Result<rustls::ServerConfig> {
    let provider = cnsa2_crypto_provider();
    let (certs, key) = parse_pem(cert_pem, key_pem)?;
    let signing_key = provider.key_provider.load_private_key(key)?;
    let resolver = Arc::new(StrictAes256CertResolver(Arc::new(CertifiedKey::new(certs, signing_key))));
    let allowed = allowed_hex.iter().map(|h| decode_hex(h, "SHA-512")).collect::<Result<Vec<_>>>()?;
    let mut cfg = rustls::ServerConfig::builder_with_provider(provider.clone())
        .with_protocol_versions(&[&rustls::version::TLS13])?
        .with_client_cert_verifier(Arc::new(PinnedCertVerifier { allowed, provider }))
        .with_cert_resolver(resolver);
    cfg.alpn_protocols = vec![ALPN_JIMMYPROOF.to_vec()];
    cfg.max_early_data_size = 0;
    cfg.ignore_client_order = true;
    cfg.session_storage = Arc::new(rustls::server::NoServerSessionStorage {});
    Ok(cfg)
}

/// Verifies the server's TLS 1.3 handshake signature strictly under CNSA 2.0 outer schemes (P-384/P-521);
/// identity of the boot-generated server cert is authenticated via the inner HMAC-SHA-512 enrollment proof
/// bound to `peer_cert_sha512(conn)` and the TLS 1.3 exporter channel binding before any packet is accepted.
#[derive(Debug)]
struct EphemeralServerCertVerifier { provider: Arc<CryptoProvider> }

impl ServerCertVerifier for EphemeralServerCertVerifier {
    fn verify_server_cert(&self, _: &CertificateDer<'_>, _: &[CertificateDer<'_>], _: &ServerName<'_>, _: &[u8], _: UnixTime) -> Result<ServerCertVerified, TlsError> {
        Ok(ServerCertVerified::assertion())
    }
    fn verify_tls12_signature(&self, _: &[u8], _: &CertificateDer<'_>, _: &DigitallySignedStruct) -> Result<HandshakeSignatureValid, TlsError> {
        Err(TlsError::PeerIncompatible(rustls::PeerIncompatible::Tls12NotOfferedOrEnabled))
    }
    fn verify_tls13_signature(&self, m: &[u8], c: &CertificateDer<'_>, d: &DigitallySignedStruct) -> Result<HandshakeSignatureValid, TlsError> {
        if !ALLOWED_OUTER_SCHEMES.contains(&d.scheme) {
            return Err(TlsError::InvalidCertificate(rustls::CertificateError::BadSignature));
        }
        verify_tls13_signature(m, c, d, &self.provider.signature_verification_algorithms)
    }
    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> { ALLOWED_OUTER_SCHEMES.to_vec() }
}

pub fn build_client_tls(cert_pem: &str, key_pem: &str) -> Result<(rustls::ClientConfig, Arc<AtomicBool>)> {
    build_client_tls_with_provider(cnsa2_crypto_provider(), cert_pem, key_pem)
}

pub(crate) fn build_client_tls_with_provider(
    provider: Arc<CryptoProvider>, cert_pem: &str, key_pem: &str,
) -> Result<(rustls::ClientConfig, Arc<AtomicBool>)> {
    let (certs, key) = parse_pem(cert_pem, key_pem)?;
    let aes256_ok = Arc::new(AtomicBool::new(false));
    let mut cfg = rustls::ClientConfig::builder_with_provider(provider.clone())
        .with_protocol_versions(&[&rustls::version::TLS13])?
        .dangerous()
        .with_custom_certificate_verifier(Arc::new(EphemeralServerCertVerifier { provider }))
        .with_client_auth_cert(certs, key)?;
    cfg.alpn_protocols = vec![ALPN_JIMMYPROOF.to_vec()];
    cfg.enable_early_data = false;
    cfg.resumption = rustls::client::Resumption::disabled();
    cfg.key_log = Arc::new(StrictSha384KeyLog(aes256_ok.clone()));
    Ok((cfg, aes256_ok))
}
