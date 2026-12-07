//! TLS client configuration shared by the HTTPS API calls and the WebSocket
//! push channel, with support for private deployments:
//!
//! * default                – public CA roots (e.g. Let's Encrypt behind a proxy)
//! * `ca_file`              – trust ONLY the certificate(s)/CA in this PEM file.
//!                            A self-signed server certificate can be used directly
//!                            as its own trust anchor. Hostname/IP must match a SAN.
//! * `server_cert_sha256`   – pin the exact server certificate by SHA-256 fingerprint.
//!                            Chain, hostname and expiry are not checked (the pin is the
//!                            identity), but the TLS handshake signature still is, so only
//!                            the holder of the private key can authenticate.

use pubkey_common::{parse_fingerprint, sha256_hex_bytes};
use rustls::{
    client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier},
    crypto::{aws_lc_rs, CryptoProvider},
    pki_types::{CertificateDer, ServerName, UnixTime},
    ClientConfig, DigitallySignedStruct, Error, RootCertStore, SignatureScheme,
};
use rustls_pki_types::pem::PemObject;
use std::{path::Path, sync::Arc};

#[derive(Debug)]
struct PinVerifier {
    pin: String,
    provider: Arc<CryptoProvider>,
}

impl ServerCertVerifier for PinVerifier {
    fn verify_server_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        _intermediates: &[CertificateDer<'_>],
        _server_name: &ServerName<'_>,
        _ocsp: &[u8],
        _now: UnixTime,
    ) -> Result<ServerCertVerified, Error> {
        let got = sha256_hex_bytes(end_entity.as_ref());
        if got == self.pin {
            Ok(ServerCertVerified::assertion())
        } else {
            Err(Error::General(format!("server certificate fingerprint {got} does not match the pinned server_cert_sha256")))
        }
    }
    fn verify_tls12_signature(&self, m: &[u8], c: &CertificateDer<'_>, d: &DigitallySignedStruct) -> Result<HandshakeSignatureValid, Error> {
        rustls::crypto::verify_tls12_signature(m, c, d, &self.provider.signature_verification_algorithms)
    }
    fn verify_tls13_signature(&self, m: &[u8], c: &CertificateDer<'_>, d: &DigitallySignedStruct) -> Result<HandshakeSignatureValid, Error> {
        rustls::crypto::verify_tls13_signature(m, c, d, &self.provider.signature_verification_algorithms)
    }
    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.provider.signature_verification_algorithms.supported_schemes()
    }
}

pub fn build(ca_file: Option<&Path>, pin: Option<&str>) -> Result<ClientConfig, String> {
    let provider = Arc::new(aws_lc_rs::default_provider());
    let builder = ClientConfig::builder_with_provider(provider.clone())
        .with_safe_default_protocol_versions()
        .map_err(|e| format!("tls: {e}"))?;

    if let Some(pin) = pin {
        let pin = parse_fingerprint(pin).map_err(|e| format!("server_cert_sha256: {e}"))?;
        return Ok(builder
            .dangerous()
            .with_custom_certificate_verifier(Arc::new(PinVerifier { pin, provider }))
            .with_no_client_auth());
    }

    let mut roots = RootCertStore::empty();
    match ca_file {
        Some(path) => {
            let mut n = 0;
            for cert in CertificateDer::pem_file_iter(path).map_err(|e| format!("ca_file {}: {e}", path.display()))? {
                let cert = cert.map_err(|e| format!("ca_file {}: {e}", path.display()))?;
                roots.add(cert).map_err(|e| format!("ca_file {}: {e}", path.display()))?;
                n += 1;
            }
            if n == 0 {
                return Err(format!("ca_file {}: no certificates found", path.display()));
            }
        }
        None => roots.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned()),
    }
    Ok(builder.with_root_certificates(roots).with_no_client_auth())
}
