//! Verified local SMTP TLS and optional relay certificate chain.
use crate::TransportError;
use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::crypto::{ring, verify_tls12_signature, verify_tls13_signature};
use rustls::pki_types::{CertificateDer, PrivateKeyDer, ServerName, UnixTime, pem::PemObject};
use rustls::{ClientConfig, DigitallySignedStruct, RootCertStore, ServerConfig, SignatureScheme};
use std::{
    borrow::Cow,
    fs::{self, File},
    io::BufReader,
    sync::{Arc, LazyLock},
};
use tokio_rustls::{TlsAcceptor, TlsConnector, rustls};

fn certs(path: &str) -> Result<Vec<CertificateDer<'static>>, TransportError> {
    let reader = BufReader::new(File::open(path).map_err(TransportError::temporary)?);
    let chain = CertificateDer::pem_reader_iter(reader)
        .collect::<Result<Vec<_>, _>>()
        .map_err(TransportError::temporary)?;
    if chain.is_empty() {
        return Err(TransportError::temporary("expected a PEM certificate"));
    }
    Ok(chain)
}

// OpenSSL also accepts the historical X509 CERTIFICATE label. Keep the original
// pairing so that a mismatched end marker still stops the trust bundle scan.
fn openssl_ca_labels(pem: &[u8]) -> Cow<'_, [u8]> {
    const LEGACY: &[u8] = b"X509 CERTIFICATE";
    if !pem.windows(LEGACY.len()).any(|s| s == LEGACY) {
        return Cow::Borrowed(pem);
    }
    let mut normalized = Vec::with_capacity(pem.len());
    let mut expected_end: Option<&[u8]> = None;
    for line in pem.split_inclusive(|b| matches!(*b, b'\r' | b'\n')) {
        match line.trim_ascii_end() {
            b"-----BEGIN X509 CERTIFICATE-----" => {
                expected_end = Some(b"-----END X509 CERTIFICATE-----");
                normalized.extend_from_slice(b"-----BEGIN CERTIFICATE-----\n");
            }
            b"-----BEGIN CERTIFICATE-----" => {
                expected_end = Some(b"-----END CERTIFICATE-----");
                normalized.extend_from_slice(line);
            }
            marker if expected_end.is_some() && marker.starts_with(b"-----END ") => {
                if expected_end.take() != Some(marker) {
                    break;
                }
                normalized.extend_from_slice(b"-----END CERTIFICATE-----\n");
            }
            _ => normalized.extend_from_slice(line),
        }
    }
    Cow::Owned(normalized)
}

// OpenSSL reads each PEM certificate in sequence. A malformed certificate
// ends the scan, but certificates preceding it still contribute to trust.
fn trust_bundle(pem: &[u8]) -> (Vec<CertificateDer<'static>>, bool) {
    let mut certs = Vec::new();
    let pem = openssl_ca_labels(pem);
    for item in CertificateDer::pem_slice_iter(&pem) {
        let Ok(cert) = item else {
            return (certs, false);
        };
        if RootCertStore::empty().add(cert.as_ref().into()).is_err() {
            return (certs, false);
        }
        certs.push(cert);
    }
    (certs, true)
}

static EXTRA_CA: LazyLock<Vec<CertificateDer<'static>>> = LazyLock::new(|| {
    let Some(path) = std::env::var_os("NODE_EXTRA_CA_CERTS").filter(|p| !p.is_empty()) else {
        return Vec::new();
    };
    let Ok(pem) = fs::read(path) else {
        eprintln!("[TLS] Could not read NODE_EXTRA_CA_CERTS");
        return Vec::new();
    };
    let (certs, complete) = trust_bundle(&pem);
    if !complete {
        eprintln!("[TLS] Stopped reading NODE_EXTRA_CA_CERTS at a malformed certificate");
    }
    certs
});

/// Capture the process startup setting before the application loads its dotenv file.
pub fn load_extra_ca_certs() {
    LazyLock::force(&EXTRA_CA);
}

/// Build HTTPS clients with normal peer verification and the startup extra roots.
pub fn http_client_builder() -> Result<reqwest::ClientBuilder, TransportError> {
    let mut builder = reqwest::Client::builder();
    for cert in EXTRA_CA.iter() {
        let root = reqwest::Certificate::from_der(cert).map_err(TransportError::temporary)?;
        builder = builder.add_root_certificate(root);
    }
    Ok(builder)
}

pub(crate) fn acceptor(
    cert: Option<&str>,
    key: Option<&str>,
    ca: Option<&str>,
) -> Result<Option<TlsAcceptor>, TransportError> {
    let ca = ca.map(certs).transpose()?;
    let cert = cert.map(certs).transpose()?;
    let key = key
        .map(PrivateKeyDer::from_pem_file)
        .transpose()
        .map_err(TransportError::temporary)?;
    let (Some(mut chain), Some(key)) = (cert, key) else {
        return Ok(None);
    };
    if let Some(extra) = ca {
        chain.extend(extra);
    }
    let config = ServerConfig::builder_with_provider(Arc::new(ring::default_provider()))
        .with_safe_default_protocol_versions()
        .map_err(TransportError::temporary)?
        .with_no_client_auth()
        .with_single_cert(chain, key)
        .map_err(TransportError::temporary)?;
    Ok(Some(TlsAcceptor::from(Arc::new(config))))
}

// LOCAL_MAIL_TLS_REJECT_UNAUTHORIZED=false explicitly skips chain/identity validation;
// signatures proving possession of the TLS peer key must still be checked.
#[derive(Debug)]
struct UnverifiedPeer;

impl ServerCertVerifier for UnverifiedPeer {
    fn verify_server_cert(
        &self,
        _: &CertificateDer<'_>,
        _: &[CertificateDer<'_>],
        _: &ServerName<'_>,
        _: &[u8],
        _: UnixTime,
    ) -> Result<ServerCertVerified, rustls::Error> {
        Ok(ServerCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        msg: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        verify_tls12_signature(
            msg,
            cert,
            dss,
            &ring::default_provider().signature_verification_algorithms,
        )
    }

    fn verify_tls13_signature(
        &self,
        msg: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        verify_tls13_signature(
            msg,
            cert,
            dss,
            &ring::default_provider().signature_verification_algorithms,
        )
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        ring::default_provider()
            .signature_verification_algorithms
            .supported_schemes()
    }
}

pub(crate) fn connector(verify: bool, ca: Option<&str>) -> Result<TlsConnector, TransportError> {
    let mut roots = RootCertStore::empty();
    let configured = ca
        .map(fs::read)
        .transpose()
        .map_err(TransportError::temporary)?;
    if let Some(pem) = configured.filter(|pem| !pem.is_empty()) {
        roots.add_parsable_certificates(trust_bundle(&pem).0);
    } else if verify {
        roots.add_parsable_certificates(rustls_native_certs::load_native_certs().certs);
        roots.add_parsable_certificates(EXTRA_CA.iter().cloned());
    }
    let builder = ClientConfig::builder_with_provider(Arc::new(ring::default_provider()))
        .with_safe_default_protocol_versions()
        .map_err(TransportError::temporary)?;
    let config = if verify {
        builder.with_root_certificates(roots).with_no_client_auth()
    } else {
        builder
            .dangerous()
            .with_custom_certificate_verifier(Arc::new(UnverifiedPeer))
            .with_no_client_auth()
    };
    Ok(TlsConnector::from(Arc::new(config)))
}
