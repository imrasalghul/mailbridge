//! Verified local SMTP TLS and optional relay certificate chain.
use crate::TransportError;
use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::crypto::{ring, verify_tls12_signature, verify_tls13_signature};
use rustls::pki_types::{CertificateDer, PrivateKeyDer, ServerName, UnixTime, pem::PemObject};
use rustls::{ClientConfig, DigitallySignedStruct, RootCertStore, ServerConfig, SignatureScheme};
use std::{fs::File, io::BufReader, sync::Arc};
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
    if let Some(path) = ca {
        for cert in certs(path)? {
            roots.add(cert).map_err(TransportError::temporary)?;
        }
    } else if verify {
        roots.add_parsable_certificates(rustls_native_certs::load_native_certs().certs);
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
