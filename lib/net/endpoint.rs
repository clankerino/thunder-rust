//! QUIC client/server endpoint setup and TLS configuration.

use std::{collections::HashSet, net::SocketAddr, sync::Arc};

use quinn::{ClientConfig, Endpoint, ServerConfig};

use crate::net::{IpFamilies, error};

/// Dummy certificate verifier that treats any certificate other than our own
/// server certificate as valid.
/// NOTE, such verification is vulnerable to MITM attacks, but convenient for testing.
#[derive(Debug)]
struct SkipServerVerification {
    own_server_cert: Vec<u8>,
}

impl SkipServerVerification {
    fn new(own_server_cert: Vec<u8>) -> Arc<Self> {
        Arc::new(Self { own_server_cert })
    }
}

impl rustls::client::danger::ServerCertVerifier for SkipServerVerification {
    fn verify_server_cert(
        &self,
        end_entity: &rustls::pki_types::CertificateDer,
        _intermediates: &[rustls::pki_types::CertificateDer],
        _server_name: &rustls::pki_types::ServerName,
        _ocsp_response: &[u8],
        _now: rustls::pki_types::UnixTime,
    ) -> Result<rustls::client::danger::ServerCertVerified, rustls::Error> {
        if end_entity.as_ref() == self.own_server_cert.as_slice() {
            tracing::debug!("refusing self-connection");
            return Err(rustls::Error::InvalidCertificate(
                rustls::CertificateError::ApplicationVerificationFailure,
            ));
        }
        Ok(rustls::client::danger::ServerCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &rustls::pki_types::CertificateDer<'_>,
        dss: &rustls::DigitallySignedStruct,
    ) -> Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error>
    {
        rustls::crypto::verify_tls12_signature(
            message,
            cert,
            dss,
            &rustls::crypto::ring::default_provider()
                .signature_verification_algorithms,
        )
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &rustls::pki_types::CertificateDer<'_>,
        dss: &rustls::DigitallySignedStruct,
    ) -> Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error>
    {
        rustls::crypto::verify_tls13_signature(
            message,
            cert,
            dss,
            &rustls::crypto::ring::default_provider()
                .signature_verification_algorithms,
        )
    }

    fn supported_verify_schemes(&self) -> Vec<rustls::SignatureScheme> {
        rustls::crypto::ring::default_provider()
            .signature_verification_algorithms
            .supported_schemes()
    }
}

fn configure_client(
    own_server_cert: Vec<u8>,
) -> Result<ClientConfig, error::ConfigureClient> {
    let crypto_provider = Arc::new(rustls::crypto::ring::default_provider());
    let crypto = rustls::ClientConfig::builder_with_provider(crypto_provider)
        .with_safe_default_protocol_versions()
        .map_err(error::configure_client::Inner::Rustls)?
        .dangerous()
        .with_custom_certificate_verifier(SkipServerVerification::new(
            own_server_cert,
        ))
        .with_no_client_auth();
    let client_config =
        quinn::crypto::rustls::QuicClientConfig::try_from(crypto)?;
    Ok(ClientConfig::new(Arc::new(client_config)))
}

/// Returns default server configuration along with its certificate.
fn configure_server(
    mut server_names: HashSet<String>,
) -> Result<(ServerConfig, Vec<u8>), error::Error> {
    server_names.insert("localhost".to_owned());
    let server_names = Vec::from_iter(server_names);
    let cert_key = rcgen::generate_simple_self_signed(server_names)?;
    let keypair_der = cert_key.key_pair.serialize_der();
    let priv_key = rustls::pki_types::PrivateKeyDer::Pkcs8(keypair_der.into());
    let cert_der = cert_key.cert.der().to_vec();
    let cert_chain = vec![cert_key.cert.into()];

    let mut server_config =
        ServerConfig::with_single_cert(cert_chain, priv_key)?;
    let transport_config = Arc::get_mut(&mut server_config.transport).unwrap();
    transport_config.max_concurrent_uni_streams(1_u8.into());

    Ok((server_config, cert_der))
}

pub(in crate::net) fn bind_server_endpoint(
    bind_addr: SocketAddr,
    server_names: HashSet<String>,
) -> Result<(Endpoint, Vec<u8>, IpFamilies), error::Error> {
    let (server_config, server_cert) = configure_server(server_names)?;
    tracing::info!("creating server endpoint: binding to {bind_addr}");
    let socket =
        std::net::UdpSocket::bind(bind_addr).map_err(error::Error::Quinn)?;
    let local_addr = socket.local_addr().map_err(error::Error::Quinn)?;
    let ip_families = match local_addr {
        SocketAddr::V4(_) => IpFamilies::Ipv4Only,
        SocketAddr::V6(v6) => {
            if v6.ip().is_unspecified()
                && !socket2::SockRef::from(&socket)
                    .only_v6()
                    .map_err(error::Error::Quinn)?
            {
                IpFamilies::DualStack
            } else {
                IpFamilies::Ipv6Only
            }
        }
    };
    let runtime = quinn::default_runtime().ok_or_else(|| {
        error::Error::Quinn(std::io::Error::other("no async runtime found"))
    })?;
    let mut endpoint = Endpoint::new(
        quinn::EndpointConfig::default(),
        Some(server_config),
        socket,
        runtime,
    )
    .map_err(error::Error::Quinn)?;
    let client_cfg = configure_client(server_cert.clone())?;
    endpoint.set_default_client_config(client_cfg);
    Ok((endpoint, server_cert, ip_families))
}

/// Constructs a QUIC endpoint configured to listen for incoming connections on a certain address
/// and port.
///
/// ## Returns
///
/// - a stream of incoming QUIC connections
/// - server certificate serialized into DER format
pub fn make_server_endpoint(
    bind_addr: SocketAddr,
    server_names: HashSet<String>,
) -> Result<(Endpoint, Vec<u8>), error::Error> {
    let (endpoint, server_cert, _ip_families): (_, _, IpFamilies) =
        bind_server_endpoint(bind_addr, server_names)?;
    Ok((endpoint, server_cert))
}
