//! Lab-only DoQ listener in the same network namespace as a CoreDNS authority.
//! Certificate serving uses Hickory's QUIC server and Rustls. Each DNS message
//! is forwarded unchanged over loopback TCP to CoreDNS; no recursive resolution,
//! client-verification bypass or DNS-record rewriting happens here.

use std::{error::Error, sync::Arc};

use hickory_net::{proto::op::Message, quic::{QuicServer, QuicStream}, tls::default_provider};
use rustls::{pki_types::{CertificateDer, PrivateKeyDer, pem::PemObject}, ServerConfig};
use tokio::{io::{AsyncReadExt, AsyncWriteExt}, net::{TcpStream, UdpSocket}};

type Result<T> = std::result::Result<T, Box<dyn Error + Send + Sync>>;

async fn respond(mut stream: QuicStream) -> Result<()> {
    // receive() decodes a DNS response; an authority must read query bytes.
    let request = stream.receive_bytes().await?;
    if Message::from_vec(&request)?.id != 0 {
        return Err("DoQ queries must use message ID zero".into());
    }
    let mut backend = TcpStream::connect("127.0.0.1:53").await?;
    backend.write_u16(u16::try_from(request.len())?).await?;
    backend.write_all(&request).await?;
    let length = backend.read_u16().await?;
    let mut response = vec![0; usize::from(length)];
    backend.read_exact(&mut response).await?;
    stream.send(Message::from_vec(&response)?).await?;
    stream.finish().await?;
    Ok(())
}

#[tokio::main]
async fn main() -> Result<()> {
    let arguments: Vec<_> = std::env::args().collect();
    if arguments.len() != 3 {
        return Err("usage: doq-authority CERT.pem KEY.pem".into());
    }
    let certificates = CertificateDer::pem_file_iter(&arguments[1])?
        .collect::<std::result::Result<Vec<_>, _>>()?;
    let key = PrivateKeyDer::from_pem_file(&arguments[2])?;
    let mut config = ServerConfig::builder_with_provider(Arc::new(default_provider()))
        .with_protocol_versions(&[&rustls::version::TLS13])?
        .with_no_client_auth().with_single_cert(certificates, key)?;
    config.alpn_protocols = vec![b"doq".to_vec()];
    let socket = UdpSocket::bind("0.0.0.0:853").await?;
    let mut server = QuicServer::with_socket_and_tls_config(socket, Arc::new(config))?;
    eprintln!("DoQ authority listening on UDP 853; CoreDNS backend on loopback TCP 53");
    loop {
        match server.next().await {
            Ok(Some((mut streams, _))) => {
                tokio::spawn(async move {
                    while let Some(Ok(stream)) = streams.next().await {
                        tokio::spawn(async move {
                            if let Err(error) = respond(stream).await {
                                eprintln!("DNS stream failed: {error}");
                            }
                        });
                    }
                });
            }
            Ok(None) => return Ok(()),
            // Invalid-client/aborted handshakes must not stop this authority.
            Err(error) => eprintln!("QUIC handshake failed: {error}"),
        }
    }
}
