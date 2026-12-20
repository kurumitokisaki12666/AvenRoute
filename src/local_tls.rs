//! Opt-in HTTP/1.1 and HTTP/2 debug endpoint for owned origins. Never issues certificates.
use crate::{
    rewrite::{MitmConfig, RewriteEngine},
    target::Target,
};
use rustls::{
    ClientConfig, RootCertStore, ServerConfig,
    pki_types::{CertificateDer, PrivateKeyDer, pem::PemObject},
};
use std::{io, path::PathBuf, sync::Arc};
use tokio::io::{AsyncRead, AsyncWrite};
use tokio_rustls::{TlsAcceptor, TlsConnector};

#[derive(Clone)]
pub struct Endpoint(TlsAcceptor, TlsConnector);
impl Endpoint {
    pub fn load(cfg: &MitmConfig) -> Option<Self> {
        if cfg.hostnames.is_empty() || cfg.hostnames.len() > 16 {
            return None;
        }
        let dir = PathBuf::from(std::env::var_os("AVENROUTE_LOCAL_TLS")?);
        if !dir.is_absolute() {
            return None;
        }
        let read = |name: &str| {
            let file = dir.join(name);
            let meta = file.symlink_metadata().ok()?;
            if !meta.is_file() || meta.len() > 65536 {
                return None;
            }
            std::fs::read(file).ok()
        };
        let chain = CertificateDer::pem_slice_iter(&read("server.pem")?)
            .collect::<Result<Vec<_>, _>>()
            .ok()?;
        let leaf = rustls::server::ParsedCertificate::try_from(chain.first()?).ok()?;
        for authority in &cfg.hostnames {
            let dest = Target::from_authority(authority).ok()?;
            if dest.authority() != *authority || dest.ip().is_some_and(|v| !v.is_loopback()) {
                return None;
            }
            let name = rustls::pki_types::ServerName::try_from(dest.host_str()).ok()?;
            rustls::client::verify_server_name(&leaf, &name).ok()?;
        }
        let key = PrivateKeyDer::from_pem_slice(&read("server-key.pem")?).ok()?;
        let mut roots = RootCertStore::empty();
        roots
            .add(CertificateDer::from_pem_slice(&read("origin-ca.pem")?).ok()?)
            .ok()?;
        let mut server = ServerConfig::builder()
            .with_no_client_auth()
            .with_single_cert(chain, key)
            .ok()?;
        let mut client = ClientConfig::builder()
            .with_root_certificates(roots)
            .with_no_client_auth();
        server.alpn_protocols = vec![b"h2".to_vec(), b"http/1.1".to_vec()];
        client.alpn_protocols = server.alpn_protocols.clone();
        Some(Self(Arc::new(server).into(), Arc::new(client).into()))
    }
    pub async fn serve<
        A: AsyncRead + AsyncWrite + Unpin + Send,
        B: AsyncRead + AsyncWrite + Unpin + Send + 'static,
    >(
        &self,
        client: A,
        upstream: B,
        target: &Target,
        engine: &RewriteEngine,
    ) -> io::Result<()> {
        let invalid = || io::Error::from(io::ErrorKind::InvalidData);
        let downstream = self.0.accept(client).await?;
        let origin = self
            .1
            .connect(
                rustls::pki_types::ServerName::try_from(target.host_str())
                    .map_err(|_| invalid())?,
                upstream,
            )
            .await?;
        if let Some(sni) = downstream.get_ref().1.server_name()
            && !sni.eq_ignore_ascii_case(&target.host_str())
        {
            return Err(invalid());
        }
        let inbound = downstream.get_ref().1.alpn_protocol() == Some(b"h2");
        let outbound = origin.get_ref().1.alpn_protocol() == Some(b"h2");
        crate::payload::serve(
            downstream,
            origin,
            crate::payload::Policy::Tls(engine.clone(), target.clone()),
            inbound,
            outbound,
        )
        .await
    }
}
