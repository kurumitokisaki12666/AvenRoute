//! Opt-in HTTP/1.1 debug endpoint for owned origins. Never issues certificates.
use crate::{
    hooks::Filter,
    rewrite::{MitmConfig, RewriteAction, RewriteEngine},
    target::Target,
};
use rustls::{
    ClientConfig, RootCertStore, ServerConfig,
    pki_types::{CertificateDer, PrivateKeyDer, pem::PemObject},
};
use std::{io, path::PathBuf, sync::Arc};
use tokio::io::{AsyncBufReadExt, AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, BufReader};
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
        let server = ServerConfig::builder()
            .with_no_client_auth()
            .with_single_cert(chain, key)
            .ok()?;
        let client = ClientConfig::builder()
            .with_root_certificates(roots)
            .with_no_client_auth();
        Some(Self(Arc::new(server).into(), Arc::new(client).into()))
    }
    pub async fn serve<A: AsyncRead + AsyncWrite + Unpin, B: AsyncRead + AsyncWrite + Unpin>(
        &self,
        client: A,
        upstream: B,
        target: &Target,
        engine: &RewriteEngine,
    ) -> io::Result<()> {
        let invalid = || io::Error::from(io::ErrorKind::InvalidData);
        let mut downstream = BufReader::new(self.0.accept(client).await?);
        let mut origin = self
            .1
            .connect(
                rustls::pki_types::ServerName::try_from(target.host_str())
                    .map_err(|_| invalid())?,
                upstream,
            )
            .await?;
        if let Some(sni) = downstream.get_ref().get_ref().1.server_name()
            && !sni.eq_ignore_ascii_case(&target.host_str())
        {
            return Err(invalid());
        }
        let mut raw = Vec::new();
        while !raw.ends_with(b"\r\n\r\n") {
            if (&mut downstream)
                .take((32768 - raw.len()) as u64)
                .read_until(b'\n', &mut raw)
                .await?
                == 0
            {
                return Err(invalid());
            }
        }
        let mut slots = [httparse::EMPTY_HEADER; 96];
        let mut req = httparse::Request::new(&mut slots);
        if req.parse(&raw).map_err(|_| invalid())? != httparse::Status::Complete(raw.len())
            || req.version != Some(1)
        {
            return Err(invalid());
        }
        let method = req.method.ok_or_else(invalid)?;
        let path = req.path.ok_or_else(invalid)?;
        if !path.starts_with('/') || method == "CONNECT" {
            return Err(invalid());
        }
        let authority = target.authority();
        let mut head = format!("{method} {path} HTTP/1.1\r\nConnection: close\r\n").into_bytes();
        let mut host = false;
        let mut length = None;
        for h in req.headers.iter() {
            match h.name.to_ascii_lowercase().as_str() {
                "host" => {
                    if host
                        || !(h.value.eq_ignore_ascii_case(authority.as_bytes())
                            || (target.port() == 443
                                && h.value.eq_ignore_ascii_case(target.host_str().as_bytes())))
                    {
                        return Err(invalid());
                    }
                    host = true;
                }
                "transfer-encoding" | "upgrade" | "expect" | "trailer" | "te" => {
                    return Err(invalid());
                }
                "connection" | "proxy-connection" | "proxy-authorization" | "keep-alive" => {
                    continue;
                }
                "content-length" => {
                    if length.is_some() || !h.value.iter().all(u8::is_ascii_digit) {
                        return Err(invalid());
                    }
                    length = Some(
                        std::str::from_utf8(h.value)
                            .map_err(|_| invalid())?
                            .parse::<u64>()
                            .map_err(|_| invalid())?,
                    );
                }
                _ => {}
            }
            head.extend_from_slice(h.name.as_bytes());
            head.extend_from_slice(b": ");
            head.extend_from_slice(h.value);
            head.extend_from_slice(b"\r\n");
        }
        if !host {
            return Err(invalid());
        }
        head.extend_from_slice(b"\r\n");
        match engine.evaluate_http(&format!("https://{authority}{path}"), &mut head) {
            RewriteAction::Pass(ops) => {
                if crate::hooks::has_body(&ops) {
                    return crate::payload::exchange(&mut downstream, origin, head, ops).await;
                }
                origin.write_all(&head).await?;
                let n = length.unwrap_or(0);
                if tokio::io::copy(&mut (&mut downstream).take(n), &mut origin).await? != n {
                    return Err(invalid());
                }
                origin.flush().await?;
                tokio::io::copy(&mut Filter::new(origin, ops), &mut downstream).await?;
            }
            RewriteAction::Respond {
                status,
                headers,
                body,
            } => {
                let mut reply = format!(
                    "HTTP/1.1 {status} Local\r\nConnection: close\r\nContent-Length: {}\r\n",
                    body.len()
                );
                for (name, value) in headers {
                    http::HeaderValue::from_str(&value).map_err(|_| invalid())?;
                    reply.push_str(&format!("{name}: {value}\r\n"));
                }
                downstream
                    .write_all(format!("{reply}\r\n").as_bytes())
                    .await?;
                if method != "HEAD" {
                    downstream.write_all(&body).await?
                }
            }
        }
        downstream.shutdown().await
    }
}
