//! Framing is handled by hyper. Only opted-in text messages enter the decoder.
use crate::{
    hooks::{self, Op},
    rewrite::{RewriteAction, RewriteEngine},
    target::Target,
};
use async_compression::tokio::bufread::{
    BrotliDecoder, BrotliEncoder, GzipDecoder, GzipEncoder, ZlibDecoder, ZlibEncoder,
};
use bytes::Bytes;
use futures_util::{TryStreamExt, stream};
use http::{HeaderMap, Request, Response, Version};
use http_body_util::{BodyExt, Full, StreamBody, combinators::UnsyncBoxBody};
use hyper::body::{Body as _, Frame, Incoming};
use hyper_util::rt::{TokioExecutor, TokioIo};
use std::{io, pin::Pin, sync::Arc};
use tokio::io::{AsyncBufReadExt, AsyncRead, AsyncReadExt, AsyncWrite, BufReader};
use tokio_util::io::StreamReader;

type Body = UnsyncBoxBody<Bytes, io::Error>;
type Reader = Pin<Box<dyn AsyncRead + Send>>;
pub const MAX_TEXT: usize = 1024 * 1024;
const RECORD: usize = 128 * 1024;
static STREAM_SLOTS: tokio::sync::Semaphore = tokio::sync::Semaphore::const_new(8);
static SLOTS: tokio::sync::Semaphore = tokio::sync::Semaphore::const_new(8);
fn invalid() -> io::Error {
    io::ErrorKind::InvalidData.into()
}
fn full(data: Vec<u8>) -> Body {
    Full::new(Bytes::from(data))
        .map_err(|never| match never {})
        .boxed_unsync()
}

async fn change(
    headers: &mut HeaderMap,
    body: Incoming,
    ops: &[Op],
    response: bool,
    token: String,
) -> io::Result<Body> {
    let stream_mode = hooks::mode(ops, response);
    if stream_mode.is_none() || body.is_end_stream() || matches!(token.as_str(), "204" | "304") {
        return Ok(body.map_err(|_| invalid()).boxed_unsync());
    }
    if headers.contains_key("content-range")
        || headers.get_all("content-type").iter().count() > 1
        || headers.get_all("content-encoding").iter().count() > 1
    {
        return Err(invalid());
    }
    let mime = headers
        .get("content-type")
        .and_then(|s| s.to_str().ok())
        .unwrap_or("")
        .split(';')
        .next()
        .unwrap_or("")
        .trim()
        .to_ascii_lowercase();
    if !mime.starts_with("text/")
        && !mime.ends_with("+json")
        && !matches!(
            mime.as_str(),
            "application/json" | "application/x-ndjson" | "application/ndjson"
        )
    {
        return Err(invalid());
    }
    let streaming = stream_mode == Some(true)
        || matches!(
            mime.as_str(),
            "text/event-stream" | "application/x-ndjson" | "application/ndjson"
        );
    let permit = if streaming { &STREAM_SLOTS } else { &SLOTS }
        .try_acquire()
        .map_err(|_| io::Error::other("rewrite busy"))?;
    let coding = headers
        .get("content-encoding")
        .map(|s| s.to_str().map_err(|_| invalid()))
        .transpose()?
        .unwrap_or("identity")
        .trim()
        .to_ascii_lowercase();
    let raw = StreamReader::new(body.into_data_stream().map_err(|_| invalid()));
    let mut reader: Reader = match coding.as_str() {
        "identity" => Box::pin(raw),
        "gzip" => {
            let mut decoder = GzipDecoder::new(raw);
            decoder.multiple_members(true);
            Box::pin(decoder)
        }
        "deflate" => Box::pin(ZlibDecoder::new(raw)),
        "br" => Box::pin(BrotliDecoder::new(raw)),
        _ => return Err(invalid()),
    };
    for name in [
        "content-length",
        "content-md5",
        "etag",
        "digest",
        "content-digest",
        "repr-digest",
        "accept-ranges",
    ] {
        headers.remove(name);
    }
    if streaming
    {
        // Demand-driven reads. Preserve CRLF and blank event separators. No vector of previous records.
        headers.remove("content-encoding");
        let ops = ops.to_vec();
        let frames = stream::try_unfold(
            (BufReader::new(reader), permit),
            move |(mut input, permit)| {
                let ops = ops.clone();
                let token = token.clone();
                async move {
                    let mut line = Vec::new();
                    let n = (&mut input)
                        .take((RECORD + 1) as u64)
                        .read_until(b'\n', &mut line)
                        .await?;
                    if n == 0 {
                        return Ok::<_, io::Error>(None);
                    }
                    if n > RECORD {
                        return Err(invalid());
                    }
                    let ending = if line.ends_with(b"\r\n") {
                        "\r\n"
                    } else if line.ends_with(b"\n") {
                        "\n"
                    } else {
                        ""
                    };
                    line.truncate(n - ending.len());
                    let mut text = String::from_utf8(line).map_err(|_| invalid())?;
                    if !text.is_empty() {
                        text = hooks::blocking(move||hooks::body(&ops,response,&token,text)).await?.ok_or_else(invalid)?;
                    }
                    text.push_str(ending);
                    if text.len() > RECORD {
                        return Err(invalid());
                    }
                    Ok(Some((Frame::data(Bytes::from(text)), (input, permit))))
                }
            },
        );
        return Ok(StreamBody::new(frames).boxed_unsync());
    }
    let mut bytes = Vec::new();
    (&mut reader)
        .take((MAX_TEXT + 1) as u64)
        .read_to_end(&mut bytes)
        .await?;
    if bytes.len() > MAX_TEXT {
        return Err(invalid());
    }
    let text = String::from_utf8(bytes).map_err(|_| invalid())?;
    let owned=ops.to_vec();
    let out = hooks::blocking(move||hooks::body(&owned,response,&token,text)).await?
        .ok_or_else(invalid)?
        .into_bytes();
    let mut encoded = Vec::new();
    match coding.as_str() {
        "gzip" => {
            GzipEncoder::new(out.as_slice())
                .read_to_end(&mut encoded)
                .await?;
        }
        "deflate" => {
            ZlibEncoder::new(out.as_slice())
                .read_to_end(&mut encoded)
                .await?;
        }
        "br" => {
            BrotliEncoder::new(out.as_slice())
                .read_to_end(&mut encoded)
                .await?;
        }
        _ => encoded = out,
    }
    headers.insert(http::header::CONTENT_LENGTH, encoded.len().into());
    Ok(full(encoded))
}

fn clean(headers: &mut HeaderMap) -> io::Result<()> {
    if headers.contains_key("upgrade")
        || headers.contains_key("expect")
        || headers.get_all("content-length").iter().count() > 1
        || (headers.contains_key("transfer-encoding") && headers.contains_key("content-length"))
    {
        return Err(invalid());
    }
    for name in [
        "connection",
        "proxy-connection",
        "proxy-authorization",
        "keep-alive",
        "te",
        "trailer",
        "transfer-encoding",
    ] {
        headers.remove(name);
    }
    Ok(())
}
fn as_head(first: &str, h: &HeaderMap) -> Vec<u8> {
    let mut head = format!("{first}\r\n").into_bytes();
    for (name, val) in h {
        head.extend_from_slice(name.as_str().as_bytes());
        head.extend_from_slice(b": ");
        head.extend_from_slice(val.as_bytes());
        head.extend_from_slice(b"\r\n");
    }
    head.extend_from_slice(b"\r\n");
    head
}
fn parse_head(head: &[u8]) -> io::Result<HeaderMap> {
    let mut headers = HeaderMap::new();
    for line in head.split(|b| *b == b'\n').skip(1) {
        let line = line.strip_suffix(b"\r").ok_or_else(invalid)?;
        if line.is_empty() {
            break;
        }
        let n = line.iter().position(|c| *c == b':').ok_or_else(invalid)?;
        headers.append(
            http::HeaderName::from_bytes(&line[..n]).map_err(|_| invalid())?,
            http::HeaderValue::from_bytes(line[n + 1..].trim_ascii()).map_err(|_| invalid())?,
        );
    }
    clean(&mut headers)?;
    Ok(headers)
}

enum Origin {
    One(tokio::sync::Mutex<hyper::client::conn::http1::SendRequest<Body>>),
    Two(hyper::client::conn::http2::SendRequest<Body>),
}
impl Origin {
    async fn connect<B: AsyncRead + AsyncWrite + Send + Unpin + 'static>(
        io: B,
        h2: bool,
    ) -> io::Result<Self> {
        if h2 {
            let (sender, conn) =
                hyper::client::conn::http2::handshake(TokioExecutor::new(), TokioIo::new(io))
                    .await
                    .map_err(|_| invalid())?;
            tokio::spawn(async move {
                let _ = conn.await;
            });
            Ok(Self::Two(sender))
        } else {
            let (sender, conn) = hyper::client::conn::http1::handshake(TokioIo::new(io))
                .await
                .map_err(|_| invalid())?;
            tokio::spawn(async move {
                let _ = conn.await;
            });
            Ok(Self::One(tokio::sync::Mutex::new(sender)))
        }
    }
    async fn handle(&self, req: Request<Incoming>, policy: &Policy) -> io::Result<Response<Body>> {
        let (mut parts, body) = req.into_parts();
        let path = parts
            .uri
            .path_and_query()
            .ok_or_else(invalid)?
            .as_str()
            .to_owned();
        if !path.starts_with('/') || parts.method == http::Method::CONNECT {
            return Err(invalid());
        }
        let method = parts.method.to_string();
        clean(&mut parts.headers)?;
        let ops = match policy {
            Policy::Plain(ops) => ops.clone(),
            Policy::Tls(engine, target) => {
                let authority = target.authority();
                let valid = |v: &str| {
                    v.eq_ignore_ascii_case(&authority)
                        || (target.port() == 443 && v.eq_ignore_ascii_case(&target.host_str()))
                };
                if parts.headers.get_all("host").iter().count() > 1
                    || parts.uri.scheme_str().is_some_and(|s| s != "https")
                {
                    return Err(invalid());
                }
                let host = parts
                    .headers
                    .get("host")
                    .map(|v| v.to_str().map_err(|_| invalid()))
                    .transpose()?;
                let auth = parts.uri.authority().map(|a| a.as_str());
                if host.or(auth).is_none()
                    || host.is_some_and(|s| !valid(s))
                    || auth.is_some_and(|s| !valid(s))
                {
                    return Err(invalid());
                }
                let url = format!("https://{authority}{path}");
                let mut head = as_head(&format!("{method} {path} HTTP/1.1"), &parts.headers);
                let ops = match hooks::request(engine.clone(),url.clone(),&mut head).await? {
                    RewriteAction::Respond {
                        status,
                        headers,
                        body,
                    } => {
                        let mut builder = Response::builder().status(status);
                        for (k, v) in headers {
                            builder = builder.header(k, v)
                        }
                        return builder
                            .body(full(if method == "HEAD" { vec![] } else { body }))
                            .map_err(|_| invalid());
                    }
                    RewriteAction::Pass(ops) => ops,
                };
                parts.headers = parse_head(&head)?;
                parts.headers.insert(
                    http::header::HOST,
                    authority.parse().map_err(|_| invalid())?,
                );
                if matches!(self, Self::Two(_)) {
                    parts.uri = url.parse().map_err(|_| invalid())?;
                }
                ops
            }
        };
        let is_head = method == "HEAD";
        let body = change(&mut parts.headers, body, &ops, false, method).await?;
        let response = match self {
            Self::One(lock) => {
                parts.uri = path.parse().map_err(|_| invalid())?;
                parts.version = Version::HTTP_11;
                let mut sender = lock.lock().await;
                sender.ready().await.map_err(|_| invalid())?;
                sender.send_request(Request::from_parts(parts, body)).await
            }
            Self::Two(sender) => {
                parts.version = Version::HTTP_2;
                let mut tx = sender.clone();
                tx.ready().await.map_err(|_| invalid())?;
                tx.send_request(Request::from_parts(parts, body)).await
            }
        }
        .map_err(|_| invalid())?;
        let (mut meta, body) = response.into_parts();
        let token = meta.status.as_str().to_string();
        clean(&mut meta.headers)?;
        let head = as_head(&format!("HTTP/1.1 {token} Response"), &meta.headers);
        let head = response_headers(head, &ops).await?;
        meta.headers = parse_head(&head)?;
        let body = if is_head {
            full(vec![])
        } else {
            change(&mut meta.headers, body, &ops, true, token).await?
        };
        Ok(Response::from_parts(meta, body))
    }
}
async fn response_headers(mut head: Vec<u8>, ops: &[Op]) -> io::Result<Vec<u8>> {
    let (ok, head) = if ops.iter().any(Op::is_script) {
        let owned = ops.to_vec();
        hooks::blocking(move || (hooks::apply(&mut head,&owned,true),head)).await?
    } else {
        (hooks::apply(&mut head, ops, true), head)
    };
    if ok { Ok(head) } else { Err(invalid()) }
}

#[tokio::test]
async fn plain_headers_ignore_full_script_queue() {
    let _all = hooks::SLOTS.acquire_many(4).await.unwrap();
    let raw = b"HTTP/1.1 200 OK\r\n\r\n".to_vec();
    let out = tokio::time::timeout(std::time::Duration::from_millis(100), response_headers(raw.clone(), &[])).await.unwrap().unwrap();
    assert_eq!(out,raw);
}

// Idle deadline follows traffic in either direction, including streaming replies.
pub struct Activity<T>(pub T, pub tokio::sync::watch::Sender<tokio::time::Instant>);
impl<T: AsyncRead + Unpin> AsyncRead for Activity<T> {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        buf: &mut tokio::io::ReadBuf<'_>,
    ) -> std::task::Poll<io::Result<()>> {
        let n = buf.filled().len();
        let p = Pin::new(&mut self.0).poll_read(cx, buf);
        if buf.filled().len() > n {
            self.1.send_replace(tokio::time::Instant::now());
        }
        p
    }
}
impl<T: AsyncWrite + Unpin> AsyncWrite for Activity<T> {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        buf: &[u8],
    ) -> std::task::Poll<io::Result<usize>> {
        let p = Pin::new(&mut self.0).poll_write(cx, buf);
        if matches!(p,std::task::Poll::Ready(Ok(n)) if n>0) {
            self.1.send_replace(tokio::time::Instant::now());
        }
        p
    }
    fn poll_flush(
        mut self: Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<io::Result<()>> {
        Pin::new(&mut self.0).poll_flush(cx)
    }
    fn poll_shutdown(
        mut self: Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<io::Result<()>> {
        Pin::new(&mut self.0).poll_shutdown(cx)
    }
}
pub async fn idle(rx: tokio::sync::watch::Receiver<tokio::time::Instant>) -> io::Result<()> {
    let limit = std::time::Duration::from_secs(60);
    loop {
        let deadline = *rx.borrow() + limit;
        tokio::time::sleep_until(deadline).await;
        if rx.borrow().elapsed() >= limit {
            return Err(io::ErrorKind::TimedOut.into());
        }
    }
}

pub enum Policy {
    Plain(Vec<Op>),
    Tls(RewriteEngine, Target),
}
pub async fn serve<
    A: AsyncRead + AsyncWrite + Unpin + Send,
    B: AsyncRead + AsyncWrite + Unpin + Send + 'static,
>(
    client: A,
    origin: B,
    policy: Policy,
    in_h2: bool,
    out_h2: bool,
) -> io::Result<()> {
    let sender = Arc::new(Origin::connect(origin, out_h2).await?);
    let policy = Arc::new(policy);
    let service = hyper::service::service_fn(move |request| {
        let sender = sender.clone();
        let policy = policy.clone();
        async move { sender.handle(request, &policy).await }
    });
    if in_h2 {
        hyper::server::conn::http2::Builder::new(TokioExecutor::new())
            .max_concurrent_streams(16)
            .max_header_list_size(32768)
            .serve_connection(TokioIo::new(client), service)
            .await
            .map_err(|_| invalid())
    } else {
        hyper::server::conn::http1::Builder::new()
            .keep_alive(false)
            .max_buf_size(32768)
            .serve_connection(TokioIo::new(client), service)
            .await
            .map_err(|_| invalid())
    }
}
pub async fn exchange<
    A: AsyncRead + AsyncWrite + Unpin + Send,
    B: AsyncRead + AsyncWrite + Unpin + Send + 'static,
>(
    client: &mut A,
    origin: B,
    head: Vec<u8>,
    ops: Vec<Op>,
) -> io::Result<()> {
    let (r, w) = tokio::io::split(client);
    let io = tokio::io::join(std::io::Cursor::new(head).chain(r), w);
    serve(io, origin, Policy::Plain(ops), false, false).await
}
#[tokio::test]
async fn strict_framing() {
    for header in [
        "Content-Length: 65537",
        "Content-Length: 1\r\nContent-Length: 1",
        "Transfer-Encoding: chunked",
        "Content-Encoding: gzip",
        "Content-Length: 5",
    ] {
        let head = format!("HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\n{header}\r\n\r\n");
        let (mut server, io) = tokio::io::duplex(8192);
        use tokio::io::AsyncWriteExt;
        tokio::spawn(async move {
            let mut buf = [0; 512];
            assert!(server.read(&mut buf).await.unwrap() > 0);
            server
                .write_all(format!("{head}a").as_bytes())
                .await
                .unwrap();
        });
        let Origin::One(lock) = Origin::connect(io, false).await.unwrap() else {
            unreachable!()
        };
        let result = async {
            let mut tx = lock.lock().await;
            let res = tx
                .send_request(Request::new(full(vec![])))
                .await
                .map_err(|_| invalid())?;
            let (mut parts, body) = res.into_parts();
            clean(&mut parts.headers)?;
            change(
                &mut parts.headers,
                body,
                &[hooks::Op::fixture()],
                true,
                "200".into(),
            )
            .await
        }
        .await;
        assert!(result.is_err(), "{header}");
    }
}
