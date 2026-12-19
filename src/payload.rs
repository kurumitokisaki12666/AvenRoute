//! Bounded, one-message HTTP/1.1 text transformations for owned debug services.
use crate::hooks::{self, Op};
use std::io;
use tokio::io::{AsyncBufReadExt, AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, BufReader};

fn invalid() -> io::Error {
    io::ErrorKind::InvalidData.into()
}
static SLOTS: tokio::sync::Semaphore = tokio::sync::Semaphore::const_new(8);

async fn transform<R: AsyncRead + Unpin>(
    read: &mut R,
    head: &[u8],
    ops: &[Op],
    response: bool,
) -> io::Result<Vec<u8>> {
    let mut lines = std::str::from_utf8(head)
        .map_err(|_| invalid())?
        .split("\r\n");
    let first = lines.next().ok_or_else(invalid)?;
    let token = first
        .split_ascii_whitespace()
        .nth(usize::from(response))
        .ok_or_else(invalid)?;
    if token == "HEAD"
        || token == "CONNECT"
        || response
            && (!first.starts_with("HTTP/1.") || !matches!(token.parse::<u16>(), Ok(200..=599)))
    {
        return Err(invalid());
    }
    let mut out = format!("{first}\r\nConnection: close\r\n").into_bytes();
    let mut length = None;
    let mut text = false;
    let mut seen = false;
    for line in lines.take_while(|s| !s.is_empty()) {
        let (name, value) = line.split_once(':').ok_or_else(invalid)?;
        http::HeaderName::from_bytes(name.as_bytes()).map_err(|_| invalid())?;
        http::HeaderValue::from_str(value).map_err(|_| invalid())?;
        let val = value.trim();
        match name.to_ascii_lowercase().as_str() {
            "content-length" => {
                if length.is_some() || !val.bytes().all(|b| b.is_ascii_digit()) {
                    return Err(invalid());
                }
                length = Some(val.parse::<usize>().map_err(|_| invalid())?);
                continue;
            }
            "content-type" => {
                if seen {
                    return Err(invalid());
                }
                seen = true;
                let mime = val
                    .split(';')
                    .next()
                    .unwrap_or("")
                    .trim()
                    .to_ascii_lowercase();
                text = mime.starts_with("text/")
                    || mime == "application/json"
                    || mime.ends_with("+json");
            }
            "content-encoding" if val.eq_ignore_ascii_case("identity") => {}
            "content-encoding" | "transfer-encoding" | "content-range" | "expect" | "upgrade"
            | "trailer" | "te" => return Err(invalid()),
            "accept-encoding" | "connection" | "keep-alive" | "content-md5" | "etag" | "digest"
            | "content-digest" | "repr-digest" => continue,
            _ => {}
        }
        out.extend_from_slice(line.as_bytes());
        out.extend_from_slice(b"\r\n");
    }
    if response && length.is_none() && !matches!(token, "204" | "304") {
        return Err(invalid());
    }
    let n = length.unwrap_or_default();
    if n > 65536 || n > 0 && (!text || matches!(token, "204" | "304")) {
        return Err(invalid());
    }
    let mut bytes = vec![0; n];
    read.read_exact(&mut bytes).await?;
    if n > 0 {
        let input = String::from_utf8(bytes).map_err(|_| invalid())?;
        bytes = hooks::body(ops, response, token, input)
            .ok_or_else(invalid)?
            .into_bytes();
    }
    if length.is_some() && !matches!(token, "204" | "304") {
        out.extend_from_slice(format!("Content-Length: {}\r\n", bytes.len()).as_bytes());
    }
    out.extend_from_slice(b"\r\n");
    out.extend_from_slice(&bytes);
    Ok(out)
}
pub async fn exchange<A: AsyncRead + AsyncWrite + Unpin, B: AsyncRead + AsyncWrite + Unpin>(
    client: &mut A,
    mut origin: B,
    head: Vec<u8>,
    ops: Vec<Op>,
) -> io::Result<()> {
    let _slot = SLOTS.try_acquire().map_err(|_| invalid())?;
    let request = transform(client, &head, &ops, false).await?;
    origin.write_all(&request).await?;
    origin.flush().await?;
    let mut reader = BufReader::new(origin);
    let mut head = Vec::new();
    while !head.ends_with(b"\r\n\r\n") {
        if (&mut reader)
            .take((32768 - head.len()) as u64)
            .read_until(b'\n', &mut head)
            .await?
            == 0
        {
            return Err(invalid());
        }
    }
    if !hooks::apply(&mut head, &ops, true) {
        return Err(invalid());
    }
    let reply = transform(&mut reader, &head, &ops, true).await?;
    client.write_all(&reply).await?;
    client.shutdown().await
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
        assert!(
            transform(&mut &b"a"[..], head.as_bytes(), &[], true)
                .await
                .is_err()
        );
    }
}
