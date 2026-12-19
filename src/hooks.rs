//! Bounded HTTP header hooks. No eval, I/O, loops, or access to host objects.
use crate::rewrite::{RewriteAction, RewriteConfig};
use std::{
    io,
    pin::Pin,
    task::{Context, Poll, ready},
};
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
const LIMIT: usize = 32768;

#[derive(Clone)]
pub struct Op {
    condition: Option<String>,
    name: String,
    value: Option<String>,
}

fn allowed(name: &str) -> bool {
    http::header::HeaderName::from_bytes(name.as_bytes()).is_ok()
        && !matches!(
            name.to_ascii_lowercase().as_str(),
            "content-length"
                | "transfer-encoding"
                | "connection"
                | "proxy-connection"
                | "te"
                | "expect"
                | "trailer"
                | "upgrade"
                | "host"
                | "proxy-authorization"
                | "proxy-authenticate"
                | "content-encoding"
                | "content-range"
        )
}
impl Op {
    fn parse(line: &str, response: bool) -> Option<Self> {
        let (condition, line) = if let Some(t) = line.strip_prefix("if ") {
            let (check, cmd) = t.split_once(' ')?;
            let check = check.strip_prefix(if response { "status=" } else { "method=" })?;
            if response {
                http::StatusCode::from_bytes(check.as_bytes()).ok()?;
            } else {
                http::Method::from_bytes(check.as_bytes()).ok()?;
            }
            (Some(check.into()), cmd.trim_start())
        } else {
            (None, line)
        };
        let (name, value) = if let Some(s) = line.strip_prefix("set ") {
            let (name, val) = s.split_once(':')?;
            let val = val.trim();
            http::HeaderValue::from_str(val).ok()?;
            (name.trim(), Some(val.to_string()))
        } else {
            (line.strip_prefix("delete ")?.trim(), None)
        };
        if !allowed(name) {
            return None;
        }
        Some(Self {
            condition,
            name: name.into(),
            value,
        })
    }
}
pub struct Program {
    response: bool,
    ops: Vec<Op>,
    matcher: regex::Regex,
}
pub fn compile(cfg: &RewriteConfig) -> Option<Vec<Program>> {
    let mut result = vec![];
    let mut count = 0;
    for item in cfg.scripts.iter().filter(|x| x.enabled) {
        let response = match item.hook_type.as_str() {
            "http-request" => false,
            "http-response" => true,
            _ => return None,
        };
        if item.pattern.trim().is_empty()
            || item.pattern.len() > 2048
            || item.script.len() > 8192
            || result.len() >= 32
        {
            return None;
        }
        let matcher = regex::RegexBuilder::new(&item.pattern)
            .size_limit(256 * 1024)
            .dfa_size_limit(128 * 1024)
            .build()
            .ok()?;
        let mut ops = vec![];
        for l in item
            .script
            .lines()
            .map(str::trim)
            .filter(|l| !l.is_empty() && !l.starts_with("//"))
        {
            count += 1;
            if count > 128 {
                return None;
            }
            ops.push(Op::parse(l, response)?);
        }
        if ops.is_empty() {
            return None;
        }
        result.push(Program {
            response,
            ops,
            matcher,
        });
    }
    for h in cfg
        .header_rewrites
        .iter()
        .filter(|h| h.enabled && h.scope == "response")
    {
        if !allowed(&h.header) || result.len() >= 128 {
            return None;
        }
        let matcher = regex::RegexBuilder::new(&h.pattern)
            .size_limit(256 * 1024)
            .dfa_size_limit(128 * 1024)
            .build()
            .ok()?;
        result.push(Program {
            response: true,
            matcher,
            ops: vec![Op {
                condition: None,
                name: h.header.clone(),
                value: (h.action == "set").then(|| h.value.clone()),
            }],
        });
    }
    Some(result)
}

fn apply(head: &mut Vec<u8>, ops: &[Op], response: bool) -> bool {
    if ops.is_empty() {
        return true;
    }
    let Some(first) = head.split(|b| *b == b'\r').next() else {
        return false;
    };
    let Ok(start) = std::str::from_utf8(first) else {
        return false;
    };
    let token = start
        .split_ascii_whitespace()
        .nth(usize::from(response))
        .unwrap_or("")
        .to_owned();
    for op in ops {
        if op.condition.as_ref().is_some_and(|s| *s != token) {
            continue;
        }
        let mut result = Vec::with_capacity(head.len());
        for (i, line) in head.split(|b| *b == b'\n').enumerate() {
            let Some(line) = line.strip_suffix(b"\r") else {
                return false;
            };
            if line.is_empty() {
                break;
            }
            if i > 0 {
                let Some(n) = line.iter().position(|c| *c == b':') else {
                    return false;
                };
                if line[..n].eq_ignore_ascii_case(op.name.as_bytes()) {
                    continue;
                }
            }
            result.extend_from_slice(line);
            result.extend_from_slice(b"\r\n");
        }
        if let Some(v) = &op.value {
            result.extend_from_slice(format!("{}: {}\r\n", op.name, v).as_bytes());
        }
        result.extend_from_slice(b"\r\n");
        if result.len() > LIMIT {
            return false;
        }
        *head = result;
    }
    true
}
pub fn run(programs: &[Program], url: &str, head: &mut Vec<u8>) -> RewriteAction {
    let mut reply = vec![];
    for p in programs.iter().filter(|p| p.matcher.is_match(url)) {
        if p.response {
            reply.extend_from_slice(&p.ops);
        } else if !apply(head, &p.ops, false) {
            return RewriteAction::Respond {
                status: 431,
                headers: vec![],
                body: vec![],
            };
        }
    }
    RewriteAction::Pass(reply)
}

/// Delay only the first final response header. Interim messages (100 Continue)
/// are released immediately so a client can send its body.
pub struct Filter<T> {
    inner: T,
    ops: Vec<Op>,
    pending: Vec<u8>,
    offset: usize,
    ready: usize,
    done: bool,
}
impl<T> Filter<T> {
    pub fn new(inner: T, ops: Vec<Op>) -> Self {
        Self {
            inner,
            ops,
            pending: vec![],
            offset: 0,
            ready: 0,
            done: false,
        }
    }
}
impl<T: AsyncRead + Unpin> AsyncRead for Filter<T> {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        if buf.remaining() == 0 {
            return Poll::Ready(Ok(()));
        }
        loop {
            if this.ready > this.offset {
                let end = this.ready.min(this.offset + buf.remaining());
                buf.put_slice(&this.pending[this.offset..end]);
                this.offset = end;
                if end == this.ready {
                    this.pending.drain(..end);
                    this.ready = 0;
                    this.offset = 0;
                    if this.done {
                        this.pending = vec![];
                        this.ops = vec![];
                    }
                }
                return Poll::Ready(Ok(()));
            }
            if this.done {
                return Pin::new(&mut this.inner).poll_read(cx, buf);
            }
            if let Some(pos) = this.pending.windows(4).position(|w| w == b"\r\n\r\n") {
                let end = pos + 4;
                let mut headers = [httparse::EMPTY_HEADER; 128];
                let mut r = httparse::Response::new(&mut headers);
                if end > LIMIT
                    || !matches!(
                        r.parse(&this.pending[..end]),
                        Ok(httparse::Status::Complete(_))
                    )
                {
                    return Poll::Ready(Err(io::ErrorKind::InvalidData.into()));
                }
                let code = r.code.unwrap_or(0);
                if (100..200).contains(&code) && code != 101 {
                    this.ready = end;
                } else {
                    let rest = this.pending.split_off(end);
                    if !apply(&mut this.pending, &this.ops, true) {
                        return Poll::Ready(Err(io::ErrorKind::InvalidData.into()));
                    }
                    this.pending.extend_from_slice(&rest);
                    this.ready = this.pending.len();
                    this.done = true;
                }
                continue;
            }
            if this.pending.len() >= LIMIT {
                return Poll::Ready(Err(io::ErrorKind::InvalidData.into()));
            }
            let mut block = [0u8; 4096];
            let mut rd = ReadBuf::new(&mut block);
            ready!(Pin::new(&mut this.inner).poll_read(cx, &mut rd))?;
            if rd.filled().is_empty() {
                return Poll::Ready(Err(io::ErrorKind::UnexpectedEof.into()));
            }
            this.pending.extend_from_slice(rd.filled());
        }
    }
}
impl<T: AsyncWrite + Unpin> AsyncWrite for Filter<T> {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.inner).poll_write(cx, buf)
    }
    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_flush(cx)
    }
    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_shutdown(cx)
    }
}
#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::AsyncReadExt;
    #[test]
    fn restricted() {
        for line in [
            "set Content-Length: 5",
            "delete Host",
            "exec foo",
            "set X: a\r\nb",
            "if status=200 delete X",
        ] {
            assert!(Op::parse(line, false).is_none());
        }
        assert!(Op::parse("if method=GET set X: 1", false).is_some());
    }
    #[tokio::test]
    async fn interim_body() {
        let data = b"HTTP/1.1 100 Continue\r\n\r\nHTTP/1.1 200 OK\r\nX: a\r\n\r\n\xff\x00";
        let mut filter = Filter::new(
            &data[..],
            vec![Op::parse("if status=200 set X: b", true).unwrap()],
        );
        let mut out = vec![];
        filter.read_to_end(&mut out).await.unwrap();
        assert_eq!(
            out,
            b"HTTP/1.1 100 Continue\r\n\r\nHTTP/1.1 200 OK\r\nX: b\r\n\r\n\xff\x00"
        );
    }
}
