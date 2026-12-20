//! Bounded HTTP header hooks. Scripts receive only the HTTP method or status, without host bindings.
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
    pub(crate) fn is_script(&self) -> bool { self.name.is_empty() }
    #[cfg(test)]
    pub fn fixture() -> Self {
        Self {
            condition: None,
            name: ":response-body".into(),
            value: Some("return body".into()),
        }
    }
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
impl Program {
    pub(crate) fn request_js(&self,url:&str)->bool{
        !self.response && self.matcher.is_match(url) && self.ops.iter().any(|op|op.name.is_empty())
    }
}
pub fn compile(cfg: &RewriteConfig) -> Option<Vec<Program>> {
    let mut result = vec![];
    let mut count = 0;
    for item in cfg
        .scripts
        .iter()
        .filter(|x| x.enabled && x.hook_type != "cron")
    {
        let response = match item.hook_type.as_str() {
            "http-request" => false,
            "http-response" => true,
            "request-body" | "response-body" | "request-stream" | "response-stream" => true,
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
        if let Some(source) = item.script.trim().strip_prefix("js:") {
            javascript(source, None, response)?;
            ops.push(Op {
                condition: None,
                name: if item.hook_type.ends_with("-body") || item.hook_type.ends_with("-stream") {
                    format!(":{}", item.hook_type)
                } else {
                    String::new()
                },
                value: Some(source.into()),
            });
        } else {
            if item.hook_type.ends_with("-body") || item.hook_type.ends_with("-stream") {
                return None;
            }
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

pub(crate) fn apply(head: &mut Vec<u8>, ops: &[Op], response: bool) -> bool {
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
        if op.name.starts_with(':') {
            continue;
        }
        if op.name.is_empty() {
            let Some(changes) = javascript(
                op.value.as_deref().unwrap_or_default(),
                Some(&token),
                response,
            ) else {
                return false;
            };
            if !apply(head, &changes, response) {
                return false;
            }
            continue;
        }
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

pub(crate) fn force_close(head:&mut Vec<u8>){
    let mut out=Vec::with_capacity(head.len()+20);
    for line in head.split(|b| *b==b'\n') {
        if line.trim_ascii().is_empty(){break}
        if !line.split(|b|*b==b':').next().is_some_and(|k| k.eq_ignore_ascii_case(b"connection")) {
            out.extend_from_slice(line);
            out.push(b'\n');
        }
    }
    out.extend_from_slice(b"Connection: close\r\n\r\n");
    *head=out;
}
pub(crate) static SLOTS:tokio::sync::Semaphore=tokio::sync::Semaphore::const_new(4);
pub(crate) async fn blocking<T:Send+'static>(f:impl FnOnce()->T+Send+'static)->io::Result<T>{
    let permit=tokio::time::timeout(std::time::Duration::from_millis(500),SLOTS.acquire()).await
        .map_err(|_|io::Error::new(io::ErrorKind::TimedOut,"rewrite queue busy"))?
        .map_err(io::Error::other)?;
    tokio::task::spawn_blocking(move||{let _permit=permit;f()}).await.map_err(io::Error::other)
}
pub(crate) async fn request(engine:crate::rewrite::RewriteEngine,url:String,head:&mut Vec<u8>)->io::Result<RewriteAction>{
    engine.evaluate_http(url,head).await
}
type HeaderJob=Pin<Box<dyn std::future::Future<Output=io::Result<Vec<u8>>>+Send>>;
/// Delay only the first final response header. Interim messages (100 Continue)
/// are released immediately so a client can send its body.
pub struct Filter<T> {
    job:Option<HeaderJob>,
    close:bool,
    inner: T,
    ops: Vec<Op>,
    pending: Vec<u8>,
    offset: usize,
    ready: usize,
    done: bool,
}
impl<T> Filter<T> {
    pub fn new(inner: T, ops: Vec<Op>,close:bool) -> Self {
        Self {
            inner,
            ops,
            job:None,close,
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
            if let Some(job)=&mut this.job{
                let result=ready!(job.as_mut().poll(cx));
                this.job=None;
                let mut new=result?;
                if this.close {force_close(&mut new)}
                new.append(&mut this.pending);
                this.pending=new;
                this.ready=this.pending.len();
                this.done=true;
            }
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
                    let rest=this.pending.split_off(end);
                    let mut head=std::mem::replace(&mut this.pending,rest);
                    let ops=std::mem::take(&mut this.ops);
                    if !ops.iter().any(|op|op.name.is_empty()){
                        if !apply(&mut head,&ops,true){return Poll::Ready(Err(io::ErrorKind::InvalidData.into()))}
                        if this.close {force_close(&mut head)}
                        head.append(&mut this.pending);
                        this.pending=head;
                        this.ready=this.pending.len();
                        this.done=true;
                        continue
                    }
                    this.job=Some(Box::pin(async move{
                        blocking(move||if apply(&mut head,&ops,true){Ok(head)}else{Err(io::ErrorKind::InvalidData.into())}).await?
                    }));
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
            vec![Op::parse("if status=200 set X: b", true).unwrap()],false,
        );
        let mut out = vec![];
        filter.read_to_end(&mut out).await.unwrap();
        assert_eq!(
            out,
            b"HTTP/1.1 100 Continue\r\n\r\nHTTP/1.1 200 OK\r\nX: b\r\n\r\n\xff\x00"
        );
    }
}

#[cfg(not(all(windows, target_arch = "x86_64")))]
pub(crate) fn javascript(_: &str, _: Option<&str>, _: bool) -> Option<Vec<Op>> {
    None
}

#[cfg(all(windows, target_arch = "x86_64"))]
fn execute(
    source: &str,
    token: Option<&str>,
    response: bool,
    body: Option<&str>,
) -> Option<String> {
    use rquickjs::{Context, Function, Runtime};
    use std::time::{Duration, Instant};
    if source.trim().is_empty() {
        return None;
    }
    let rt = Runtime::new().ok()?;
    rt.set_memory_limit(if body.is_some() {
        12 * 1024 * 1024
    } else {
        2 * 1024 * 1024
    });
    rt.set_max_stack_size(128 * 1024);
    let deadline = Instant::now() + Duration::from_millis(if body.is_some() { 120 } else { 30 });
    rt.set_interrupt_handler(Some(Box::new(move || Instant::now() >= deadline)));
    let context = Context::full(&rt).ok()?;
    let json = context.with(|ctx| {
        let invoke: Function = ctx
            .eval(
                r#"(function(source,run,method,status,body){
            const f=new Function("method","status","body",'"use strict";\n'+source);
            if(!run)return "{}";
            const encode=JSON.stringify, proto=Object.getPrototypeOf, base=Object.prototype;
            const out=f(method,status,body);
            if(typeof body==="string"){if(typeof out!=="string") throw Error(); return out;}
            if(out===undefined)return "{}";
            if(!out||typeof out!=="object"||proto(out)!==base)throw Error();
            return encode(out);
        })"#,
            )
            .ok()?;
        let method = if response {
            ""
        } else {
            token.unwrap_or_default()
        };
        let status = if response {
            token
                .and_then(|s| s.parse::<i32>().ok())
                .unwrap_or_default()
        } else {
            0
        };
        invoke
            .call::<_, String>((source, token.is_some(), method, status, body))
            .ok()
    })?;
    Some(json)
}

pub fn mode(ops: &[Op], response: bool) -> Option<bool> {
    let stream = if response {
        ":response-stream"
    } else {
        ":request-stream"
    };
    let whole = if response {
        ":response-body"
    } else {
        ":request-body"
    };
    if ops.iter().any(|o| o.name == stream) {
        Some(true)
    } else if ops.iter().any(|o| o.name == whole) {
        Some(false)
    } else {
        None
    }
}
pub fn has_body(ops: &[Op]) -> bool {
    ops.iter().any(|o| o.name.starts_with(':'))
}

#[cfg(not(all(windows, target_arch = "x86_64")))]
pub fn body(_: &[Op], _: bool, _: &str, _: String) -> Option<String> {
    None
}

#[cfg(all(windows, target_arch = "x86_64"))]
pub fn body(ops: &[Op], response: bool, token: &str, mut text: String) -> Option<String> {
    let kind = if response {
        ":response-body"
    } else {
        ":request-body"
    };
    let stream = if response {
        ":response-stream"
    } else {
        ":request-stream"
    };
    for op in ops.iter().filter(|o| o.name == kind || o.name == stream) {
        text = execute(op.value.as_deref()?, Some(token), response, Some(&text))?;
        if text.len() > crate::payload::MAX_TEXT {
            return None;
        }
    }
    Some(text)
}

#[cfg(all(windows, target_arch = "x86_64"))]
pub(crate) fn javascript(source: &str, token: Option<&str>, response: bool) -> Option<Vec<Op>> {
    let json = execute(source, token, response, None)?;
    if json.len() > 8192 {
        return None;
    }
    let map: serde_json::Map<String, serde_json::Value> = serde_json::from_str(&json).ok()?;
    if map.len() > 16 {
        return None;
    }
    map.into_iter()
        .map(|(name, v)| {
            if !name.to_ascii_lowercase().starts_with("x-") || !allowed(&name) {
                return None;
            }
            let value = if v.is_null() {
                None
            } else {
                let text = v.as_str()?;
                http::HeaderValue::from_str(text).ok()?;
                Some(text.into())
            };
            Some(Op {
                condition: None,
                name,
                value,
            })
        })
        .collect()
}

#[cfg(all(test, windows, target_arch = "x86_64"))]
#[test]
fn js_limits_and_isolation() {
    let run = |s| javascript(s, Some("GET"), false);
    for bad in [
        "while(true){}",
        "return {'Host':'a'}",
        "return {'X-A':'a\\r\\nb'}",
        "return process.env",
        "return {",
        "return { 'X-Test': 'a'.repeat(9000000) }",
    ] {
        assert!(run(bad).is_none());
    }
    assert_eq!(
        run("return {'X-A':method.toLowerCase()}").unwrap()[0]
            .value
            .as_deref(),
        Some("get")
    );
}

#[cfg(all(test,windows,target_arch="x86_64"))]
#[tokio::test]
async fn eight_parallel_header_scripts(){
    let mut jobs=Vec::new();
    for _ in 0..8 {
        jobs.push(tokio::spawn(blocking(|| javascript("return {'X-Test':method};", Some("GET"), false).is_some_and(|ops|ops.len()==1))));
    }
    for job in jobs {assert!(job.await.unwrap().unwrap())}
}
