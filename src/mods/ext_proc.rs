//! First-party module `http.ext_proc`: an Envoy-compatible external processor
//! (`envoy.service.ext_proc.v3.ExternalProcessor/Process`, bidirectional gRPC stream) sees and changes requests and
//! responses.
//!
//! `ext_proc grpc://host:port | grpcs://host[:port] | off [timeout=<time>] [failure_mode_allow=on|off]
//! [request_header_mode=send|skip] [response_header_mode=send|skip] [request_body_mode=none|buffered]
//! [response_body_mode=none] [max_body=<size>];` (http, server, location; the innermost level applies)
//!
//! One gRPC stream per HTTP request, opened at the first message. In order, as configured:
//! 1. `request_headers` (access phase): the processor's `header_mutation` changes the request sent upstream;
//! 2. `request_body` (buffered, at most `max_body`; larger → 413): `header_mutation`, and `body_mutation` replaces
//!    or clears the body passed upstream (Content-Length follows);
//! 3. `response_headers` (proxied responses: `proxy_pass`, `grpc_pass`): `header_mutation` changes the response.
//!
//! An `immediate_response` answers the client at once (status, header fields, body). Every answer must arrive
//! within `timeout`; a stream error, a timeout, an out-of-order or unsupported answer (`CONTINUE_AND_REPLACE`,
//! trailers, streamed responses) is an error: 500, or — with `failure_mode_allow=on` — the request goes on unchanged
//! and the stream is abandoned. `mode_override` and the dynamic metadata of the answers are ignored.
//!
//! Messages and field numbers: `envoy/service/ext_proc/v3/external_processor.proto`,
//! `envoy/extensions/filters/http/ext_proc/v3/processing_mode.proto` (BodySendMode) and the shared ones of
//! [`super::envoy`].

use std::sync::atomic::Ordering::Relaxed;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use bytes::Bytes;
use edge_api::{
    async_trait, Arity, ConfigDirective, ConfigError, Contexts, DirectiveSpec, Exchange, Flow, Hooks, Instance, Module, ModuleInfo, ProvisionCx, Response,
    ResponseHeaders, Scope,
};
use http_body_util::BodyExt;

use super::envoy::{self, Mutation, Service, PROC};
use super::pb::{self, Enc};

const ID: &str = "http.ext_proc";
const METHOD: &str = "/envoy.service.ext_proc.v3.ExternalProcessor/Process";
/// Largest message accepted from the processor besides a body (header mutations, statuses).
const MAX_MESSAGE_OVERHEAD: usize = 1 << 20;

pub fn module() -> Box<dyn Module> {
    Box::new(ExtProc)
}

struct ExtProc;

const DIRECTIVES: &[DirectiveSpec] = &[DirectiveSpec::new("ext_proc", Contexts::HTTP_SERVER_LOCATION, Arity::AtLeast(1))];

impl Module for ExtProc {
    fn info(&self) -> ModuleInfo {
        ModuleInfo::new(ID, env!("CARGO_PKG_VERSION"), "ext_proc: requests and responses changed by an Envoy-compatible gRPC external processor")
    }

    fn directives(&self) -> &'static [DirectiveSpec] {
        DIRECTIVES
    }

    fn provision(&self, _cx: &ProvisionCx) -> Result<Box<dyn Instance>, ConfigError> {
        Ok(Box::new(ProcInstance))
    }
}

#[derive(Debug, Clone)]
struct Config {
    service: Service,
    timeout: Duration,
    failure_mode_allow: bool,
    request_headers: bool,
    response_headers: bool,
    request_body: bool,
    max_body: usize,
}

fn parse(d: &ConfigDirective) -> Result<Config, ConfigError> {
    let service = Service::parse(d, d.arg(0).unwrap_or(""), METHOD)?;
    let mut c = Config {
        service,
        timeout: Duration::from_millis(200),
        failure_mode_allow: false,
        request_headers: true,
        response_headers: true,
        request_body: false,
        max_body: 1 << 20,
    };
    let send_skip = |a: &str, v: &str| match v {
        "send" => Ok(true),
        "skip" => Ok(false),
        _ => Err(d.error(format!("invalid value in \"{a}\" in \"ext_proc\" (send or skip)"))),
    };
    for a in &d.args[1..] {
        let (k, v) = a.split_once('=').ok_or_else(|| d.error(format!("invalid parameter \"{a}\" in \"ext_proc\"")))?;
        match k {
            "timeout" => c.timeout = envoy::time(d, a, v)?,
            "failure_mode_allow" => c.failure_mode_allow = envoy::on_off(d, a, v)?,
            "request_header_mode" => c.request_headers = send_skip(a, v)?,
            "response_header_mode" => c.response_headers = send_skip(a, v)?,
            "request_body_mode" => {
                c.request_body = match v {
                    "none" => false,
                    "buffered" => true,
                    _ => return Err(d.error(format!("invalid value in \"{a}\" in \"ext_proc\" (none or buffered)"))),
                }
            }
            "response_body_mode" => match v {
                "none" => {}
                "buffered" => {
                    return Err(d.error("\"response_body_mode=buffered\" is not supported yet in \"ext_proc\" (response bodies are not sent to the processor)"))
                }
                _ => return Err(d.error(format!("invalid value in \"{a}\" in \"ext_proc\" (none)"))),
            },
            "max_body" => c.max_body = envoy::size(d, a, v)?,
            _ => return Err(d.error(format!("invalid parameter \"{a}\" in \"ext_proc\""))),
        }
    }
    if !c.request_headers && !c.response_headers && !c.request_body {
        return Err(d.error("\"ext_proc\" with nothing to send (request_header_mode=skip, response_header_mode=skip, request_body_mode=none)"));
    }
    Ok(c)
}

struct ProcInstance;

impl Instance for ProcInstance {
    fn hooks(&self, scope: &Scope) -> Result<Option<Arc<dyn Hooks>>, ConfigError> {
        let Some(d) = scope.get("ext_proc") else { return Ok(None) };
        if d.arg(0) == Some("off") {
            if d.args.len() > 1 {
                return Err(d.error("\"ext_proc off\" takes no parameters"));
            }
            return Ok(None);
        }
        Ok(Some(Arc::new(ProcHooks { c: parse(d)? })))
    }
}

/// Phase of a ProcessingRequest / ProcessingResponse (the `oneof` field numbers of both messages differ).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Phase {
    RequestHeaders,
    RequestBody,
    ResponseHeaders,
}

impl Phase {
    /// Field of ProcessingRequest: request_headers 2, response_headers 3, request_body 4.
    fn request_field(self) -> u32 {
        match self {
            Phase::RequestHeaders => 2,
            Phase::ResponseHeaders => 3,
            Phase::RequestBody => 4,
        }
    }

    /// Field of ProcessingResponse: request_headers 1, response_headers 2, request_body 3.
    fn response_field(self) -> u32 {
        match self {
            Phase::RequestHeaders => 1,
            Phase::ResponseHeaders => 2,
            Phase::RequestBody => 3,
        }
    }
}

/// A decoded ProcessingResponse.
#[derive(Debug, PartialEq)]
enum Answer {
    /// CommonResponse with status CONTINUE: header mutation and (body phase) the new body.
    Continue {
        mutation: Mutation,
        body: Option<Vec<u8>>,
    },
    Immediate(Response),
}

/// ImmediateResponse: status 1 (HttpStatus), headers 2 (HeaderMutation), body 3, grpc_status 4, details 5.
fn decode_immediate(buf: &[u8]) -> Result<Response, String> {
    let mut r = Response::status(200);
    let mut details = String::new();
    pb::each(buf, |n, v| {
        match n {
            1 => r.status = envoy::decode_http_status(v.bytes(), 200)?,
            2 => r.headers = envoy::response_fields(&envoy::decode_mutation(v.bytes())?.set),
            3 => r.body = v.bytes().to_vec(),
            5 => details = v.string(),
            _ => {}
        }
        Ok(())
    })?;
    if !details.is_empty() {
        log::debug!("ext_proc immediate response {}: {details}", r.status);
    }
    Ok(r)
}

/// CommonResponse: status 1 (CONTINUE 0, CONTINUE_AND_REPLACE 1), header_mutation 2, body_mutation 3
/// (BodyMutation: body 1, clear_body 2, streamed_response 3), trailers 4.
fn decode_common(buf: &[u8], phase: Phase) -> Result<Answer, String> {
    let (mut mutation, mut body) = (Mutation::default(), None);
    pb::each(buf, |n, v| {
        match n {
            1 if v.uint() != 0 => return Err("CommonResponse status CONTINUE_AND_REPLACE is not supported".into()),
            2 => mutation = envoy::decode_mutation(v.bytes())?,
            3 if phase == Phase::RequestBody => pb::each(v.bytes(), |n, v| {
                match n {
                    1 => body = Some(v.bytes().to_vec()),
                    2 if v.uint() != 0 => body = Some(Vec::new()),
                    3 => return Err("streamed body mutations are not supported".into()),
                    _ => {}
                }
                Ok(())
            })?,
            4 => return Err("trailer mutations are not supported".into()),
            _ => {}
        }
        Ok(())
    })?;
    Ok(Answer::Continue { mutation, body })
}

/// ProcessingResponse for `phase`: the matching HeadersResponse / BodyResponse {response 1: CommonResponse} or
/// immediate_response 7; mode_override (9), dynamic metadata and the other fields are ignored.
fn decode_answer(buf: &[u8], phase: Phase) -> Result<Answer, String> {
    let mut out = None;
    pb::each(buf, |n, v| {
        match n {
            7 => out = Some(Answer::Immediate(decode_immediate(v.bytes())?)),
            n if n == phase.response_field() => {
                let mut common = Answer::Continue { mutation: Mutation::default(), body: None };
                pb::each(v.bytes(), |n, v| {
                    if n == 1 {
                        common = decode_common(v.bytes(), phase)?;
                    }
                    Ok(())
                })?;
                out = Some(common);
            }
            1..=6 | 11 => return Err(format!("answer {n} while waiting for {phase:?}")),
            _ => {}
        }
        Ok(())
    })?;
    out.ok_or_else(|| format!("no answer for {phase:?}"))
}

/// ProcessingRequest for one phase. HttpHeaders: headers 1 (HeaderMap), end_of_stream 3; HttpBody: body 1,
/// end_of_stream 2. The first message carries protocol_config 11 (request_body_mode 1, response_body_mode 2;
/// BodySendMode NONE 0, BUFFERED 2).
fn encode_request(phase: Phase, fields: &[(String, String)], body: &[u8], end_of_stream: bool, first: Option<&Config>) -> Vec<u8> {
    let mut inner = Enc::new();
    match phase {
        Phase::RequestHeaders | Phase::ResponseHeaders => {
            inner.msg(1, &envoy::encode_header_map(fields)).bool(3, end_of_stream);
        }
        Phase::RequestBody => {
            inner.bytes(1, body).bool(2, end_of_stream);
        }
    }
    let mut m = Enc::new();
    m.msg(phase.request_field(), &inner);
    if let Some(c) = first {
        let mut pc = Enc::new();
        pc.uint(1, if c.request_body { 2 } else { 0 });
        m.msg(11, &pc);
    }
    m.into_vec()
}

type Pending = tokio::task::JoinHandle<Result<http::Response<hyper::body::Incoming>, String>>;

/// The answer side of the gRPC stream.
enum Answers {
    /// Waiting for the response header (the call task).
    Pending(Pending),
    Open(hyper::body::Incoming),
}

/// One `Process` stream.
struct Stream {
    tx: tokio::sync::mpsc::Sender<Bytes>,
    answers: Answers,
    deframer: pb::Deframer,
}

impl Drop for Stream {
    fn drop(&mut self) {
        if let Answers::Pending(h) = &self.answers {
            h.abort();
        }
    }
}

impl Stream {
    fn open(c: &Config) -> Result<Stream, String> {
        let client = crate::httpc::h2_stream_client()?;
        let (tx, rx) = tokio::sync::mpsc::channel::<Bytes>(4);
        let frames = futures_util::stream::unfold(rx, |mut rx| async move { rx.recv().await.map(|b| (Ok(hyper::body::Frame::data(b)), rx)) });
        let body = http_body_util::StreamBody::new(frames).boxed_unsync();
        let req = http::Request::post(c.service.uri.clone())
            .header("content-type", "application/grpc")
            .header("te", "trailers")
            .body(body)
            .map_err(|e| e.to_string())?;
        let what = crate::httpc::redact(&c.service.uri.to_string());
        let call = tokio::spawn(async move { client.request(req).await.map_err(|e| format!("{what}: {e}")) });
        PROC.streams.fetch_add(1, Relaxed);
        Ok(Stream { tx, answers: Answers::Pending(call), deframer: pb::Deframer::new(c.max_body + MAX_MESSAGE_OVERHEAD) })
    }

    async fn send(&mut self, msg: &[u8]) -> Result<(), String> {
        self.tx.send(pb::frame(msg)).await.map_err(|_| "stream closed".to_string())?;
        PROC.sent.fetch_add(1, Relaxed);
        Ok(())
    }

    async fn recv(&mut self) -> Result<Bytes, String> {
        loop {
            if let Some(m) = self.deframer.next_message()? {
                PROC.received.fetch_add(1, Relaxed);
                return Ok(m);
            }
            match &mut self.answers {
                Answers::Pending(h) => {
                    let resp = h.await.map_err(|e| e.to_string())??;
                    if resp.status() != http::StatusCode::OK {
                        return Err(format!("HTTP status {}", resp.status()));
                    }
                    if let Some((c, m)) = envoy::grpc_status(resp.headers(), None) {
                        return Err(format!("grpc-status {c}: {m}"));
                    }
                    self.answers = Answers::Open(resp.into_body());
                }
                Answers::Open(body) => match body.frame().await {
                    None => return Err("stream ended by the processor".into()),
                    Some(Err(e)) => return Err(e.to_string()),
                    Some(Ok(f)) => match f.into_data() {
                        Ok(d) => self.deframer.push(&d),
                        Err(f) => {
                            let st = f.trailers_ref().and_then(|t| envoy::grpc_status(t, None));
                            return Err(match st {
                                Some((c, m)) => format!("stream ended by the processor: grpc-status {c}: {m}"),
                                None => "stream ended by the processor".into(),
                            });
                        }
                    },
                },
            }
        }
    }
}

/// Per-request state, kept in the request's slot between the phases.
struct State {
    /// `None` = not opened yet.
    stream: Option<Stream>,
    /// The request header announced no body (no request_body message follows).
    request_ended: bool,
    /// The stream failed and `failure_mode_allow` let the request go on: nothing more is sent.
    abandoned: bool,
}

/// Slot content (the slot needs `Sync`).
struct Slot(Mutex<State>);

struct ProcHooks {
    c: Config,
}

impl ProcHooks {
    fn take_state(x: &mut dyn Exchange) -> Option<State> {
        let slot = x.slot(ID)?;
        slot.take().and_then(|b| b.downcast::<Slot>().ok()).map(|s| s.0.into_inner().unwrap_or_else(|e| e.into_inner()))
    }

    fn put_state(x: &mut dyn Exchange, st: State) {
        if let Some(slot) = x.slot(ID) {
            *slot = Some(Box::new(Slot(Mutex::new(st))));
        }
    }

    /// Sends one message and waits for its answer (at most `timeout` for each step).
    async fn exchange(&self, st: &mut State, phase: Phase, fields: &[(String, String)], body: &[u8], end_of_stream: bool) -> Result<Answer, String> {
        let first = st.stream.is_none();
        if first {
            st.stream = Some(Stream::open(&self.c)?);
        }
        let s = st.stream.as_mut().ok_or("no stream")?;
        let msg = encode_request(phase, fields, body, end_of_stream, first.then_some(&self.c));
        let t = self.c.timeout;
        tokio::time::timeout(t, s.send(&msg)).await.map_err(|_| format!("timed out after {}ms sending {phase:?}", t.as_millis()))??;
        let m = tokio::time::timeout(t, s.recv()).await.map_err(|_| format!("timed out after {}ms waiting for the {phase:?} answer", t.as_millis()))??;
        decode_answer(&m, phase)
    }

    /// A failed exchange: 500, or the request goes on unchanged (`failure_mode_allow`).
    fn fail(&self, st: &mut State, why: String) -> Flow {
        PROC.errors.fetch_add(1, Relaxed);
        log::error!("ext_proc {}: {why}", crate::httpc::redact(&self.c.service.uri.to_string()));
        st.stream = None;
        if self.c.failure_mode_allow {
            PROC.failure_mode_allowed.fetch_add(1, Relaxed);
            st.abandoned = true;
            Flow::Continue
        } else {
            Flow::Respond(Response::status(500))
        }
    }

    fn immediate(st: &mut State, r: Response) -> Flow {
        PROC.immediate.fetch_add(1, Relaxed);
        st.stream = None;
        st.abandoned = true;
        Flow::Respond(r)
    }
}

#[async_trait]
impl Hooks for ProcHooks {
    async fn on_access(&self, x: &mut dyn Exchange) -> Flow {
        let mut st = State { stream: None, request_ended: envoy::request_without_body(x), abandoned: false };
        let flow = if self.c.request_headers {
            let fields = envoy::request_fields(x);
            let ended = st.request_ended;
            match self.exchange(&mut st, Phase::RequestHeaders, &fields, &[], ended).await {
                Ok(Answer::Continue { mutation, .. }) => {
                    PROC.rejected_mutations.fetch_add(envoy::apply_request(x, &mutation), Relaxed);
                    Flow::Continue
                }
                Ok(Answer::Immediate(r)) => Self::immediate(&mut st, r),
                Err(e) => self.fail(&mut st, e),
            }
        } else {
            Flow::Continue
        };
        Self::put_state(x, st);
        flow
    }

    fn request_body_limit(&self) -> Option<usize> {
        self.c.request_body.then_some(self.c.max_body)
    }

    async fn on_request_body(&self, x: &mut dyn Exchange, body: &mut Vec<u8>) -> Flow {
        let Some(mut st) = Self::take_state(x) else { return Flow::Continue };
        if st.abandoned || (st.request_ended && body.is_empty()) {
            Self::put_state(x, st);
            return Flow::Continue;
        }
        let flow = match self.exchange(&mut st, Phase::RequestBody, &[], body, true).await {
            Ok(Answer::Continue { mutation, body: new }) => {
                PROC.rejected_mutations.fetch_add(envoy::apply_request(x, &mutation), Relaxed);
                if let Some(b) = new {
                    *body = b;
                }
                Flow::Continue
            }
            Ok(Answer::Immediate(r)) => Self::immediate(&mut st, r),
            Err(e) => self.fail(&mut st, e),
        };
        Self::put_state(x, st);
        flow
    }

    fn upstream_response_hook(&self) -> bool {
        self.c.response_headers
    }

    async fn on_upstream_response(&self, x: &mut dyn Exchange, resp: &mut (dyn ResponseHeaders + Send)) -> Flow {
        let Some(mut st) = Self::take_state(x) else { return Flow::Continue };
        if st.abandoned {
            return Flow::Continue;
        }
        let status = resp.status();
        let mut fields = vec![(":status".to_string(), status.to_string())];
        fields.extend(resp.all());
        let no_body = x.method() == "HEAD" || status < 200 || status == 204 || status == 304 || resp.get("content-length").is_some_and(|v| v.trim() == "0");
        let flow = match self.exchange(&mut st, Phase::ResponseHeaders, &fields, &[], no_body).await {
            Ok(Answer::Continue { mutation, .. }) => {
                PROC.rejected_mutations.fetch_add(envoy::apply_response(resp, &mutation), Relaxed);
                Flow::Continue
            }
            Ok(Answer::Immediate(r)) => Self::immediate(&mut st, r),
            Err(e) => self.fail(&mut st, e),
        };
        // last phase: the stream is closed when the state is dropped
        flow
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn d(args: &[&str]) -> ConfigDirective {
        ConfigDirective { name: "ext_proc".into(), args: args.iter().map(|s| s.to_string()).collect(), children: vec![], file: "t".into(), line: 1 }
    }

    #[test]
    fn parameters() {
        let c = parse(&d(&["grpc://127.0.0.1:9001"])).unwrap();
        assert!(c.request_headers && c.response_headers && !c.request_body && !c.failure_mode_allow);
        assert_eq!((c.timeout, c.max_body), (Duration::from_millis(200), 1 << 20));
        let c = parse(&d(&[
            "grpc://127.0.0.1:9001",
            "timeout=1s",
            "failure_mode_allow=on",
            "request_header_mode=skip",
            "response_header_mode=skip",
            "request_body_mode=buffered",
            "response_body_mode=none",
            "max_body=64k",
        ]))
        .unwrap();
        assert!(!c.request_headers && !c.response_headers && c.request_body && c.failure_mode_allow);
        assert_eq!(c.max_body, 65536);
        for bad in [
            &["grpc://127.0.0.1:1", "response_body_mode=buffered"][..],
            &["grpc://127.0.0.1:1", "request_body_mode=streamed"],
            &["grpc://127.0.0.1:1", "request_header_mode=skip", "response_header_mode=skip"],
            &["grpc://127.0.0.1:1", "max_body=0"],
            &["grpc://127.0.0.1:1", "x=1"],
        ] {
            assert!(parse(&d(bad)).is_err(), "{bad:?}");
        }
        let e = parse(&d(&["grpc://127.0.0.1:1", "response_body_mode=buffered"])).unwrap_err();
        assert!(e.0.contains("not supported"), "{e}");
    }

    fn common(c: Enc) -> Enc {
        let mut h = Enc::new();
        h.msg(1, &c);
        h
    }

    #[test]
    fn answers() {
        // request headers: set + remove
        let mut hv = Enc::new();
        hv.str(1, "x-added").bytes(3, b"yes");
        let mut opt = Enc::new();
        opt.msg(1, &hv);
        let mut hm = Enc::new();
        hm.msg(1, &opt).str(2, "x-gone");
        let mut c = Enc::new();
        c.msg(2, &hm);
        let mut r = Enc::new();
        r.msg(1, &common(c));
        let Answer::Continue { mutation, body } = decode_answer(r.as_slice(), Phase::RequestHeaders).unwrap() else { panic!() };
        assert_eq!((mutation.set[0].value.as_str(), mutation.remove.as_slice(), body), ("yes", ["x-gone".to_string()].as_slice(), None));
        // wrong phase
        assert!(decode_answer(r.as_slice(), Phase::ResponseHeaders).is_err());
        // body replaced / cleared
        let mut bm = Enc::new();
        bm.str(1, "new");
        let mut c = Enc::new();
        c.msg(3, &bm);
        let mut r = Enc::new();
        r.msg(3, &common(c));
        assert_eq!(decode_answer(r.as_slice(), Phase::RequestBody).unwrap(), Answer::Continue { mutation: Mutation::default(), body: Some(b"new".to_vec()) });
        let mut bm = Enc::new();
        bm.bool(2, true);
        let mut c = Enc::new();
        c.msg(3, &bm);
        let mut r = Enc::new();
        r.msg(3, &common(c));
        assert_eq!(decode_answer(r.as_slice(), Phase::RequestBody).unwrap(), Answer::Continue { mutation: Mutation::default(), body: Some(Vec::new()) });
        // CONTINUE_AND_REPLACE refused
        let mut c = Enc::new();
        c.uint(1, 1);
        let mut r = Enc::new();
        r.msg(1, &common(c));
        assert!(decode_answer(r.as_slice(), Phase::RequestHeaders).unwrap_err().contains("CONTINUE_AND_REPLACE"));
        // immediate response
        let mut st = Enc::new();
        st.uint(1, 429);
        let mut hv = Enc::new();
        hv.str(1, "retry-after").str(2, "1");
        let mut opt = Enc::new();
        opt.msg(1, &hv);
        let mut hm = Enc::new();
        hm.msg(1, &opt);
        let mut im = Enc::new();
        im.msg(1, &st).msg(2, &hm).str(3, "slow down").str(5, "test");
        let mut r = Enc::new();
        r.msg(7, &im);
        assert_eq!(
            decode_answer(r.as_slice(), Phase::ResponseHeaders).unwrap(),
            Answer::Immediate(Response::status(429).header("retry-after", "1").body("slow down"))
        );
        // nothing
        assert!(decode_answer(&[], Phase::RequestHeaders).is_err());
    }

    #[test]
    fn requests() {
        let c = parse(&d(&["grpc://127.0.0.1:1", "request_body_mode=buffered"])).unwrap();
        let m = encode_request(Phase::RequestHeaders, &[(":method".into(), "GET".into())], &[], true, Some(&c));
        let got: Vec<(u32, pb::Val)> = pb::fields(&m).collect::<Result<_, _>>().unwrap();
        assert_eq!(got.iter().map(|(n, _)| *n).collect::<Vec<_>>(), [2, 11]);
        let pc: Vec<_> = pb::fields(got[1].1.bytes()).collect::<Result<_, _>>().unwrap();
        assert_eq!(pc, [(1, pb::Val::Varint(2))]);
        let m = encode_request(Phase::RequestBody, &[], b"abc", true, None);
        let (n, v) = pb::fields(&m).next().unwrap().unwrap();
        assert_eq!(n, 4);
        let body: Vec<_> = pb::fields(v.bytes()).collect::<Result<_, _>>().unwrap();
        assert_eq!(body, [(1, pb::Val::Len(b"abc")), (2, pb::Val::Varint(1))]);
    }
}
