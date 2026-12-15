//! Example module for hitechcloud-edge (built in with `--features example-module`, or with
//! `edge-build --with edge-mod-hello=path:examples/modules/hello`).
//!
//! Directives:
//! - `hello_header <name> <value>;` (http, server, location): adds a response header; `<value>` may contain
//!   variables.
//! - `hello_respond <status> [<text>];` (location): answers instead of the location's content.
//! - `hello_panic;` (location): the access hook panics — shows that a faulty module only fails its request.
//! - `hello_stream_set <name> <value>;` (stream server): sets the stream variable `$<name>` when a session starts
//!   (`<value>` may contain variables), e.g. to choose `proxy_pass $<name>`.
//! - `hello_stream_reject <address>;` (stream server): closes sessions of that client address.

use std::sync::Arc;

use edge_api::{
    async_trait, Arity, ConfigError, Contexts, DirectiveSpec, Exchange, Flow, Hooks, Instance, Module, ModuleInfo, ProvisionCx, Response, ResponseHeaders,
    Scope, StreamFlow, StreamHooks, StreamSession,
};

/// Constructor called by the generated module table.
pub fn module() -> Box<dyn Module> {
    Box::new(Hello)
}

struct Hello;

const DIRECTIVES: &[DirectiveSpec] = &[
    DirectiveSpec::new("hello_header", Contexts::HTTP_SERVER_LOCATION, Arity::Exact(2)),
    DirectiveSpec::new("hello_respond", Contexts::LOCATION, Arity::Range(1, 2)),
    DirectiveSpec::new("hello_panic", Contexts::LOCATION, Arity::Exact(0)),
    DirectiveSpec::new("hello_stream_set", Contexts::STREAM_SERVER, Arity::Exact(2)),
    DirectiveSpec::new("hello_stream_reject", Contexts::STREAM_SERVER, Arity::Exact(1)),
];

impl Module for Hello {
    fn info(&self) -> ModuleInfo {
        ModuleInfo::new("http.middleware.hello", env!("CARGO_PKG_VERSION"), "example: response header, direct response")
    }

    fn directives(&self) -> &'static [DirectiveSpec] {
        DIRECTIVES
    }

    fn provision(&self, _cx: &ProvisionCx) -> Result<Box<dyn Instance>, ConfigError> {
        Ok(Box::new(HelloInstance))
    }
}

struct HelloInstance;

impl Instance for HelloInstance {
    fn hooks(&self, scope: &Scope) -> Result<Option<Arc<dyn Hooks>>, ConfigError> {
        let headers: Vec<(String, String)> = scope.all("hello_header").iter().map(|d| (d.args[0].clone(), d.args[1].clone())).collect();
        let respond = match scope.own().iter().find(|d| d.name == "hello_respond") {
            Some(d) => {
                let status = d.args[0].parse::<u16>().ok().filter(|s| (200..600).contains(s)).ok_or_else(|| d.error("invalid status in \"hello_respond\""))?;
                Some((status, d.arg(1).unwrap_or("").to_string()))
            }
            None => None,
        };
        let panic = scope.own().iter().any(|d| d.name == "hello_panic");
        if headers.is_empty() && respond.is_none() && !panic {
            return Ok(None);
        }
        Ok(Some(Arc::new(HelloHooks { headers, respond, panic })))
    }

    fn stream_hooks(&self, scope: &Scope) -> Result<Option<Arc<dyn StreamHooks>>, ConfigError> {
        let set: Vec<(String, String)> = scope.own().iter().filter(|d| d.name == "hello_stream_set").map(|d| (d.args[0].clone(), d.args[1].clone())).collect();
        let mut reject = Vec::new();
        for d in scope.own().iter().filter(|d| d.name == "hello_stream_reject") {
            reject.push(d.args[0].parse::<std::net::IpAddr>().map_err(|_| d.error("invalid address in \"hello_stream_reject\""))?);
        }
        if set.is_empty() && reject.is_empty() {
            return Ok(None);
        }
        Ok(Some(Arc::new(HelloStream { set, reject })))
    }
}

struct HelloStream {
    set: Vec<(String, String)>,
    reject: Vec<std::net::IpAddr>,
}

#[async_trait]
impl StreamHooks for HelloStream {
    async fn on_stream_connect(&self, s: &mut dyn StreamSession) -> StreamFlow {
        if self.reject.contains(&s.client_addr().ip()) {
            return StreamFlow::Reject;
        }
        for (name, value) in &self.set {
            // `$var` references in the value are expanded once
            let v = expand(value, &mut |n| s.var(n).unwrap_or_default());
            s.set_var(name, &v);
        }
        StreamFlow::Continue
    }
}

/// Expands `$name` in `v` (letters, digits, `_`).
fn expand(v: &str, var: &mut dyn FnMut(&str) -> String) -> String {
    let mut out = String::new();
    let mut rest = v;
    while let Some(i) = rest.find('$') {
        out.push_str(&rest[..i]);
        let tail = &rest[i + 1..];
        let end = tail.find(|c: char| !(c.is_ascii_alphanumeric() || c == '_')).unwrap_or(tail.len());
        if end == 0 {
            out.push('$');
        } else {
            out.push_str(&var(&tail[..end]));
        }
        rest = &tail[end..];
    }
    out.push_str(rest);
    out
}

struct HelloHooks {
    headers: Vec<(String, String)>,
    respond: Option<(u16, String)>,
    panic: bool,
}

#[async_trait]
impl Hooks for HelloHooks {
    async fn on_access(&self, x: &mut dyn Exchange) -> Flow {
        if self.panic {
            panic!("hello_panic");
        }
        match &self.respond {
            Some((status, text)) => {
                let body = x.eval(text);
                Flow::Respond(Response::status(*status).header("Content-Type", "text/plain").body(body))
            }
            None => Flow::Continue,
        }
    }

    fn on_response_headers(&self, x: &mut dyn Exchange, resp: &mut dyn ResponseHeaders) {
        for (n, v) in &self.headers {
            let v = x.eval(v);
            resp.append(n, &v);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use edge_api::ConfigDirective;

    fn d(name: &str, args: &[&str]) -> ConfigDirective {
        ConfigDirective { name: name.into(), args: args.iter().map(|s| s.to_string()).collect(), children: vec![], file: "t".into(), line: 3 }
    }

    #[test]
    fn hooks_only_where_configured() {
        let inst = module().provision(&ProvisionCx::new(&[], &[], "/", true)).unwrap();
        let empty: [&[ConfigDirective]; 0] = [];
        assert!(inst.hooks(&Scope::new(&empty)).unwrap().is_none());
        let loc = [d("hello_respond", &["999"])];
        let levels: [&[ConfigDirective]; 1] = [&loc];
        let e = inst.hooks(&Scope::new(&levels)).err().unwrap();
        assert_eq!(e.to_string(), "invalid status in \"hello_respond\" in t:3");
        let srv = [d("hello_stream_reject", &["nope"])];
        let levels: [&[ConfigDirective]; 1] = [&srv];
        assert!(inst.stream_hooks(&Scope::new(&levels)).is_err());
        assert!(inst.stream_hooks(&Scope::new(&empty)).unwrap().is_none());
        assert_eq!(expand("a-$x-$-$y_z", &mut |n| n.to_uppercase()), "a-X-$-Y_Z");
    }
}
