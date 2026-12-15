//! Example module for hitechcloud-edge (built in with `--features example-module`, or with
//! `edge-build --with edge-mod-hello=path:examples/modules/hello`).
//!
//! Directives:
//! - `hello_header <name> <value>;` (http, server, location): adds a response header; `<value>` may contain
//!   variables.
//! - `hello_respond <status> [<text>];` (location): answers instead of the location's content.
//! - `hello_panic;` (location): the access hook panics — shows that a faulty module only fails its request.

use std::sync::Arc;

use edge_api::{
    async_trait, Arity, ConfigError, Contexts, DirectiveSpec, Exchange, Flow, Hooks, Instance, Module, ModuleInfo, ProvisionCx, Response, ResponseHeaders,
    Scope,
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
    }
}
