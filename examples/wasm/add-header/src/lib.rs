//! Example proxy-wasm filter for hitechcloud-edge (ABI 0.2.1, HTTP headers).
//!
//! Plugin configuration (the `config=` of `wasm_filter`): the value of the added headers (default `wasm`).
//! - request: adds `x-wasm-filter: <config>`; a request with `x-wasm-block` is answered 403 by the filter;
//! - response: adds `x-wasm-filter: <config>` and `x-wasm-path: <request.path property>`;
//! - counts requests in the plugin metric `requests` (`hitechcloud_edge_wasm_metric`).
//!
//! Build: `cargo build --release --target wasm32-wasip1` → `target/wasm32-wasip1/release/edge_wasm_add_header.wasm`.

use proxy_wasm::hostcalls;
use proxy_wasm::traits::{Context, HttpContext, RootContext};
use proxy_wasm::types::{Action, ContextType, LogLevel, MetricType};

proxy_wasm::main! {{
    proxy_wasm::set_log_level(LogLevel::Warn);
    proxy_wasm::set_root_context(|_| -> Box<dyn RootContext> { Box::new(Root { value: "wasm".into(), metric: 0 }) });
}}

struct Root {
    value: String,
    metric: u32,
}

impl Context for Root {}

impl RootContext for Root {
    fn on_configure(&mut self, size: usize) -> bool {
        if size > 0 {
            if let Some(c) = self.get_plugin_configuration() {
                match String::from_utf8(c) {
                    Ok(v) if !v.is_empty() && v.len() <= 256 => self.value = v,
                    _ => return false,
                }
            }
        }
        self.metric = hostcalls::define_metric(MetricType::Counter, "requests").unwrap_or(0);
        true
    }

    fn create_http_context(&self, _id: u32) -> Option<Box<dyn HttpContext>> {
        Some(Box::new(Filter { value: self.value.clone(), metric: self.metric }))
    }

    fn get_type(&self) -> Option<ContextType> {
        Some(ContextType::HttpContext)
    }
}

struct Filter {
    value: String,
    metric: u32,
}

impl Context for Filter {}

impl HttpContext for Filter {
    fn on_http_request_headers(&mut self, _n: usize, _eos: bool) -> Action {
        let _ = hostcalls::increment_metric(self.metric, 1);
        if self.get_http_request_header("x-wasm-block").is_some() {
            self.send_http_response(403, vec![("x-wasm-filter", self.value.as_str())], Some(b"blocked by wasm\n"));
            return Action::Pause;
        }
        self.add_http_request_header("x-wasm-filter", &self.value);
        Action::Continue
    }

    fn on_http_response_headers(&mut self, _n: usize, _eos: bool) -> Action {
        self.add_http_response_header("x-wasm-filter", &self.value);
        if let Some(p) = self.get_property(vec!["request", "path"]) {
            self.set_http_response_header("x-wasm-path", Some(&String::from_utf8_lossy(&p)));
        }
        Action::Continue
    }
}
