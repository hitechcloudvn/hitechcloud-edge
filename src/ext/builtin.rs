//! Directives of the core (everything that is not a module), for the configuration check.
//!
//! The core still reads its directives where it uses them; this table only says which names exist, where they may
//! appear and how they are supported. The check reports names that are in no table (`unknown directive`) and
//! directives that change behaviour in the classic server but are not implemented (`Support::Unsupported`).
//! `Support::NoEffect` directives (buffer sizes, worker settings…) are accepted silently: the edge reaches the
//! same goal another way.

use edge_api::{Arity, Block, Contexts, DirectiveSpec, Support};

const M: Contexts = Contexts::MAIN;
const H: Contexts = Contexts::HTTP;
const S: Contexts = Contexts::SERVER;
const L: Contexts = Contexts::LOCATION;
const I: Contexts = Contexts::IF;
const U: Contexts = Contexts::UPSTREAM;
const E: Contexts = Contexts::EVENTS;
const X: Contexts = Contexts::LIMIT_EXCEPT;
const ST: Contexts = Contexts::STREAM;
const SS: Contexts = Contexts::STREAM_SERVER;
const SU: Contexts = Contexts::STREAM_UPSTREAM;

const fn c(a: Contexts, b: Contexts) -> Contexts {
    a.union(b)
}

/// http, server, location (inherited directives).
const HSL: Contexts = c(c(H, S), L);
/// http, server, location, if.
const HSLI: Contexts = c(HSL, I);
/// server, location, if (rewrite module).
const SLI: Contexts = c(c(S, L), I);
/// http, server.
const HS: Contexts = c(H, S);
/// stream and stream server (inherited stream directives).
const STS: Contexts = c(ST, SS);
/// Anywhere (no-effect directives whose classic contexts vary).
const ANY: Contexts = Contexts::ANY;

const fn d(name: &'static str, ctx: Contexts) -> DirectiveSpec {
    DirectiveSpec::new(name, ctx, Arity::Any)
}
const fn blk(name: &'static str, ctx: Contexts) -> DirectiveSpec {
    DirectiveSpec::new(name, ctx, Arity::Any).with_block(Block::Directives)
}
const fn data(name: &'static str, ctx: Contexts) -> DirectiveSpec {
    DirectiveSpec::new(name, ctx, Arity::Any).with_block(Block::Data)
}
const fn noop(name: &'static str, ctx: Contexts) -> DirectiveSpec {
    DirectiveSpec::new(name, ctx, Arity::Any).with_support(Support::NoEffect)
}
const fn todo(name: &'static str, ctx: Contexts) -> DirectiveSpec {
    DirectiveSpec::new(name, ctx, Arity::Any).with_support(Support::Unsupported)
}

/// Cache directives exist for both `proxy_` and `fastcgi_`.
macro_rules! cache_family {
    ($p:literal) => {
        [
            d(concat!($p, "_cache"), HSL),
            d(concat!($p, "_cache_key"), HSL),
            d(concat!($p, "_cache_valid"), HSL),
            d(concat!($p, "_cache_methods"), HSL),
            d(concat!($p, "_cache_bypass"), HSL),
            d(concat!($p, "_no_cache"), HSL),
            d(concat!($p, "_ignore_headers"), HSL),
            d(concat!($p, "_cache_use_stale"), HSL),
            d(concat!($p, "_cache_lock"), HSL),
            d(concat!($p, "_cache_lock_timeout"), HSL),
            d(concat!($p, "_cache_background_update"), HSL),
            d(concat!($p, "_cache_revalidate"), HSL),
            d(concat!($p, "_cache_purge"), HSL),
            noop(concat!($p, "_cache_lock_age"), HSL),
            noop(concat!($p, "_cache_min_uses"), HSL),
            noop(concat!($p, "_cache_max_range_offset"), HSL),
            d(concat!($p, "_cache_path"), H),
        ]
    };
}

/// `stream { }`: TCP/UDP proxy (src/stream).
const STREAM: &[DirectiveSpec] = &[
    blk("stream", M),
    blk("server", ST),
    blk("upstream", ST),
    d("listen", SS),
    d("proxy_pass", SS),
    d("return", SS),
    d("ssl_preread", STS),
    d("preread_timeout", STS),
    noop("preread_buffer_size", STS),
    d("proxy_timeout", STS),
    d("proxy_connect_timeout", STS),
    d("proxy_protocol", STS),
    d("proxy_protocol_version", STS),
    d("proxy_next_upstream", STS),
    d("proxy_next_upstream_tries", STS),
    d("proxy_next_upstream_timeout", STS),
    d("proxy_responses", STS),
    d("limit_conn_zone", ST),
    d("limit_conn", STS),
    d("allow", STS),
    d("deny", STS),
    d("log_format", ST),
    d("access_log", STS),
    data("map", ST),
    d("ssl_certificate", STS),
    d("ssl_certificate_key", STS),
    d("ssl_protocols", STS),
    noop("ssl_ciphers", STS),
    noop("ssl_prefer_server_ciphers", STS),
    noop("ssl_session_cache", STS),
    noop("ssl_session_timeout", STS),
    noop("ssl_handshake_timeout", STS),
    noop("tcp_nodelay", STS),
    noop("proxy_buffer_size", STS),
    noop("proxy_socket_keepalive", STS),
    noop("resolver", STS),
    noop("resolver_timeout", STS),
    noop("variables_hash_max_size", ST),
    noop("variables_hash_bucket_size", ST),
    noop("map_hash_max_size", ST),
    noop("map_hash_bucket_size", ST),
    d("proxy_download_rate", STS),
    d("proxy_upload_rate", STS),
    d("proxy_ssl", STS),
    d("proxy_ssl_verify", STS),
    d("proxy_ssl_name", STS),
    d("proxy_ssl_server_name", STS),
    d("proxy_ssl_trusted_certificate", STS),
    d("proxy_ssl_certificate", STS),
    d("proxy_ssl_certificate_key", STS),
    d("proxy_ssl_protocols", STS),
    noop("proxy_ssl_ciphers", STS),
    noop("proxy_ssl_session_reuse", STS),
    noop("proxy_ssl_verify_depth", STS),
    todo("proxy_bind", STS),
    data("geo", ST),
    d("server", SU),
    d("hash", SU),
    d("least_conn", SU),
    d("random", SU),
    d("least_time", SU),
    d("health_check", SU),
    d("queue", SU),
    d("outlier_detection", SU),
    d("circuit_breaker", SU),
    d("resolver_interval", SU),
    noop("zone", SU),
];

/// Main-level directives of the event bus and the admin API (src/events.rs, src/admin.rs).
const CONTROL: &[DirectiveSpec] = &[d("event_sink", M), d("admin_api", M), d("admin_audit_log", M), d("admin_reload_command", M)];

/// Without the `wasm` feature the proxy-wasm directives are known but refused when used (src/engine).
#[cfg(not(feature = "wasm"))]
const WASM_STUB: &[DirectiveSpec] = &[d("wasm_plugin", H), d("wasm_filter", c(HSL, I))];
#[cfg(feature = "wasm")]
const WASM_STUB: &[DirectiveSpec] = &[];

const PROXY_CACHE: [DirectiveSpec; 17] = cache_family!("proxy");
const FASTCGI_CACHE: [DirectiveSpec; 17] = cache_family!("fastcgi");

const CORE: &[DirectiveSpec] = &[
    // main and events
    blk("http", M),
    blk("events", M).with_support(Support::NoEffect),
    d("log_timezone", M),
    d("unknown_directives", M),
    noop("worker_processes", M),
    noop("worker_rlimit_nofile", M),
    noop("worker_shutdown_timeout", M),
    noop("worker_cpu_affinity", M),
    noop("worker_priority", M),
    noop("pid", M),
    noop("user", M),
    noop("load_module", M),
    noop("pcre_jit", M),
    noop("daemon", M),
    noop("master_process", M),
    noop("env", M),
    noop("timer_resolution", M),
    noop("lock_file", M),
    noop("working_directory", M),
    noop("thread_pool", M),
    noop("error_log", ANY),
    noop("worker_connections", E),
    noop("use", E),
    noop("multi_accept", E),
    noop("accept_mutex", E),
    noop("accept_mutex_delay", E),
    // servers and listening
    blk("server", H),
    d("server", U),
    d("listen", S),
    d("server_name", S),
    d("http2", HS),
    d("underscores_in_headers", HS),
    d("ignore_invalid_headers", HS),
    d("client_max_body_size", HSL),
    d("client_body_timeout", HSL),
    d("send_timeout", HSL),
    d("client_header_timeout", HS),
    d("keepalive_timeout", c(HSL, U)),
    d("keepalive_requests", c(HSL, U)),
    d("http2_initial_window_size", H),
    d("http2_connection_window_size", H),
    d("http2_max_window_size", H),
    d("http2_adaptive_window", H),
    d("early_hints", HSL),
    // locations and rewrites
    blk("location", c(S, L)),
    d("internal", L),
    d("rewrite", SLI),
    d("return", SLI),
    d("set", SLI),
    blk("if", c(S, L)),
    d("break", SLI),
    d("error_page", HSLI),
    d("recursive_error_pages", HSL),
    d("try_files", c(S, L)),
    // variable tables
    data("map", H),
    data("geo", H),
    data("geoip2", H),
    data("types", HSL),
    // access control and real client address
    d("allow", c(HSLI, X)),
    d("deny", c(HSLI, X)),
    blk("limit_except", L),
    d("auth_basic", HSLI),
    d("auth_basic_user_file", HSLI),
    d("set_real_ip_from", HSL),
    d("real_ip_header", HSL),
    d("real_ip_recursive", HSL),
    // proxy
    d("proxy_pass", c(L, I)),
    d("proxy_set_header", HSLI),
    d("proxy_pass_request_headers", HSL),
    d("proxy_hide_header", HSL),
    d("proxy_pass_header", HSL),
    d("proxy_redirect", HSL),
    d("proxy_connect_timeout", HSL),
    d("proxy_read_timeout", HSL),
    d("proxy_send_timeout", HSL),
    d("proxy_header_timeout", HSL),
    d("proxy_intercept_errors", HSL),
    d("proxy_next_upstream", HSL),
    d("proxy_next_upstream_tries", HSL),
    d("proxy_next_upstream_timeout", HSL),
    d("proxy_buffering", HSL),
    d("proxy_ssl_sigalgs", HSL),
    d("proxy_ssl_conf_command", HSL),
    d("proxy_ssl_verify", HSL),
    d("proxy_ssl_trusted_certificate", HSL),
    d("proxy_ssl_name", HSL),
    d("proxy_ssl_trusted_public_key", HSL),
    noop("proxy_http_version", HSL),
    d("proxy_buffers", HSL),
    d("proxy_read_ahead_limit", HSL),
    noop("proxy_buffer_size", HSL),
    noop("proxy_busy_buffers_size", HSL),
    noop("proxy_temp_path", HSL),
    noop("proxy_max_temp_file_size", HSL),
    noop("proxy_temp_file_write_size", HSL),
    noop("proxy_request_buffering", HSL),
    noop("proxy_socket_keepalive", HSL),
    noop("proxy_ssl_session_reuse", HSL),
    noop("proxy_ssl_protocols", HSL),
    noop("proxy_ssl_ciphers", HSL),
    noop("proxy_ssl_server_name", HSL),
    noop("proxy_headers_hash_max_size", HSL),
    noop("proxy_headers_hash_bucket_size", HSL),
    d("proxy_cookie_flags", HSL),
    d("proxy_cookie_path", HSL),
    d("proxy_cookie_domain", HSL),
    todo("proxy_ssl_certificate", HSL),
    todo("proxy_ssl_certificate_key", HSL),
    todo("proxy_set_body", HSL),
    todo("proxy_method", HSL),
    todo("proxy_store", HSL),
    todo("proxy_bind", HSL),
    todo("proxy_limit_rate", HSL),
    d("mirror", HSL),
    d("mirror_request_body", HSL),
    // grpc
    d("grpc_pass", c(L, I)),
    d("grpc_web", HSL),
    d("grpc_set_header", HSLI),
    d("grpc_pass_request_headers", HSL),
    d("grpc_hide_header", HSL),
    d("grpc_pass_header", HSL),
    d("grpc_connect_timeout", HSL),
    d("grpc_read_timeout", HSL),
    d("grpc_send_timeout", HSL),
    d("grpc_next_upstream", HSL),
    d("grpc_next_upstream_tries", HSL),
    d("grpc_next_upstream_timeout", HSL),
    d("grpc_ssl_verify", HSL),
    d("grpc_ssl_trusted_certificate", HSL),
    d("grpc_ssl_name", HSL),
    noop("grpc_buffer_size", HSL),
    noop("grpc_socket_keepalive", HSL),
    noop("grpc_ssl_session_reuse", HSL),
    noop("grpc_ssl_server_name", HSL),
    noop("grpc_ssl_protocols", HSL),
    noop("grpc_ssl_ciphers", HSL),
    todo("grpc_intercept_errors", HSL),
    todo("grpc_bind", HSL),
    todo("grpc_ssl_certificate", HSL),
    todo("grpc_ssl_certificate_key", HSL),
    d("auth_request", HSL),
    d("auth_request_set", HSL),
    data("split_clients", H),
    todo("secure_link", HSL),
    todo("ssi", HSLI),
    todo("add_trailer", HSLI),
    todo("limit_rate", HSLI),
    d("autoindex", HSL),
    d("autoindex_format", HSL),
    d("autoindex_exact_size", HSL),
    d("autoindex_localtime", HSL),
    d("precompressed", HSL),
    d("gzip_static", HSL),
    d("brotli_static", HSL),
    d("zstd_static", HSL),
    // upstream block
    blk("upstream", H),
    d("least_conn", U),
    d("ip_hash", U),
    d("hash", U),
    d("random", U),
    d("least_time", U),
    d("health_check", U),
    d("sticky", U),
    d("queue", U),
    d("outlier_detection", U),
    d("circuit_breaker", U),
    d("keepalive", U),
    d("keepalive_time", U),
    d("resolver_interval", c(H, U)),
    noop("zone", U),
    // FastCGI
    d("fastcgi_pass", c(L, I)),
    d("fastcgi_param", HSL),
    d("fastcgi_index", HSL),
    d("fastcgi_split_path_info", L),
    d("fastcgi_hide_header", HSL),
    d("fastcgi_connect_timeout", HSL),
    d("fastcgi_read_timeout", HSL),
    d("fastcgi_send_timeout", HSL),
    noop("fastcgi_buffers", HSL),
    noop("fastcgi_buffer_size", HSL),
    noop("fastcgi_busy_buffers_size", HSL),
    noop("fastcgi_temp_path", HSL),
    noop("fastcgi_max_temp_file_size", HSL),
    noop("fastcgi_request_buffering", HSL),
    noop("fastcgi_keep_conn", HSL),
    noop("fastcgi_intercept_errors", HSL),
    // static files
    d("root", HSLI),
    d("alias", L),
    d("index", HSL),
    d("default_type", HSL),
    d("expires", HSLI),
    d("charset", HSLI),
    d("charset_types", HSL),
    d("stub_status", c(S, L)),
    noop("sendfile", HSLI),
    noop("sendfile_max_chunk", HSL),
    noop("tcp_nopush", HSL),
    noop("tcp_nodelay", HSL),
    noop("open_file_cache", HSL),
    noop("open_file_cache_valid", HSL),
    noop("open_file_cache_min_uses", HSL),
    noop("open_file_cache_errors", HSL),
    noop("aio", HSL),
    noop("directio", HSL),
    noop("output_buffers", HSL),
    noop("postpone_output", HSL),
    noop("log_not_found", HSL),
    noop("log_subrequest", HSL),
    noop("etag", HSL),
    noop("if_modified_since", HSL),
    noop("disable_symlinks", HSL),
    noop("msie_padding", HSL),
    noop("port_in_redirect", HSL),
    noop("server_name_in_redirect", HSL),
    noop("absolute_redirect", HSL),
    noop("merge_slashes", HS),
    noop("server_tokens", HSL),
    noop("resolver", HSL),
    noop("resolver_timeout", HSL),
    noop("client_body_buffer_size", HSL),
    noop("client_header_buffer_size", HS),
    noop("large_client_header_buffers", HS),
    noop("client_body_temp_path", HSL),
    noop("client_body_in_file_only", HSL),
    noop("reset_timedout_connection", HSL),
    noop("lingering_close", HSL),
    noop("lingering_time", HSL),
    noop("lingering_timeout", HSL),
    noop("keepalive_disable", HSL),
    noop("server_names_hash_max_size", H),
    noop("server_names_hash_bucket_size", H),
    noop("map_hash_max_size", H),
    noop("map_hash_bucket_size", H),
    noop("types_hash_max_size", HSL),
    noop("types_hash_bucket_size", HSL),
    noop("variables_hash_max_size", H),
    noop("variables_hash_bucket_size", H),
    // response headers and body filters
    d("add_header", HSLI),
    // ACME (automatic certificates)
    d("acme", S),
    d("acme_ca", H),
    d("acme_email", H),
    d("acme_storage", H),
    d("acme_renew_before", H),
    d("acme_key_type", H),
    d("acme_hook", H),
    d("acme_challenge", HS),
    d("acme_dns", HS),
    d("acme_dns_propagation", HS),
    d("alt_svc", HSL),
    d("gzip", HSLI),
    d("gzip_types", HSL),
    d("gzip_comp_level", HSL),
    d("gzip_min_length", HSL),
    d("gzip_proxied", HSL),
    d("gzip_vary", HSL),
    noop("gzip_buffers", HSL),
    noop("gzip_http_version", HSL),
    noop("gzip_disable", HSL),
    d("brotli", HSLI),
    d("brotli_types", HSL),
    d("brotli_comp_level", HSL),
    d("brotli_min_length", HSL),
    noop("brotli_window", HSL),
    noop("brotli_buffers", HSL),
    d("zstd", HSLI),
    d("zstd_types", HSL),
    d("zstd_comp_level", HSL),
    d("zstd_min_length", HSL),
    noop("zstd_buffers", HSL),
    // OpenTelemetry
    d("otel_exporter", H),
    d("otel_service_name", H),
    d("otel_resource_attr", H),
    d("otel_trace", HSL),
    d("otel_trace_context", HSL),
    d("otel_sample_ratio", HSL),
    d("otel_span_name", HSL),
    d("otel_span_attr", HSL),
    d("sub_filter", HSL),
    d("sub_filter_once", HSL),
    d("sub_filter_types", HSL),
    d("sub_filter_last_modified", HSL),
    // rate and connection limits
    d("limit_req_zone", H),
    d("limit_req", HSLI),
    d("limit_req_status", HSL),
    d("limit_req_dry_run", HSL),
    noop("limit_req_log_level", HSL),
    d("limit_conn_zone", H),
    d("limit_conn", HSLI),
    d("limit_conn_status", HSL),
    d("limit_conn_dry_run", HSL),
    noop("limit_conn_log_level", HSL),
    // WAF
    d("modsecurity", HSLI),
    d("modsecurity_rules_file", HSL),
    d("modsecurity_rules", HSL),
    d("modsecurity_rules_remote", HSL),
    noop("modsecurity_transaction_id", HSL),
    // logging
    d("log_format", H),
    d("access_log", HSLI),
    noop("open_log_file_cache", HSL),
    // TLS
    d("ssl_certificate", HS),
    d("ssl_certificate_key", HS),
    d("ssl_protocols", HS),
    d("ssl_verify_client", HS),
    d("ssl_client_certificate", HS),
    noop("ssl_ciphers", HS),
    noop("ssl_ecdh_curve", HS),
    noop("ssl_prefer_server_ciphers", HS),
    noop("ssl_session_cache", HS),
    noop("ssl_session_timeout", HS),
    noop("ssl_session_tickets", HS),
    noop("ssl_session_ticket_key", HS),
    noop("ssl_dhparam", HS),
    noop("ssl_stapling", HS),
    noop("ssl_stapling_verify", HS),
    noop("ssl_trusted_certificate", HS),
    noop("ssl_verify_depth", HS),
    noop("ssl_buffer_size", HS),
    noop("ssl", HS),
    noop("ssl_early_data", HS),
    todo("ssl_reject_handshake", HS),
    noop("http2_max_concurrent_streams", HS),
    noop("http2_chunk_size", HSL),
    noop("http2_body_preread_size", HS),
    noop("http2_push", HSL),
    noop("http2_push_preload", HSL),
    noop("http3", HS),
    noop("http3_hq", HS),
    noop("http3_max_concurrent_streams", HS),
    noop("http3_stream_buffer_size", HS),
    noop("quic_retry", HS),
    noop("quic_gso", HS),
    noop("quic_host_key", HS),
];

/// Every core directive.
pub fn all() -> impl Iterator<Item = &'static DirectiveSpec> {
    CORE.iter().chain(PROXY_CACHE.iter()).chain(FASTCGI_CACHE.iter()).chain(STREAM.iter()).chain(CONTROL.iter()).chain(WASM_STUB.iter())
}
