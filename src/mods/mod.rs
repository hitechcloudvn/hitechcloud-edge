//! First-party modules: built on `edge-api` like third-party ones, always compiled in.
pub mod challenge;
pub mod crowdsec;
pub mod envoy;
pub mod ext_authz;
pub mod ext_proc;
pub mod forward_auth;
pub mod headers;
pub mod ipset;
pub mod jwe;
pub mod jwt;
pub mod oidc;
pub mod pb;
#[cfg(feature = "wasm")]
pub mod wasm;
