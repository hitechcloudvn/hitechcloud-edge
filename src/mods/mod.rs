//! First-party modules: built on `edge-api` like third-party ones, always compiled in.
pub mod forward_auth;
pub mod headers;
pub mod jwt;
#[cfg(feature = "wasm")]
pub mod wasm;
