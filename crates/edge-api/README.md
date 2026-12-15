# edge-api

Module API of [hitechcloud-edge](https://github.com/hitechcloudvn/hitechcloud-edge): what a module crate implements
to add directives and request hooks to a custom build of the edge (see `edge-build`).

- No dependency on Pingora or on the edge's internal types; versioned with semver independently of the edge.
- 0.x: may change in minor versions (documented in the edge's release notes); 1.0 is planned with edge 2.0.

A module crate exports `pub fn module() -> Box<dyn edge_api::Module>`. See the documentation of the edge
(`docs/en/extensions.md`) and the example in `examples/modules/hello`.

License: Apache-2.0.
