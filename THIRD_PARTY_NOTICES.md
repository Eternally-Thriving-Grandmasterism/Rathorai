# Third-party notices

Rathor.ai (formerly Ra-Thor) v1 in this repository uses the dependencies below. Third-party components keep their own licences. They are not relicensed by Autonomicity Games Inc., and AG-SML and COMMERCIAL_LICENSE.md do not replace those licences.

## Rust workspace

The Rust crates are listed in root `Cargo.lock`. Direct dependencies include serde, serde_json, thiserror, chrono, uuid, sha2, nalgebra, rand, and, for optional features, tokio and axum, plus their transitive dependencies. Each crate keeps the licence declared by its publisher. This repository does not vendor those sources.

## Node tools

`tools/foundry-adapter/` and `tools/rathor-mcp/` are zero-dependency Node.js programs. They use only the Node.js runtime and its built-in modules. They have no npm dependencies.

## Sandbox API worker

`workers/api/` is undeployed sandbox code. Its `package.json` declares development and test dependencies `sql.js` and `vitest`. `sql.js` is MIT-licensed. `vitest` is MIT-licensed. Wrangler is not a declared dependency of this worker package.

Contact: info@Rathor.ai
