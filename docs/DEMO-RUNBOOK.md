# RATHOR.AI™ Cold-Clone Demo Runbook (v1)

**Owner:** Autonomicity Games Inc. (`© 2026 Autonomicity Games Inc.`) | **Author:** Sherif (AlphaProMega) Botros  
**Prerequisites:** Node.js 20+ and Rust 1.85+ (`cargo`, `rustc`, `clippy`). All demos below run **100% offline** with zero network calls and zero API keys.

---

## Demo 1 — Governance Adapter, Hash-Chained Audit Bundle & Tamper Detection

Evaluates three synthetic Canadian infrastructure scenarios (one `ALLOW`, one `REVIEW`, one `DENY`), exports a SHA-256 hash-chained audit bundle (`events.jsonl` + `manifest.json`), replays deterministically to confirm the exact same `head_hash`, verifies the bundle offline, and mutates a single decision to prove the verifier catches the tamper and identifies the exact line and field.

```bash
# Run the full interactive replay (deterministic head_hash: ad48534d9f00cca66c168c07d990890b72bc893282f0f0996ae30d11ea515171)
node tools/foundry-adapter/cli.js replay

# List built-in declarative JSON policy packs
node tools/foundry-adapter/cli.js policies

# Run automated CLI, policy-pack, and Ed25519 signature test suites
node tests/foundry-adapter-cli-1.test.js
node tests/foundry-adapter-policy-ed25519-1.test.js
```

**Expected result:**
- Replay exits `0`, prints identical `head_hash` across both runs (`ad48534d9f00cca66c168c07d990890b72bc893282f0f0996ae30d11ea515171` under the default policy), and confirms tamper detection catches the mutated event.
- Both test scripts exit `0` with 100% passing assertions.

---

## Demo 2 — Stdio MCP Server & Drop-In Kits (`claude` / `cursor`)

Verifies the zero-dependency stdio MCP server (`tools/rathor-mcp/server.js`) and the drop-in configuration kits under `kits/claude/` and `kits/cursor/`.

```bash
# Run the MCP server self-test
node tools/rathor-mcp/test.js

# Run the stdio MCP integration suite and drop-in kits verification suite
node tests/rathor-mcp-stdio-1.test.js
node tests/rathor-dropin-kits-1.test.js
```

**Expected result:**
- All three Node.js test scripts exit `0` with 100% passing checks and zero skipped tests.

---

## Demo 3 — Rust Admission Gate (`mercy-admit`) & 12-Step Governed Tool-Call Demo

Demonstrates the Rust Layer-0 admission shell (`mercy-security`), prefix scoring (`lattice-conductor-v14`), and the 12-step offline governed tool-call harness (`mercy-demo-harness`).

```bash
# Run the full Rust workspace test suite and clippy lint check (zero skipped members)
cargo test --workspace
cargo clippy --workspace --all-targets

# Run the 12-step governed tool-call demo
cargo run -p mercy-demo-harness -- scenario --auto

# Exercise the mercy-admit CLI directly on a benign vs blocked fixture
cargo run -p mercy-security --bin mercy-admit -- fixtures/mercy-security/benign/model_card_clean.md
cargo run -p mercy-security --bin mercy-admit -- fixtures/mercy-security/blocked/shell_network_combo.txt || true
```

**Expected result:**
- `cargo test --workspace` and `cargo clippy --workspace --all-targets` exit `0` across all 5 workspace crates.
- `mercy-demo-harness` executes all 12 scripted tool-call steps through the MCP-shaped JSON-RPC shim. After step 12 the command exits `0`; it does not print a separate final summary line.
- `mercy-admit` admits the benign fixture and blocks the shell-network combo fixture (non-zero exit on block).

---

## Sandbox Bonus Check — Undeployed API Worker (`workers/api/`)

> **Reminder:** `workers/api/` is **undeployed sandbox code**, not a live `api.rathor.ai` service.

```bash
npm --prefix workers/api ci
npm --prefix workers/api test
```

**Expected result:** Vitest exits `0` with all tests passing (346/346).

---

## Upcoming — Demo 4 (Bounded Follow-Up PR)

**Demo 4** will bridge `mercy-demo-harness` Rust `DecisionRecord` outputs directly into the `tools/foundry-adapter/` SHA-256 hash-chained audit bundle and offline verifier, proving end-to-end Rust-to-bundle tamper evidence. It is tracked as a bounded follow-up PR after v1 bootstrap sign-off (Jan 3, 2027 cutoff; roadmap fallback if deferred).
