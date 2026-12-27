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

## Demo 4 — One Tamper-Evident Trail Across Engines (Rust + Adapter + Ed25519)

Bridges Rust `mercy-demo-harness` / `mercy-security` `DecisionRecord` outputs directly into the `tools/foundry-adapter/` SHA-256 hash-chained audit bundle (with per-engine `source` tags: `foundry-adapter`, `mercy-security`, `mercy-demo-harness`), proves deterministic `head_hash` across repeated runs, signs and verifies with optional Ed25519 signatures, and mutates a single bridged Rust decision to prove the offline verifier catches the tamper and names the exact line.

```bash
# Option A: Standalone Demo 4 against the deterministic sample Rust trail fixture (< 1s)
node tools/foundry-adapter/cli.js demo4

# Option B: Live end-to-end Rust-to-bundle Demo 4 (< 3 min offline)
cargo run -q -p mercy-demo-harness -- scenario --auto --trail /tmp/rathor-demo4-trail.jsonl
node tools/foundry-adapter/cli.js demo4 --trail /tmp/rathor-demo4-trail.jsonl

# Bridge manually into a directory + verify with the existing verifier
node tools/foundry-adapter/cli.js bridge \
  --trail /tmp/rathor-demo4-trail.jsonl \
  --in tools/foundry-adapter/fixtures/sample-requests.json \
  --out /tmp/rathor-demo4-bundle
node tools/foundry-adapter/cli.js verify /tmp/rathor-demo4-bundle

# Run automated Demo 4 unified-trail verification suite
node tests/demo4-unified-trail-1.test.js
```

**Expected result:**
- `demo4` exits `0` with `DEMO 4 OK`, printing identical `head_hash` on both runs, `VALID` on the original bundle + Ed25519 signature, and `TAMPERED / INVALID` naming the exact mutated Rust `mercy-security` line.
- `tests/demo4-unified-trail-1.test.js` exits `0` with 100% passing checks.

---

## One-Command Offline Demo & Verification Runners

Run every demo (Demos 1–4 + undeployed sandbox Worker tests) or the full verification suite in one offline command:

```bash
# Run Demos 1–4 + sandbox Worker checks with PASS/FAIL summary
./scripts/demo-all.sh
# or: make demo

# Run the complete verification suite (Rust tests + clippy + Node tools + Demo 4 + Worker + claim/secrets sweep)
./scripts/verify.sh
# or: make verify
```

Offline recorded terminal captures for NDA/no-network walkthrough backup live under [`docs/demo-captures/`](demo-captures/README.md).
