# RATHOR.AI™ Adapter & Policy-Pack SDK (`rathor-policy-pack-1`) — DRAFT

> **Status:** `DRAFT` — Offline local reference SDK and conformance contract.
> **Honesty Notice:** Adapters evaluate local synthetic or caller-supplied requests offline and emit `RT-RECEIPT-v1` hash-chained evidence bundles. This SDK is not a live SaaS connector or regulatory certification. AG-SML v1.2 is source-available, not OSI open source.

## 1. Schemas

- **Policy Pack:** `docs/integrations/rathor-policy-pack-1.schema.json`
- **Adapter Input:** `docs/integrations/rathor-adapter-input-1.schema.json`
- **Receipt Output:** `docs/integrations/rt-receipt-v1.schema.json`

## 2. Adapter Contract (Node.js / Offline)

Any adapter module tested with `conformance` exports:

```js
module.exports = {
  name: 'my-adapter',
  /**
   * Evaluate one request against a policy pack name or loaded pack object.
   * May be sync or async. Returns { decision: 'ALLOW'|'REVIEW'|'DENY', request_id, policy_version, decision_sha256, trace }.
   */
  async evaluate(request, policyPackName) { ... },
  /**
   * Evaluate a list of requests and write a verifiable RT-RECEIPT-v1 bundle directory (receipts.jsonl + manifest.json).
   */
  async emitBundle(requests, policyPackName, outDir) { ... },
};
```

## 3. CLI Commands

```bash
# Lint a policy pack
node tools/adapter-sdk/cli.js policy lint tools/foundry-adapter/policies/default-governance.json

# Test expected-decision fixtures against a policy pack
node tools/adapter-sdk/cli.js policy test tools/foundry-adapter/policies/default-governance.json tools/adapter-sdk/fixtures/default-policy-fixtures.json

# Run offline conformance suite against any sample or third-party adapter
node tools/adapter-sdk/cli.js conformance tools/adapter-sdk/samples/mcp-host-adapter.js
node tools/adapter-sdk/cli.js conformance tools/adapter-sdk/samples/http-loopback-adapter.js
node tools/adapter-sdk/cli.js conformance tools/adapter-sdk/samples/batch-file-adapter.js
```

## 4. Bundled Offline Sample Adapters

1. **MCP Host Adapter** (`tools/adapter-sdk/samples/mcp-host-adapter.js`) — calls `rathor-mcp` JSON-RPC `rathor_evaluate_action` in-process and emits `RT-RECEIPT-v1` bundles.
2. **Loopback HTTP/Webhook Adapter** (`tools/adapter-sdk/samples/http-loopback-adapter.js`) — binds an ephemeral `127.0.0.1:0` HTTP server for each call/batch, evaluates POSTed JSON offline, and closes cleanly.
3. **Batch File Adapter** (`tools/adapter-sdk/samples/batch-file-adapter.js`) — reads JSONL request batches from disk, evaluates deterministically, and writes a verifiable `RT-RECEIPT-v1` bundle.

---
*© 2026 Autonomicity Games Inc. | Contact: info@Rathor.ai*
