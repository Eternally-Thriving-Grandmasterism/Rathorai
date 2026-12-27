'use strict';

// Sample Adapter (a): MCP Host Adapter (offline JSON-RPC via rathor-mcp)
const mcp = require('../../rathor-mcp/server');
const rathorVerify = require('../../rathor-cli/verify');

async function evaluate(request, policyPackName) {
  const resp = mcp.handleMessage({
    jsonrpc: '2.0',
    id: 1,
    method: 'tools/call',
    params: {
      name: 'rathor_evaluate_action',
      arguments: { action: request, policy: policyPackName || 'default-governance' },
    },
  });
  if (!resp || resp.error || !resp.result || resp.result.isError) {
    throw new Error('MCP evaluation error');
  }
  return JSON.parse(resp.result.content[0].text);
}

async function emitBundle(requests, policyPackName, outDir) {
  const entries = [];
  for (let i = 0; i < requests.length; i++) {
    const rec = await evaluate(requests[i], policyPackName);
    entries.push({
      source: 'foundry-adapter',
      receipt_id: rec.request_id || ('mcp-' + (i + 1)),
      actor: requests[i].actor || 'mcp-host',
      action: requests[i].action || 'evaluate',
      verdict: rec.decision,
      policy_version: rec.policy_version,
      reason_codes: (rec.matched_rules || []).map((r) => r.rule),
      payload_sha256: rec.input_sha256,
      engine_record: { adapter: 'mcp-host-adapter', decision_sha256: rec.decision_sha256 },
    });
  }
  return rathorVerify.buildRtReceiptBundle(entries, outDir);
}

module.exports = { name: 'mcp-host-adapter', evaluate, emitBundle };
