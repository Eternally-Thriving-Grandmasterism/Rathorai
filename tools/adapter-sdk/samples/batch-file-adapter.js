'use strict';

// Sample Adapter (c): Offline Batch File Adapter (JSONL file -> RT-RECEIPT-v1 bundle)
const fs = require('fs');
const os = require('os');
const path = require('path');
const adapterLib = require('../../foundry-adapter/lib');
const rathorVerify = require('../../rathor-cli/verify');

async function evaluate(request, policyPackName) {
  const policy = adapterLib.loadPolicyPack(policyPackName || 'default-governance');
  return adapterLib.evaluate(request, policy);
}

async function processBatchFile(inputJsonlPath, policyPackName, outDir) {
  const policy = adapterLib.loadPolicyPack(policyPackName || 'default-governance');
  const lines = fs.readFileSync(inputJsonlPath, 'utf8').split('\n').map((l) => l.trim()).filter(Boolean);
  const entries = [];
  for (let i = 0; i < lines.length; i++) {
    const req = JSON.parse(lines[i]);
    const rec = adapterLib.evaluate(req, policy);
    entries.push({
      source: 'foundry-adapter',
      receipt_id: rec.request_id || ('batch-' + (i + 1)),
      actor: req.actor || 'batch-runner',
      action: req.action || 'evaluate',
      verdict: rec.decision,
      policy_version: rec.policy_version,
      reason_codes: (rec.trace || []).filter((t) => t.result !== 'PASS').map((t) => t.rule),
      payload_sha256: rec.input_sha256,
      engine_record: { adapter: 'batch-file-adapter', decision_sha256: rec.decision_sha256 },
    });
  }
  return rathorVerify.buildRtReceiptBundle(entries, outDir);
}

async function emitBundle(requests, policyPackName, outDir) {
  const tmp = fs.mkdtempSync(path.join(os.tmpdir(), 'rathor-batch-'));
  try {
    const inFile = path.join(tmp, 'requests.jsonl');
    fs.writeFileSync(inFile, requests.map((r) => JSON.stringify(r)).join('\n') + '\n', 'utf8');
    return await processBatchFile(inFile, policyPackName, outDir);
  } finally {
    fs.rmSync(tmp, { recursive: true, force: true });
  }
}

module.exports = { name: 'batch-file-adapter', evaluate, processBatchFile, emitBundle };
