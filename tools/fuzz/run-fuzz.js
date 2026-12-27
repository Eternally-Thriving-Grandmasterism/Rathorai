#!/usr/bin/env node
'use strict';

// RATHOR.AI™ Deterministic Fuzz & Mutation Regression Harness (C4)
// Zero external dependencies. Offline.
// © 2026 Autonomicity Games Inc. | Author: Sherif (AlphaProMega) Botros

const assert = require('assert');
const crypto = require('crypto');
const fs = require('fs');
const os = require('os');
const path = require('path');
const { PassThrough } = require('stream');
const sdk = require('../adapter-sdk/lib');
const rathorVerify = require('../rathor-cli/verify');
const mcp = require('../rathor-mcp/server');

const CORPUS_DIR = path.join(__dirname, 'corpus');

function fuzzPolicyParsing() {
  const corpus = JSON.parse(fs.readFileSync(path.join(CORPUS_DIR, 'policy-json-corpus.json'), 'utf8'));
  const tmp = fs.mkdtempSync(path.join(os.tmpdir(), 'rathor-fuzz-pol-'));
  try {
    let rejected = 0;
    for (let i = 0; i < corpus.length; i++) {
      const f = path.join(tmp, 'case-' + i + '.json');
      fs.writeFileSync(f, corpus[i], 'utf8');
      const res = sdk.lintPolicyPackFile(f);
      assert.strictEqual(res.ok, false, 'malformed policy corpus #' + i + ' should not lint ok');
      rejected += 1;
    }
    return { cases: corpus.length, rejected };
  } finally {
    fs.rmSync(tmp, { recursive: true, force: true });
  }
}

function fuzzReceiptVerifierMutations() {
  const tmp = fs.mkdtempSync(path.join(os.tmpdir(), 'rathor-fuzz-rcpt-'));
  try {
    const { privateKey, publicKey } = crypto.generateKeyPairSync('ed25519');
    const privPath = path.join(tmp, 'priv.pem');
    const pubPath = path.join(tmp, 'pub.pem');
    fs.writeFileSync(privPath, privateKey.export({ type: 'pkcs8', format: 'pem' }));
    fs.writeFileSync(pubPath, publicKey.export({ type: 'spki', format: 'pem' }));

    const baseEntries = [
      { source: 'foundry-adapter', receipt_id: 'm-1', verdict: 'ALLOW', policy_version: 'p1', actor: 'a', action: 'read', reason_codes: [], engine_record: { n: 1 } },
      { source: 'council', receipt_id: 'm-2', verdict: 'ADMIT', policy_version: 'p1', actor: 'b', action: 'vote', reason_codes: [], engine_record: { n: 2 } },
      { source: 'mercy-security', receipt_id: 'm-3', verdict: 'BLOCK', policy_version: 'p1', actor: 'c', action: 'scan', reason_codes: ['X'], engine_record: { n: 3 } },
    ];

    function makeFresh(name) {
      const d = path.join(tmp, name);
      rathorVerify.buildRtReceiptBundle(baseEntries, d, { privateKeyPath: privPath });
      const clean = rathorVerify.verifyTarget(d, { publicKeyPath: pubPath, requireSignature: true });
      assert.strictEqual(clean.ok, true, 'fresh bundle must verify');
      return d;
    }

    const mutations = [
      ['mut_verdict_flip', (d) => {
        const p = path.join(d, 'receipts.jsonl');
        fs.writeFileSync(p, fs.readFileSync(p, 'utf8').replace('"ALLOW"', '"DENY"'));
      }],
      ['mut_swap_prev_and_hash', (d) => {
        const p = path.join(d, 'receipts.jsonl');
        const lines = fs.readFileSync(p, 'utf8').trim().split('\n').map((l) => JSON.parse(l));
        const t = lines[1].hash; lines[1].hash = lines[1].prev_hash; lines[1].prev_hash = t;
        fs.writeFileSync(p, lines.map((l) => JSON.stringify(l)).join('\n') + '\n');
      }],
      ['mut_reorder_entries', (d) => {
        const p = path.join(d, 'receipts.jsonl');
        const lines = fs.readFileSync(p, 'utf8').trim().split('\n');
        fs.writeFileSync(p, [lines[0], lines[2], lines[1]].join('\n') + '\n');
      }],
      ['mut_seq_gap', (d) => {
        const p = path.join(d, 'receipts.jsonl');
        const lines = fs.readFileSync(p, 'utf8').trim().split('\n').map((l) => JSON.parse(l));
        lines[2].seq = 4;
        fs.writeFileSync(p, lines.map((l) => JSON.stringify(l)).join('\n') + '\n');
      }],
      ['mut_forged_signature', (d) => {
        const p = path.join(d, 'signature.json');
        const sig = JSON.parse(fs.readFileSync(p, 'utf8'));
        const buf = Buffer.from(sig.signature_base64, 'base64');
        buf[0] ^= 0xff;
        sig.signature_base64 = buf.toString('base64');
        fs.writeFileSync(p, JSON.stringify(sig));
      }],
      ['mut_truncated_signature', (d) => {
        const p = path.join(d, 'signature.json');
        const sig = JSON.parse(fs.readFileSync(p, 'utf8'));
        sig.signature_base64 = sig.signature_base64.slice(0, 12);
        fs.writeFileSync(p, JSON.stringify(sig));
      }],
      ['mut_stripped_signature', (d) => {
        fs.unlinkSync(path.join(d, 'signature.json'));
      }],
      ['mut_manifest_head_hash', (d) => {
        const p = path.join(d, 'manifest.json');
        const m = JSON.parse(fs.readFileSync(p, 'utf8'));
        m.head_hash = 'f'.repeat(64);
        fs.writeFileSync(p, JSON.stringify(m));
      }],
      ['mut_manifest_event_count', (d) => {
        const p = path.join(d, 'manifest.json');
        const m = JSON.parse(fs.readFileSync(p, 'utf8'));
        m.event_count = 99;
        fs.writeFileSync(p, JSON.stringify(m));
      }],
      ['mut_corrupt_json_line', (d) => {
        const p = path.join(d, 'receipts.jsonl');
        fs.appendFileSync(p, '{corrupt json\n');
      }],
    ];

    for (const [name, mutate] of mutations) {
      const d = makeFresh(name);
      mutate(d);
      const res = rathorVerify.verifyTarget(d, { publicKeyPath: pubPath, requireSignature: true });
      assert.strictEqual(res.ok, false, 'verifier MUST reject mutation: ' + name);
    }
    return { mutations: mutations.length, rejected: mutations.length };
  } finally {
    fs.rmSync(tmp, { recursive: true, force: true });
  }
}

function fuzzMcpStdioFraming() {
  const corpus = JSON.parse(fs.readFileSync(path.join(CORPUS_DIR, 'mcp-frames-corpus.json'), 'utf8'));
  const input = new PassThrough();
  const output = new PassThrough();
  const outChunks = [];
  output.on('data', (c) => outChunks.push(c));

  mcp.startStdioServer(input, output);
  for (const item of corpus) {
    if (Array.isArray(item.chunks)) {
      for (const ch of item.chunks) input.write(ch);
    } else {
      input.write(item.raw);
    }
  }
  // Oversized >1 MiB frame followed by valid recovery ping
  input.write('{"jsonrpc":"2.0","id":99,"method":"ping","pad":"' + 'x'.repeat(1024 * 1024 + 64) + '"}\n');
  input.write('{"jsonrpc":"2.0","id":100,"method":"ping"}\n');
  input.end();

  const lines = Buffer.concat(outChunks).toString('utf8').split('\n').filter(Boolean);
  const parsed = lines.map((l) => JSON.parse(l));
  const recovery = parsed.find((m) => m.id === 100);
  assert.ok(recovery && recovery.result && !recovery.error, 'MCP framing must recover cleanly after fuzz + oversized frame');
  return { cases: corpus.length + 1, responses: parsed.length, recovered: true };
}

function main() {
  console.log('=== fuzz-regression-1 (C4) ===');
  const p = fuzzPolicyParsing();
  console.log('  PASS  policy JSON fuzz corpus (' + p.rejected + '/' + p.cases + ' malformed rejected, 0 panics)');
  const r = fuzzReceiptVerifierMutations();
  console.log('  PASS  RT-RECEIPT-v1 verifier mutations (' + r.rejected + '/' + r.mutations + ' rejected)');
  const m = fuzzMcpStdioFraming();
  console.log('  PASS  MCP stdio framing corpus (' + m.cases + ' frames, ' + m.responses + ' JSON-RPC replies, recovered)');
  console.log('\n3 suites passed, 0 failed');
}

if (require.main === module) main();

module.exports = { main, fuzzPolicyParsing, fuzzReceiptVerifierMutations, fuzzMcpStdioFraming };
