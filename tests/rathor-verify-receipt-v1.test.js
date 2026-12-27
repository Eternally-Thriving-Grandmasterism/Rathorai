'use strict';

// Wave B1 + B6 end-to-end verification tests for RT-RECEIPT-v1 & `rathor verify`
const assert = require('assert');
const crypto = require('crypto');
const fs = require('fs');
const os = require('os');
const path = require('path');
const { execFileSync } = require('child_process');

const repoRoot = path.resolve(__dirname, '..');
const cliPath = path.join(repoRoot, 'tools/rathor-cli/cli.js');
const {
  verifyTarget,
  buildRtReceiptBundle,
  canonical,
  sha256,
  GENESIS_HASH,
} = require('../tools/rathor-cli/verify');

const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'rathor-verify-test-'));
let passed = 0;

function test(name, fn) {
  fn();
  passed += 1;
  console.log('  PASS:', name);
}

try {
  console.log('=== RT-RECEIPT-v1 & rathor verify test suite ===');

  // 1. Live mercy-demo-harness RT-RECEIPT-v1 chain
  const harnessTrail = path.join(tmpDir, 'harness.jsonl');
  const harnessReceipts = path.join(tmpDir, 'harness.receipts.jsonl');
  execFileSync('cargo', [
    'run', '-q', '-p', 'mercy-demo-harness', '--',
    'scenario', '--auto', '--trail', harnessTrail, '--receipts', harnessReceipts,
  ], { cwd: repoRoot, stdio: 'pipe' });

  test('verifies live mercy-demo-harness RT-RECEIPT-v1 chain via CLI', () => {
    const out = execFileSync(process.execPath, [cliPath, 'verify', harnessReceipts, '--json'], { encoding: 'utf8' });
    const parsed = JSON.parse(out);
    assert.strictEqual(parsed.ok, true);
    assert.strictEqual(parsed.format, 'RT-RECEIPT-v1');
    assert.ok(parsed.count >= 25);
    assert.deepStrictEqual(parsed.sources, ['mercy-demo-harness', 'mercy-security']);
  });

  test('detects single-line tamper in mercy-demo-harness RT-RECEIPT-v1 chain', () => {
    const tamperedPath = path.join(tmpDir, 'harness-tampered.receipts.jsonl');
    const lines = fs.readFileSync(harnessReceipts, 'utf8').trim().split('\n');
    const rec = JSON.parse(lines[2]);
    rec.verdict = 'ALLOW';
    lines[2] = JSON.stringify(rec);
    fs.writeFileSync(tamperedPath, lines.join('\n') + '\n', 'utf8');
    const res = verifyTarget(tamperedPath);
    assert.strictEqual(res.ok, false);
    assert.ok(res.errors.some((e) => e.includes('line 3')));
  });

  // 2. Live council_simulator --bundle RT-RECEIPT-v1 bundle
  const councilDir = path.join(tmpDir, 'council-bundle');
  execFileSync('cargo', [
    'run', '-q', '-p', 'council', '--bin', 'council_simulator', '--',
    '--bundle', councilDir,
  ], { cwd: repoRoot, stdio: 'pipe' });

  test('verifies live council_simulator RT-RECEIPT-v1 bundle via CLI', () => {
    const out = execFileSync(process.execPath, [cliPath, 'verify', councilDir, '--json'], { encoding: 'utf8' });
    const parsed = JSON.parse(out);
    assert.strictEqual(parsed.ok, true);
    assert.strictEqual(parsed.format, 'RT-RECEIPT-v1');
    assert.strictEqual(parsed.count, 2);
    assert.deepStrictEqual(parsed.sources, ['council']);
  });

  // 3. Foundry adapter bundle verification via rathor verify
  const adapterDir = path.join(tmpDir, 'adapter-bundle');
  const adapterLib = require('../tools/foundry-adapter/lib');
  const sampleReqs = [
    { request_id: 'req-b1-1', actor_id: 'analyst-1', action_type: 'query_ontology', target_resource: 'synthetic_orders', region: 'CA', parameters: { limit: 10 } },
    { request_id: 'req-b1-2', actor_id: 'analyst-1', action_type: 'export_data', target_resource: 'pii_table', region: 'CA', parameters: { format: 'csv' } },
  ];
  adapterLib.writeBundle(sampleReqs, adapterDir, adapterLib.loadPolicyPack('default-governance'));

  test('verifies foundry-adapter bundle via rathor verify', () => {
    const out = execFileSync(process.execPath, [cliPath, 'verify', adapterDir, '--json'], { encoding: 'utf8' });
    const parsed = JSON.parse(out);
    assert.strictEqual(parsed.ok, true);
    assert.strictEqual(parsed.format, 'foundry-aip-audit-bundle-1');
    assert.ok(parsed.count >= 1);
  });

  // 4. RT-EVIDENCE-v1 chain verification & tamper detection
  test('verifies RT-EVIDENCE-v1 chain and catches mutation', () => {
    const makeEv = (prev, subject, decision) => {
      const rec = {
        actor: 'agent-1',
        auditor: 'lattice-conductor-v14',
        claim: 'policy check',
        decision,
        directive: 'DIRECTIVE-1',
        evidence_pointers: ['ptr-a', 'ptr-b'],
        input: 'synthetic input',
        kind: 'decision',
        previous_hash: prev,
        scope: 'unit-test',
        subject,
        timestamp: 1766700000,
      };
      const map = { ...rec, evidence_pointers: rec.evidence_pointers.join(','), timestamp: String(rec.timestamp) };
      rec.hash = sha256('RT-EVIDENCE-v1\n' + canonical(map));
      return rec;
    };
    const e1 = makeEv(GENESIS_HASH, 'sub-1', 'allow');
    const e2 = makeEv(e1.hash, 'sub-2', 'block');
    const evPath = path.join(tmpDir, 'evidence.jsonl');
    fs.writeFileSync(evPath, JSON.stringify(e1) + '\n' + JSON.stringify(e2) + '\n', 'utf8');
    const okRes = verifyTarget(evPath);
    assert.strictEqual(okRes.ok, true);
    assert.strictEqual(okRes.format, 'RT-EVIDENCE-v1');
    assert.strictEqual(okRes.count, 2);

    const badPath = path.join(tmpDir, 'evidence-bad.jsonl');
    fs.writeFileSync(badPath, JSON.stringify(e1) + '\n' + JSON.stringify({ ...e2, decision: 'allow' }) + '\n', 'utf8');
    const badRes = verifyTarget(badPath);
    assert.strictEqual(badRes.ok, false);
    assert.ok(badRes.errors.some((e) => e.includes('line 2')));
  });

  // 5. Cross-engine merged RT-RECEIPT-v1 bundle + Ed25519 signature
  test('verifies signed cross-engine RT-RECEIPT-v1 bundle across all 5 sources', () => {
    const { privateKey, publicKey } = crypto.generateKeyPairSync('ed25519');
    const privPath = path.join(tmpDir, 'test-priv.pem');
    const pubPath = path.join(tmpDir, 'test-pub.pem');
    fs.writeFileSync(privPath, privateKey.export({ type: 'pkcs8', format: 'pem' }), 'utf8');
    fs.writeFileSync(pubPath, publicKey.export({ type: 'spki', format: 'pem' }), 'utf8');

    const crossDir = path.join(tmpDir, 'cross-bundle');
    buildRtReceiptBundle([
      { source: 'foundry-adapter', receipt_id: 'fa-1', verdict: 'ALLOW', action: 'query_ontology', policy_version: 'enterprise-default-1', reason_codes: ['pass'], engine_record: { decision: 'ALLOW' } },
      { source: 'mercy-security', receipt_id: 'ms-1', verdict: 'BLOCK', action: 'layer0-admission-shell', policy_version: 'admit_or_block.none_low.v1', reason_codes: ['tool:markup_call:exec_shell'], engine_record: { verdict: 'block' } },
      { source: 'mercy-demo-harness', receipt_id: 'mdh-1', verdict: 'BLOCK', action: 'step:read_file', policy_version: 'mercy-demo-harness-1', reason_codes: ['harness:step'], engine_record: { step: 8 } },
      { source: 'lattice-conductor-v14', receipt_id: 'lc-1', verdict: 'RECORD', action: 'evidence_append', policy_version: 'RT-EVIDENCE-v1', reason_codes: ['verified'], engine_record: { directive: 'D1' } },
      { source: 'council', receipt_id: 'cn-1', verdict: 'FAIL', action: 'disable_loop', policy_version: 'council-v14.15.0', reason_codes: ['admission_block'], engine_record: { passed: false } },
    ], crossDir, { privateKeyPath: privPath });

    const out = execFileSync(process.execPath, [
      cliPath, 'verify', crossDir, '--public-key', pubPath, '--require-signature', '--json',
    ], { encoding: 'utf8' });
    const parsed = JSON.parse(out);
    assert.strictEqual(parsed.ok, true);
    assert.strictEqual(parsed.count, 5);
    assert.strictEqual(parsed.sources.length, 5);
    assert.strictEqual(parsed.signature.valid, true);

    // Tamper signature -> must fail
    const sigPath = path.join(crossDir, 'signature.json');
    const sigDoc = JSON.parse(fs.readFileSync(sigPath, 'utf8'));
    sigDoc.signature_base64 = Buffer.from('0'.repeat(64)).toString('base64');
    fs.writeFileSync(sigPath, JSON.stringify(sigDoc, null, 2), 'utf8');
    const failRes = verifyTarget(crossDir, { publicKeyPath: pubPath, requireSignature: true });
    assert.strictEqual(failRes.ok, false);
  });

  console.log('ALL ' + passed + ' RT-RECEIPT-v1 & rathor verify tests PASSED.');
} finally {
  fs.rmSync(tmpDir, { recursive: true, force: true });
}
