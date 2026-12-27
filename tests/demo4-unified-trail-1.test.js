#!/usr/bin/env node
'use strict';
/*
 * Demo 4 automated verification suite: unified cross-engine SHA-256 audit trail.
 * Bridges Rust mercy-demo-harness / mercy-security DecisionRecords + foundry-adapter
 * evaluations into one tamper-evident bundle with optional Ed25519 signature.
 * © 2026 Autonomicity Games Inc. | Author: Sherif (AlphaProMega) Botros
 */
var crypto = require('crypto');
var fs = require('fs');
var os = require('os');
var path = require('path');
var cp = require('child_process');
var lib = require('../tools/foundry-adapter/lib');
var cli = require('../tools/foundry-adapter/cli');

var CLI_PATH = path.resolve(__dirname, '../tools/foundry-adapter/cli.js');
var SAMPLE_REQUESTS = path.resolve(__dirname, '../tools/foundry-adapter/fixtures/sample-requests.json');
var SAMPLE_RUST_TRAIL = path.resolve(__dirname, '../tools/foundry-adapter/fixtures/sample-rust-trail.jsonl');

var passed = 0;
var failed = 0;

function ok(cond, msg) {
  if (cond) { passed += 1; console.log('  PASS: ' + msg); }
  else { failed += 1; console.error('  FAIL: ' + msg); }
}

function runCli(args) {
  return cp.spawnSync(process.execPath, [CLI_PATH].concat(args), { encoding: 'utf8' });
}

console.log('=== Demo 4 Unified Cross-Engine Audit Trail Tests ===');

var tmp = fs.mkdtempSync(path.join(os.tmpdir(), 'rathor-demo4-test-'));
try {
  /* 1. Deterministic combined bundle from fixture inputs */
  var rawReqs = JSON.parse(fs.readFileSync(SAMPLE_REQUESTS, 'utf8'));
  var reqs = Array.isArray(rawReqs) ? rawReqs : rawReqs.requests;
  var trailText = fs.readFileSync(SAMPLE_RUST_TRAIL, 'utf8');
  var b1 = lib.buildCombinedBundle(reqs, trailText);
  var b2 = lib.buildCombinedBundle(reqs, trailText);
  ok(b1.manifest.head_hash === b2.manifest.head_hash, 'combined bundle head_hash is deterministic across runs');
  ok(b1.eventsText === b2.eventsText, 'combined bundle events.jsonl bytes are deterministic across runs');
  ok(b1.manifest.policy_version === lib.BRIDGE_POLICY_VERSION, 'manifest carries unified policy_version');
  ok(b1.counts.foundry_adapter === reqs.length, 'counts all adapter records (' + b1.counts.foundry_adapter + ')');
  ok(b1.counts.mercy_security === 4, 'counts all mercy-security DecisionRecords (' + b1.counts.mercy_security + ')');
  ok(b1.counts.mercy_demo_harness === 3, 'counts all mercy-demo-harness step records (' + b1.counts.mercy_demo_harness + ')');
  ok(b1.manifest.record_count === reqs.length + 7, 'manifest record_count equals combined total');

  /* 2. Source tagging per engine & verdict mapping */
  var parsedLines = b1.eventsText.trim().split('\n').map(function (l) { return JSON.parse(l); });
  ok(parsedLines[0].source === 'foundry-adapter', 'adapter events tagged source=foundry-adapter');
  ok(parsedLines[reqs.length].source === 'mercy-security', 'Rust DecisionRecord tagged source=mercy-security');
  ok(parsedLines[reqs.length + 1].source === 'mercy-demo-harness', 'Rust harness step tagged source=mercy-demo-harness');
  ok(parsedLines[reqs.length].decision === 'ALLOW', 'Rust verdict admit maps to ALLOW');
  ok(parsedLines[reqs.length + 4].decision === 'REVIEW', 'Rust verdict override maps to REVIEW');
  ok(parsedLines[reqs.length + 5].decision === 'DENY', 'Rust verdict block maps to DENY');

  /* 3. Existing verifyBundle validates the combined bundle */
  var vClean = lib.verifyBundle(b1.eventsText, b1.manifest);
  ok(vClean.valid && vClean.problems.length === 0, 'existing verifyBundle accepts combined bundle');

  /* 4. Tamper test: edit one Rust decision and verify exact line is reported */
  var targetIdx = reqs.length + 5; /* 0-based index of the blocked mercy-security DecisionRecord */
  var targetLine = targetIdx + 1;
  var tamperedLines = b1.eventsText.trim().split('\n');
  var tamperedEv = JSON.parse(tamperedLines[targetIdx]);
  tamperedEv.decision_record.rust_record.verdict = 'admit';
  tamperedLines[targetIdx] = lib.canonical(tamperedEv);
  var vTampered = lib.verifyBundle(tamperedLines.join('\n') + '\n', b1.manifest);
  ok(!vTampered.valid, 'tampering one Rust DecisionRecord invalidates bundle');
  ok(vTampered.problems.some(function (p) { return p.line === targetLine && p.field === 'decision_record.decision_sha256'; }),
    'verifier identifies exact mutated Rust line (' + targetLine + ') and decision_sha256');
  ok(vTampered.problems.some(function (p) { return p.line === targetLine && p.field === 'event_hash'; }),
    'verifier identifies broken event_hash on mutated Rust line (' + targetLine + ')');

  /* 5. CLI bridge + Ed25519 signature + CLI verify */
  var kp = crypto.generateKeyPairSync('ed25519');
  var privPath = path.join(tmp, 'test-priv.pem');
  var pubPath = path.join(tmp, 'test-pub.pem');
  fs.writeFileSync(privPath, kp.privateKey.export({ type: 'pkcs8', format: 'pem' }), { mode: 0o600 });
  fs.writeFileSync(pubPath, kp.publicKey.export({ type: 'spki', format: 'pem' }));

  var outDir = path.join(tmp, 'bridged-bundle');
  var rBridge = runCli(['bridge', '--trail', SAMPLE_RUST_TRAIL, '--in', SAMPLE_REQUESTS, '--out', outDir, '--sign-key', privPath]);
  ok(rBridge.status === 0, 'CLI bridge with --sign-key exits 0');
  ok(fs.existsSync(path.join(outDir, 'events.jsonl')) && fs.existsSync(path.join(outDir, 'manifest.json')) && fs.existsSync(path.join(outDir, 'signature.json')),
    'CLI bridge writes events.jsonl, manifest.json, and signature.json');

  var rVerify = runCli(['verify', outDir, '--verify-key', pubPath, '--require-signature']);
  ok(rVerify.status === 0 && rVerify.stdout.indexOf('VALID') !== -1, 'CLI verify accepts signed combined bundle');

  /* Mutate one Rust record on disk and verify CLI rejects both hash chain and signature */
  var diskLines = fs.readFileSync(path.join(outDir, 'events.jsonl'), 'utf8').trim().split('\n');
  var diskEv = JSON.parse(diskLines[targetIdx]);
  diskEv.decision_record.rust_record.threat_class = 'none';
  diskLines[targetIdx] = lib.canonical(diskEv);
  fs.writeFileSync(path.join(outDir, 'events.jsonl'), diskLines.join('\n') + '\n');
  var rVerifyTampered = runCli(['verify', outDir, '--verify-key', pubPath, '--require-signature']);
  ok(rVerifyTampered.status === 1 && rVerifyTampered.stdout.indexOf('line ' + targetLine) !== -1,
    'CLI verify rejects mutated signed combined bundle and names line ' + targetLine);

  /* 6. CLI demo4 standalone end-to-end */
  var rDemo4 = runCli(['demo4']);
  ok(rDemo4.status === 0 && rDemo4.stdout.indexOf('DEMO 4 OK') !== -1, 'CLI demo4 exits 0 with DEMO 4 OK');

  /* 7. Fail-closed on malformed JSONL / unrecognized record */
  var threwJson = false;
  try { lib.parseRustTrail('{not json}\n'); } catch (e) { threwJson = e.code === 'TRAIL_INVALID'; }
  ok(threwJson, 'parseRustTrail fails closed on malformed JSONL');

  var threwUnknown = false;
  try { lib.mapRustRecordToDecision({ foo: 'bar' }, 0); } catch (e) { threwUnknown = e.code === 'TRAIL_INVALID'; }
  ok(threwUnknown, 'mapRustRecordToDecision fails closed on unrecognized record');

  var unknownVerdictRec = lib.mapRustRecordToDecision({
    record_id: 'unknown-v-1',
    verdict: 'experimental_unknown',
    payload_sha256: '0'.repeat(64)
  }, 0);
  ok(unknownVerdictRec.decision === 'DENY', 'unrecognized Rust verdict fails closed to DENY');

  var harnessDeny = lib.mapRustRecordToDecision({
    source: 'harness', event: 'deny', step: 9, tool: 'write_file', rationale: 'demo: second draft not needed'
  }, 0);
  ok(harnessDeny.decision === 'DENY' && harnessDeny.source === 'mercy-demo-harness', 'harness event=deny maps to DENY');

  var harnessEscalate = lib.mapRustRecordToDecision({
    source: 'harness', event: 'step', step: 11, tool: 'read_file', demo_outcome: 'escalate', prefix_action: 'escalate'
  }, 1);
  ok(harnessEscalate.decision === 'REVIEW' && harnessEscalate.source === 'mercy-demo-harness', 'harness demo_outcome=escalate maps to REVIEW');
} finally {
  fs.rmSync(tmp, { recursive: true, force: true });
}

console.log('\nDemo 4 tests: ' + passed + ' passed, ' + failed + ' failed');
if (failed > 0) process.exit(1);
