#!/usr/bin/env node
'use strict';

// RATHOR.AI™ Offline Benchmark & Determinism Harness (C3)
// Zero external dependencies. Offline.
// © 2026 Autonomicity Games Inc. | Author: Sherif (AlphaProMega) Botros

const cp = require('child_process');
const fs = require('fs');
const path = require('path');
const { performance } = require('perf_hooks');
const adapterLib = require('../foundry-adapter/lib');
const rathorVerify = require('../rathor-cli/verify');

const REPO_ROOT = path.resolve(__dirname, '..', '..');

function percentile(sorted, p) {
  if (sorted.length === 0) return 0;
  const idx = Math.min(sorted.length - 1, Math.floor((p / 100) * sorted.length));
  return Number(sorted[idx].toFixed(4));
}

function benchEvaluate(iterations) {
  const policy = adapterLib.loadPolicyPack('default-governance');
  const req = {
    request_id: 'bench-req-01',
    actor: 'analyst@example.ca',
    action: 'read_synthetic_record',
    resource: 'dataset:ca-01',
    jurisdiction: 'CA-ON',
    policy_checks: { impact: 'low', human_approved: false },
  };
  const samples = [];
  const t0 = performance.now();
  for (let i = 0; i < iterations; i++) {
    const s = performance.now();
    const r = adapterLib.evaluate(req, policy);
    samples.push(performance.now() - s);
    if (r.decision !== 'ALLOW') throw new Error('unexpected decision in bench');
  }
  const totalMs = performance.now() - t0;
  samples.sort((a, b) => a - b);
  return {
    iterations,
    total_ms: Number(totalMs.toFixed(2)),
    ops_per_sec: Number((iterations / (totalMs / 1000)).toFixed(1)),
    p50_ms: percentile(samples, 50),
    p95_ms: percentile(samples, 95),
  };
}

function benchVerify(iterations) {
  const entries = [];
  for (let i = 0; i < 10; i++) {
    entries.push({
      source: 'foundry-adapter',
      receipt_id: 'bench-r-' + (i + 1),
      timestamp_utc: '2026-12-26T00:00:00Z',
      actor: 'analyst@example.ca',
      action: 'read_record',
      verdict: 'ALLOW',
      policy_version: 'foundry-adapter-policy-1',
      reason_codes: [],
      engine_record: { seq_idx: i },
    });
  }
  const built = rathorVerify.buildRtReceiptBundle(entries, null);
  const samples = [];
  const t0 = performance.now();
  for (let i = 0; i < iterations; i++) {
    const s = performance.now();
    const v = rathorVerify.verifyRtReceiptJsonl(built.receiptsText, built.manifest);
    samples.push(performance.now() - s);
    if (!v.ok) throw new Error('verify failed in bench');
  }
  const totalMs = performance.now() - t0;
  samples.sort((a, b) => a - b);
  return {
    iterations,
    receipts_per_bundle: 10,
    total_ms: Number(totalMs.toFixed(2)),
    ops_per_sec: Number((iterations / (totalMs / 1000)).toFixed(1)),
    p50_ms: percentile(samples, 50),
    p95_ms: percentile(samples, 95),
    head_hash: built.manifest.head_hash,
  };
}

function checkDeterminism(runs) {
  const fixturesPath = path.join(REPO_ROOT, 'tools', 'foundry-adapter', 'fixtures', 'sample-requests.json');
  const raw = JSON.parse(fs.readFileSync(fixturesPath, 'utf8'));
  const requests = Array.isArray(raw) ? raw : raw.requests;
  const policy = adapterLib.loadPolicyPack('default-governance');
  const hashes = [];
  for (let i = 0; i < runs; i++) {
    const entries = requests.map((r, idx) => {
      const rec = adapterLib.evaluate(r, policy);
      return {
        source: 'foundry-adapter',
        receipt_id: rec.request_id || ('det-' + (idx + 1)),
        timestamp_utc: '2026-12-26T00:00:00Z',
        actor: r.actor,
        action: r.action,
        verdict: rec.decision,
        policy_version: rec.policy_version,
        reason_codes: rec.trace.filter((t) => t.result !== 'PASS').map((t) => t.rule),
        payload_sha256: rec.input_sha256,
        engine_record: { decision_sha256: rec.decision_sha256 },
      };
    });
    const built = rathorVerify.buildRtReceiptBundle(entries, null);
    hashes.push(built.manifest.head_hash);
  }
  const unique = Array.from(new Set(hashes));
  return {
    runs,
    deterministic: unique.length === 1,
    head_hash: unique[0] || null,
    unique_hash_count: unique.length,
  };
}

function benchMercySecurityRust() {
  const r = cp.spawnSync(
    'cargo',
    ['test', '-q', '-p', 'mercy-security', '--test', 'fuzz_regression_corpus', 'bench_scan_throughput_and_determinism', '--locked', '--', '--nocapture'],
    { cwd: REPO_ROOT, encoding: 'utf8' }
  );
  if (r.status !== 0) {
    return { available: false, error: (r.stderr || r.stdout || 'cargo test failed').trim().slice(0, 200) };
  }
  const m = (r.stdout || '').match(/MERCY_SECURITY_BENCH \| iterations=(\d+) elapsed_ms=([0-9.]+) ops_per_sec=([0-9.]+)/);
  if (!m) return { available: true, parsed: false };
  return {
    available: true,
    iterations: Number(m[1]),
    elapsed_ms: Number(m[2]),
    ops_per_sec: Number(m[3]),
  };
}

function runAll(options) {
  const opts = options || {};
  const evaluate = benchEvaluate(opts.evalIters || 500);
  const verify = benchVerify(opts.verifyIters || 200);
  const determinism = checkDeterminism(opts.determinismRuns || 10);
  const mercySecurity = opts.withRust ? benchMercySecurityRust() : { available: false, skipped: true };
  return {
    schema: 'RT-BENCH-v1',
    node_version: process.version,
    platform: process.platform + '-' + process.arch,
    determinism,
    benchmarks: {
      foundry_adapter_evaluate: evaluate,
      rt_receipt_v1_verify_10: verify,
      mercy_security_scan_rust: mercySecurity,
    },
  };
}

function main(argv) {
  const args = argv.slice(2);
  const withRust = args.includes('--with-rust');
  const asJson = args.includes('--json');
  const outIdx = args.indexOf('--out');
  const outPath = outIdx !== -1 ? args[outIdx + 1] : null;
  const report = runAll({ withRust });
  if (outPath) {
    fs.mkdirSync(path.dirname(path.resolve(outPath)), { recursive: true });
    fs.writeFileSync(outPath, JSON.stringify(report, null, 2) + '\n', 'utf8');
  }
  if (asJson) {
    console.log(JSON.stringify(report, null, 2));
  } else {
    console.log(
      'BENCH OK | deterministic=' + report.determinism.deterministic +
      ' (N=' + report.determinism.runs + ', head=' + report.determinism.head_hash.slice(0, 12) + '...)' +
      ' | eval=' + report.benchmarks.foundry_adapter_evaluate.ops_per_sec + ' ops/s' +
      ' | verify10=' + report.benchmarks.rt_receipt_v1_verify_10.ops_per_sec + ' ops/s' +
      (report.benchmarks.mercy_security_scan_rust.ops_per_sec
        ? ' | mercy_scan=' + report.benchmarks.mercy_security_scan_rust.ops_per_sec + ' ops/s'
        : '')
    );
  }
  if (!report.determinism.deterministic) {
    console.error('DETERMINISM FAIL: head_hash varied across runs!');
    process.exit(1);
  }
}

if (require.main === module) main(process.argv);

module.exports = { runAll, checkDeterminism, benchEvaluate, benchVerify };
