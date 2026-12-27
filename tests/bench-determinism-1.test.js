'use strict';

// Tests for C3 Benchmark & Determinism Harness
const assert = require('assert');
const path = require('path');
const cp = require('child_process');
const { runAll, checkDeterminism, compareToBaseline } = require('../tools/bench/run-bench');

console.log('=== bench-determinism-1.test.js ===');
const det = checkDeterminism(10);
assert.strictEqual(det.deterministic, true, 'expected deterministic head_hash across N=10 runs');
assert.strictEqual(det.unique_hash_count, 1);
assert.match(det.head_hash, /^[0-9a-f]{64}$/);
console.log('  PASS  strict determinism N=10 head_hash=' + det.head_hash);

const rep = runAll({ evalIters: 50, verifyIters: 20, determinismRuns: 10, withRust: false });
assert.strictEqual(rep.schema, 'RT-BENCH-v1');
assert.ok(rep.benchmarks.foundry_adapter_evaluate.ops_per_sec > 0);
assert.ok(rep.benchmarks.rt_receipt_v1_verify_10.ops_per_sec > 0);
console.log('  PASS  benchmark report schema and throughput metrics valid');

// Wave E (E3): baseline regression threshold check, using synthetic reports so the
// pass/breach assertions never depend on machine timing (CI stays flake-free).
const baseline = require('../tools/bench/baseline.json');
function synthetic(evalOps, verifyOps, det) {
  return {
    schema: 'RT-BENCH-v1',
    determinism: det || { runs: 10, deterministic: true, head_hash: baseline.determinism.head_hash, unique_hash_count: 1 },
    benchmarks: {
      foundry_adapter_evaluate: { ops_per_sec: evalOps },
      rt_receipt_v1_verify_10: { ops_per_sec: verifyOps },
      mercy_security_scan_rust: { available: false, skipped: true },
    },
  };
}
const bEval = baseline.benchmarks.foundry_adapter_evaluate.ops_per_sec;
const bVerify = baseline.benchmarks.rt_receipt_v1_verify_10.ops_per_sec;

const passCmp = compareToBaseline(synthetic(bEval * 0.8, bVerify * 1.1), baseline);
assert.strictEqual(passCmp.regression_detected, false, 'within 50% default threshold must pass');
assert.strictEqual(passCmp.max_regression_pct, 50);
assert.strictEqual(passCmp.metrics.foundry_adapter_evaluate.delta_pct, -20);
assert.strictEqual(passCmp.determinism.ok, true);
console.log('  PASS  baseline check passes within default 50% threshold (delta_pct=' + passCmp.delta_pct + ')');

const breachCmp = compareToBaseline(synthetic(bEval * 0.3, bVerify), baseline);
assert.strictEqual(breachCmp.regression_detected, true, 'intentional 70% drop must breach');
assert.strictEqual(breachCmp.metrics.foundry_adapter_evaluate.regression_detected, true);
assert.ok(breachCmp.reasons.some((x) => x.includes('foundry_adapter_evaluate')));
console.log('  PASS  baseline check detects intentional throughput breach (delta_pct=' + breachCmp.delta_pct + ')');

const tightCmp = compareToBaseline(synthetic(bEval * 0.8, bVerify), baseline, 10);
assert.strictEqual(tightCmp.regression_detected, true, 'configurable 10% threshold must flag a 20% drop');
console.log('  PASS  configurable --max-regression-pct threshold enforced');

const detCmp = compareToBaseline(synthetic(bEval, bVerify, { runs: 10, deterministic: true, head_hash: 'f'.repeat(64), unique_hash_count: 1 }), baseline);
assert.strictEqual(detCmp.regression_detected, true, 'determinism head_hash drift must be flagged');
assert.strictEqual(detCmp.determinism.head_hash_match, false);
console.log('  PASS  baseline check detects determinism head_hash drift');

const cli = cp.spawnSync(process.execPath, [path.join(__dirname, '..', 'tools', 'bench', 'run-bench.js'), '--check-baseline', path.join(__dirname, '..', 'tools', 'bench', 'baseline.json'), '--max-regression-pct', '100000', '--json'], { encoding: 'utf8' });
assert.strictEqual(cli.status, 0, 'CLI baseline check with generous threshold exits 0: ' + cli.stderr);
const cliReport = JSON.parse(cli.stdout);
assert.strictEqual(cliReport.regression_check.schema, 'RT-BENCH-REGRESSION-v1');
assert.strictEqual(cliReport.regression_check.regression_detected, false);
console.log('  PASS  CLI --check-baseline emits structured regression JSON');
console.log('\n7 passed, 0 failed');
