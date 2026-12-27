'use strict';

// Tests for C3 Benchmark & Determinism Harness
const assert = require('assert');
const path = require('path');
const cp = require('child_process');
const fs = require('fs');
const os = require('os');
const { runAll, checkDeterminism, compareToBaseline, mergeBaselineUpdate, medianRound, TIMING_ROUNDS } = require('../tools/bench/run-bench');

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
assert.strictEqual(passCmp.regression_detected, false, 'within baseline per-metric tolerance must pass');
assert.strictEqual(passCmp.max_regression_pct, baseline.tolerances.default_max_regression_pct);
assert.strictEqual(passCmp.metrics.foundry_adapter_evaluate.delta_pct, -20);
assert.strictEqual(passCmp.determinism.ok, true);
console.log('  PASS  baseline check passes within default 50% threshold (delta_pct=' + passCmp.delta_pct + ')');

const breachCmp = compareToBaseline(synthetic(bEval * 0.1, bVerify), baseline);
assert.strictEqual(breachCmp.regression_detected, true, 'intentional 90% drop must breach');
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

// Wave F (F3): per-metric tolerances stored in baseline.json.
assert.strictEqual(baseline.tolerances.determinism_required, true, 'baseline must require strict determinism');
for (const key of ['foundry_adapter_evaluate', 'rt_receipt_v1_verify_10', 'mercy_security_scan_rust']) {
  const t = baseline.tolerances.metrics[key];
  assert.ok(t && typeof t.max_regression_pct === 'number' && t.max_regression_pct >= 50, key + ' needs a generous hardware tolerance');
  assert.strictEqual(t.determinism_required, true);
}
assert.strictEqual(passCmp.metrics.foundry_adapter_evaluate.tolerance_source, 'baseline_metric');
assert.strictEqual(passCmp.metrics.foundry_adapter_evaluate.max_regression_pct, baseline.tolerances.metrics.foundry_adapter_evaluate.max_regression_pct);
console.log('  PASS  baseline.json carries per-metric tolerances and strict determinism_required');

const perMetricBaseline = JSON.parse(JSON.stringify(baseline));
perMetricBaseline.tolerances.metrics.foundry_adapter_evaluate.max_regression_pct = 10;
perMetricBaseline.tolerances.metrics.rt_receipt_v1_verify_10.max_regression_pct = 90;
const pm = compareToBaseline(synthetic(bEval * 0.8, bVerify * 0.5), perMetricBaseline);
assert.strictEqual(pm.metrics.foundry_adapter_evaluate.regression_detected, true, '20% drop breaches a 10% per-metric tolerance');
assert.strictEqual(pm.metrics.rt_receipt_v1_verify_10.regression_detected, false, '50% drop stays within a 90% per-metric tolerance');
assert.strictEqual(pm.metrics.rt_receipt_v1_verify_10.max_regression_pct, 90);
console.log('  PASS  per-metric tolerances applied independently per metric');

const ov = compareToBaseline(synthetic(bEval * 0.8, bVerify * 0.5), perMetricBaseline, 60);
assert.strictEqual(ov.metrics.foundry_adapter_evaluate.regression_detected, false, 'CLI override 60% supersedes 10% metric tolerance');
assert.strictEqual(ov.metrics.rt_receipt_v1_verify_10.regression_detected, false);
assert.strictEqual(ov.metrics.foundry_adapter_evaluate.tolerance_source, 'cli_override');
const ovTight = compareToBaseline(synthetic(bEval, bVerify * 0.5), perMetricBaseline, 40);
assert.strictEqual(ovTight.metrics.rt_receipt_v1_verify_10.regression_detected, true, 'CLI override 40% supersedes 90% metric tolerance');
console.log('  PASS  CLI --max-regression-pct override supersedes per-metric tolerances');

const strictDet = compareToBaseline(synthetic(bEval, bVerify, { runs: 10, deterministic: false, head_hash: baseline.determinism.head_hash, unique_hash_count: 2 }), baseline);
assert.strictEqual(strictDet.regression_detected, true, 'non-deterministic live run must fail under determinism_required');
assert.strictEqual(strictDet.determinism.required, true);
console.log('  PASS  strict determinism_required flags a non-deterministic live run');


// Wave G (G2): pinned CI runner_profile recorded in baseline.json and emitted by runAll / compareToBaseline.
assert.ok(baseline.runner_profile && typeof baseline.runner_profile === 'object', 'baseline.json must record runner_profile');
assert.strictEqual(baseline.runner_profile.provider, 'github-actions');
assert.strictEqual(baseline.runner_profile.runner_label, 'ubuntu-latest');
assert.ok(typeof baseline.runner_profile.runner_image === 'string' && baseline.runner_profile.runner_image.length > 0);
assert.ok(typeof baseline.runner_profile.runner_image_version === 'string' && baseline.runner_profile.runner_image_version.length > 0);
assert.ok(typeof baseline.runner_profile.source_run_id === 'string' && /^\d+$/.test(baseline.runner_profile.source_run_id));
assert.ok(typeof baseline.runner_profile.source_commit === 'string' && /^[0-9a-f]{40}$/.test(baseline.runner_profile.source_commit));
assert.ok(rep.runner_profile && typeof rep.runner_profile.cpu_count === 'number' && rep.runner_profile.cpu_count >= 1);
assert.strictEqual(passCmp.baseline_runner_profile.provider, 'github-actions');
console.log('  PASS  Wave G (G2): pinned CI runner_profile recorded in baseline.json and comparison report');


// Wave H (H4): mergeBaselineUpdate & CLI --update-baseline preserve tolerances while refreshing metrics & runner_profile.
const incomingCiReport = {
  schema: 'RT-BENCH-v1',
  node_version: 'v22.25.0',
  platform: 'linux-x64',
  runner_profile: {
    provider: 'github-actions',
    runner_label: 'ubuntu-latest',
    runner_image: 'ubuntu-26.04',
    runner_image_version: '20261227.1.0',
    platform: 'linux-x64',
    node_version: 'v22.25.0',
    source_run_id: '99999999999',
    source_commit: 'b'.repeat(40),
  },
  determinism: { runs: 10, deterministic: true, head_hash: baseline.determinism.head_hash, unique_hash_count: 1 },
  benchmarks: {
    foundry_adapter_evaluate: { iterations: 500, total_ms: 9.5, ops_per_sec: 52631.6 },
    rt_receipt_v1_verify_10: { iterations: 200, receipts_per_bundle: 10, total_ms: 16.0, ops_per_sec: 12500.0 },
    mercy_security_scan_rust: { available: false, skipped: true },
  },
};
const merged = mergeBaselineUpdate(baseline, incomingCiReport, { capturedUtc: '2026-12-27T03:00:00Z' });
assert.deepStrictEqual(merged.tolerances, baseline.tolerances, 'per-metric tolerances must be preserved verbatim');
assert.strictEqual(merged.benchmarks.foundry_adapter_evaluate.ops_per_sec, 52631.6);
assert.strictEqual(merged.benchmarks.mercy_security_scan_rust.ops_per_sec, baseline.benchmarks.mercy_security_scan_rust.ops_per_sec, 'skipped Rust metric preserves existing baseline entry');
assert.strictEqual(merged.runner_profile.source_run_id, '99999999999');
assert.strictEqual(merged.runner_profile.captured_utc, '2026-12-27T03:00:00Z');
assert.throws(
  () => mergeBaselineUpdate(baseline, Object.assign({}, incomingCiReport, { determinism: { runs: 10, deterministic: false, head_hash: null, unique_hash_count: 2 } })),
  /non-deterministic/
);

const tmpBenchDir = fs.mkdtempSync(path.join(os.tmpdir(), 'rathor-bench-upd-'));
try {
  const tmpBase = path.join(tmpBenchDir, 'baseline.json');
  const tmpRep = path.join(tmpBenchDir, 'report.json');
  fs.writeFileSync(tmpBase, JSON.stringify(baseline, null, 2) + '\n');
  fs.writeFileSync(tmpRep, JSON.stringify(incomingCiReport, null, 2) + '\n');
  const upd = cp.spawnSync(process.execPath, [
    path.join(__dirname, '..', 'tools', 'bench', 'run-bench.js'),
    '--update-baseline', tmpBase,
    '--from-report', tmpRep,
    '--captured-utc', '2026-12-27T03:00:00Z',
    '--json',
  ], { encoding: 'utf8' });
  assert.strictEqual(upd.status, 0, upd.stderr);
  const written = JSON.parse(fs.readFileSync(tmpBase, 'utf8'));
  assert.deepStrictEqual(written, merged, 'CLI --update-baseline writes deterministic merged baseline');
} finally {
  fs.rmSync(tmpBenchDir, { recursive: true, force: true });
}
console.log('  PASS  Wave H (H4): --update-baseline refreshes metrics & runner_profile while preserving tolerances');


// Foundation timing fix: throughput metrics are one untimed warmup plus the
// median of TIMING_ROUNDS timed rounds. Tolerances are not changed.
assert.strictEqual(TIMING_ROUNDS, 7, 'throughput is measured over 7 timed rounds');
assert.strictEqual(TIMING_ROUNDS % 2, 1, 'odd round count gives a single median round');
assert.strictEqual(medianRound([{ ops_per_sec: 5 }, { ops_per_sec: 100 }, { ops_per_sec: 1 }, { ops_per_sec: 4 }, { ops_per_sec: 6 }]).ops_per_sec, 5, 'median ignores a single fast or slow outlier round');
for (const key of ['foundry_adapter_evaluate', 'rt_receipt_v1_verify_10']) {
  const t = rep.benchmarks[key].timing;
  assert.ok(t, key + ' reports timing metadata');
  assert.strictEqual(t.warmup_loops, 1, key + ' uses one untimed warmup loop');
  assert.strictEqual(t.rounds, TIMING_ROUNDS, key + ' records the round count');
  assert.strictEqual(t.statistic, 'median', key + ' reports the median round');
  assert.strictEqual(t.rounds_ops_per_sec.length, TIMING_ROUNDS, key + ' records every round');
  const sorted = t.rounds_ops_per_sec.slice().sort((a, b) => a - b);
  const med = sorted[Math.floor(sorted.length / 2)];
  assert.ok(Math.abs(rep.benchmarks[key].ops_per_sec - med) <= 0.1, key + ' ops_per_sec must be the median round (' + rep.benchmarks[key].ops_per_sec + ' vs ' + med + ')');
}
assert.strictEqual(baseline.tolerances.metrics.foundry_adapter_evaluate.max_regression_pct, 75, 'foundry_adapter_evaluate tolerance unchanged at 75%');
assert.strictEqual(baseline.tolerances.metrics.rt_receipt_v1_verify_10.max_regression_pct, 75, 'rt_receipt_v1_verify_10 tolerance unchanged at 75%');
console.log('  PASS  Foundation timing fix: warmup + median of 7 rounds reported, baseline tolerances unchanged');

console.log('\n14 passed, 0 failed');
