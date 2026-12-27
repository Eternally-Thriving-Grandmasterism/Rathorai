#!/usr/bin/env node
'use strict';

// RATHOR.AI™ Offline Benchmark & Determinism Harness (C3)
// Zero external dependencies. Offline.
// © 2026 Autonomicity Games Inc. | Author: Sherif (AlphaProMega) Botros

const cp = require('child_process');
const fs = require('fs');
const os = require('os');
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

// Foundation timing fix: wall-clock throughput on a shared or loaded machine is
// noisy (scheduler preemption, CPU contention, cold JIT), and a single short
// timed loop can dip past the baseline tolerance even when nothing regressed.
// Each throughput metric is therefore measured as:
//   1. one untimed warmup loop (same iteration count) to settle JIT and caches;
//   2. TIMING_ROUNDS timed loops of the same iteration count;
//   3. the median round by ops_per_sec is reported.
// The reported fields keep their meaning: iterations is the per-round count,
// total_ms / ops_per_sec / p50_ms / p95_ms describe the median round.
// Baseline tolerances are unchanged; a genuine slowdown still moves the median.
const TIMING_ROUNDS = 7;

function medianRound(rounds) {
  const sorted = rounds.slice().sort((a, b) => a.ops_per_sec - b.ops_per_sec);
  return sorted[Math.floor(sorted.length / 2)];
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
  const runLoop = () => {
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
    return { totalMs, samples, ops_per_sec: iterations / (totalMs / 1000) };
  };
  runLoop(); // untimed warmup
  const rounds = [];
  for (let k = 0; k < TIMING_ROUNDS; k++) rounds.push(runLoop());
  const median = medianRound(rounds);
  return {
    iterations,
    total_ms: Number(median.totalMs.toFixed(2)),
    ops_per_sec: Number((iterations / (median.totalMs / 1000)).toFixed(1)),
    p50_ms: percentile(median.samples, 50),
    p95_ms: percentile(median.samples, 95),
    timing: {
      warmup_loops: 1,
      rounds: TIMING_ROUNDS,
      statistic: 'median',
      rounds_ops_per_sec: rounds.map((r) => Number(r.ops_per_sec.toFixed(1))),
    },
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
  const runLoop = () => {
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
    return { totalMs, samples, ops_per_sec: iterations / (totalMs / 1000) };
  };
  runLoop(); // untimed warmup
  const rounds = [];
  for (let k = 0; k < TIMING_ROUNDS; k++) rounds.push(runLoop());
  const median = medianRound(rounds);
  return {
    iterations,
    receipts_per_bundle: 10,
    total_ms: Number(median.totalMs.toFixed(2)),
    ops_per_sec: Number((iterations / (median.totalMs / 1000)).toFixed(1)),
    p50_ms: percentile(median.samples, 50),
    p95_ms: percentile(median.samples, 95),
    head_hash: built.manifest.head_hash,
    timing: {
      warmup_loops: 1,
      rounds: TIMING_ROUNDS,
      statistic: 'median',
      rounds_ops_per_sec: rounds.map((r) => Number(r.ops_per_sec.toFixed(1))),
    },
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


/**
 * Wave G (G2): Capture deterministic hardware/CI runner profile metadata alongside benchmarks.
 */
function captureRunnerProfile() {
  const cpus = os.cpus() || [];
  const isGh = process.env.GITHUB_ACTIONS === 'true';
  return {
    provider: isGh ? 'github-actions' : 'local',
    runner_label: isGh ? (process.env.RUNNER_OS || 'linux').toLowerCase() : 'local',
    runner_image: process.env.ImageOS || null,
    runner_image_version: process.env.ImageVersion || null,
    platform: process.platform + '-' + process.arch,
    node_version: process.version,
    cpu_count: cpus.length,
    cpu_model: cpus[0] && cpus[0].model ? String(cpus[0].model).trim() : null,
    source_run_id: process.env.GITHUB_RUN_ID || null,
    source_commit: process.env.GITHUB_SHA || null,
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
    runner_profile: captureRunnerProfile(),
    determinism,
    benchmarks: {
      foundry_adapter_evaluate: evaluate,
      rt_receipt_v1_verify_10: verify,
      mercy_security_scan_rust: mercySecurity,
    },
  };
}


const DEFAULT_MAX_REGRESSION_PCT = 50;
const DEFAULT_BASELINE_PATH = path.join(__dirname, 'baseline.json');

/**
 * Wave E (E3): compare a live RT-BENCH-v1 report against a baseline.
 * Throughput regression = live ops/s dropped by more than maxRegressionPct.
 * Determinism regression = live run not deterministic, or head_hash differs from baseline.
 */
/**
 * Wave E (E3) + Wave F (F3): compare a live RT-BENCH-v1 report against a baseline.
 * Throughput regression = live ops/s dropped by more than the metric's tolerance.
 * Tolerance precedence: explicit maxRegressionPct (CLI --max-regression-pct override)
 *   > baseline.tolerances.metrics[key].max_regression_pct
 *   > baseline.tolerances.default_max_regression_pct
 *   > DEFAULT_MAX_REGRESSION_PCT.
 * Determinism regression = live run not deterministic, or head_hash differs from baseline
 * (always strict when determinism_required is true, the default).
 */
function metricTolerance(baseline, key, overridePct) {
  if (overridePct !== undefined && overridePct !== null) return { pct: Number(overridePct), source: 'cli_override' };
  const tol = baseline && baseline.tolerances && typeof baseline.tolerances === 'object' ? baseline.tolerances : null;
  const m = tol && tol.metrics && tol.metrics[key];
  if (m && typeof m.max_regression_pct === 'number') return { pct: m.max_regression_pct, source: 'baseline_metric' };
  if (tol && typeof tol.default_max_regression_pct === 'number') return { pct: tol.default_max_regression_pct, source: 'baseline_default' };
  return { pct: DEFAULT_MAX_REGRESSION_PCT, source: 'default' };
}

function compareToBaseline(report, baseline, maxRegressionPct) {
  const override = maxRegressionPct === undefined || maxRegressionPct === null ? null : Number(maxRegressionPct);
  if (override !== null && (!Number.isFinite(override) || override < 0)) throw new Error('--max-regression-pct must be a non-negative number');
  if (!baseline || baseline.schema !== 'RT-BENCH-v1' || !baseline.benchmarks) {
    throw new Error('baseline must be an RT-BENCH-v1 report');
  }
  const tol = baseline.tolerances && typeof baseline.tolerances === 'object' ? baseline.tolerances : {};
  const metrics = {};
  const reasons = [];
  for (const key of ['foundry_adapter_evaluate', 'rt_receipt_v1_verify_10', 'mercy_security_scan_rust']) {
    const b = baseline.benchmarks[key];
    const l = report.benchmarks ? report.benchmarks[key] : null;
    if (!b || typeof b.ops_per_sec !== 'number') continue;
    const t = metricTolerance(baseline, key, override);
    if (!Number.isFinite(t.pct) || t.pct < 0) throw new Error('invalid max_regression_pct tolerance for ' + key);
    if (!l || typeof l.ops_per_sec !== 'number') {
      metrics[key] = { baseline_ops_per_sec: b.ops_per_sec, live_ops_per_sec: null, delta_pct: null, compared: false, max_regression_pct: t.pct, tolerance_source: t.source };
      continue;
    }
    const deltaPct = b.ops_per_sec > 0 ? Number((((l.ops_per_sec - b.ops_per_sec) / b.ops_per_sec) * 100).toFixed(2)) : 0;
    const regressed = deltaPct < -t.pct;
    metrics[key] = {
      baseline_ops_per_sec: b.ops_per_sec,
      live_ops_per_sec: l.ops_per_sec,
      delta_pct: deltaPct,
      compared: true,
      max_regression_pct: t.pct,
      tolerance_source: t.source,
      regression_detected: regressed,
    };
    if (regressed) reasons.push(key + ' throughput dropped ' + Math.abs(deltaPct) + '% (limit ' + t.pct + '%)');
  }
  const baseDet = baseline.determinism || {};
  const liveDet = report.determinism || {};
  const determinismRequired = tol.determinism_required !== false;
  const headMatch = !baseDet.head_hash || baseDet.head_hash === liveDet.head_hash;
  const determinismOk = liveDet.deterministic === true && headMatch;
  if (determinismRequired) {
    if (liveDet.deterministic !== true) reasons.push('live determinism check failed');
    else if (!headMatch) reasons.push('determinism head_hash differs from baseline');
  }
  const deltas = Object.values(metrics).filter((m) => m.compared && typeof m.delta_pct === 'number').map((m) => m.delta_pct);
  const sources = Array.from(new Set(Object.values(metrics).map((m) => m.tolerance_source))).sort();
  return {
    schema: 'RT-BENCH-REGRESSION-v1',
    baseline_runner_profile: baseline.runner_profile || null,
    live_runner_profile: report.runner_profile || null,
    max_regression_pct: override !== null ? override : (typeof tol.default_max_regression_pct === 'number' ? tol.default_max_regression_pct : DEFAULT_MAX_REGRESSION_PCT),
    tolerance_sources: sources,
    metrics,
    delta_pct: deltas.length ? Math.min(...deltas) : null,
    determinism: {
      required: determinismRequired,
      baseline_head_hash: baseDet.head_hash || null,
      live_head_hash: liveDet.head_hash || null,
      live_deterministic: liveDet.deterministic === true,
      head_hash_match: headMatch,
      ok: determinismOk,
    },
    regression_detected: reasons.length > 0,
    reasons,
  };
}


/**
 * Wave H (H4): Deterministically merge a fresh RT-BENCH-v1 report into an existing
 * baseline.json while preserving per-metric tolerances verbatim.
 * Fails closed if the incoming report is invalid or non-deterministic.
 */
function mergeBaselineUpdate(existingBaseline, incomingReport, options) {
  const opts = options || {};
  if (!incomingReport || incomingReport.schema !== 'RT-BENCH-v1' || !incomingReport.benchmarks) {
    throw new Error('incoming report must be an RT-BENCH-v1 report');
  }
  if (!incomingReport.determinism || incomingReport.determinism.deterministic !== true) {
    throw new Error('refusing to update baseline from a non-deterministic report');
  }
  const prev = existingBaseline && typeof existingBaseline === 'object' ? existingBaseline : {};
  const prevBench = prev.benchmarks && typeof prev.benchmarks === 'object' ? prev.benchmarks : {};
  const mergedBench = {};
  for (const key of ['foundry_adapter_evaluate', 'rt_receipt_v1_verify_10', 'mercy_security_scan_rust']) {
    const inc = incomingReport.benchmarks[key];
    if (inc && typeof inc.ops_per_sec === 'number') {
      mergedBench[key] = JSON.parse(JSON.stringify(inc));
    } else if (prevBench[key]) {
      mergedBench[key] = JSON.parse(JSON.stringify(prevBench[key]));
    }
  }
  const profile = incomingReport.runner_profile
    ? Object.assign({}, incomingReport.runner_profile)
    : captureRunnerProfile();
  if (opts.capturedUtc) {
    profile.captured_utc = opts.capturedUtc;
  } else if (!profile.captured_utc) {
    profile.captured_utc = new Date().toISOString().replace(/\.\d{3}Z$/, 'Z');
  }
  const updated = {
    schema: 'RT-BENCH-v1',
    node_version: incomingReport.node_version || process.version,
    platform: incomingReport.platform || (process.platform + '-' + process.arch),
    runner_profile: profile,
    determinism: JSON.parse(JSON.stringify(incomingReport.determinism)),
    benchmarks: mergedBench,
  };
  if (prev.tolerances && typeof prev.tolerances === 'object') {
    updated.tolerances = JSON.parse(JSON.stringify(prev.tolerances));
  }
  return updated;
}

function main(argv) {
  const args = argv.slice(2);
  const withRust = args.includes('--with-rust');
  const asJson = args.includes('--json');
  const outIdx = args.indexOf('--out');
  const outPath = outIdx !== -1 ? args[outIdx + 1] : null;
  const baseIdx = args.indexOf('--check-baseline');
  const baselinePath = baseIdx !== -1 ? (args[baseIdx + 1] && !args[baseIdx + 1].startsWith('--') ? args[baseIdx + 1] : DEFAULT_BASELINE_PATH) : null;
  const pctIdx = args.indexOf('--max-regression-pct');
  const maxPct = pctIdx !== -1 ? Number(args[pctIdx + 1]) : null; // null => per-metric baseline tolerances (F3)
  const updIdx = args.indexOf('--update-baseline');
  const updateBaselinePath = updIdx !== -1 ? (args[updIdx + 1] && !args[updIdx + 1].startsWith('--') ? args[updIdx + 1] : DEFAULT_BASELINE_PATH) : null;
  const fromIdx = args.indexOf('--from-report');
  const fromReportPath = fromIdx !== -1 ? args[fromIdx + 1] : null;
  const capIdx = args.indexOf('--captured-utc');
  const capturedUtc = capIdx !== -1 ? args[capIdx + 1] : null;
  if (args.includes('--help') || args.includes('-h')) {
    console.log('Usage: node tools/bench/run-bench.js [--with-rust] [--json] [--out <report.json>] [--check-baseline [baseline.json]] [--max-regression-pct <N>] [--update-baseline [baseline.json] [--from-report <report.json>]]');
    process.exit(0);
  }
  if (updateBaselinePath) {
    try {
      const incoming = fromReportPath
        ? JSON.parse(fs.readFileSync(path.resolve(fromReportPath), 'utf8'))
        : runAll({ withRust });
      const resolvedTarget = path.resolve(updateBaselinePath);
      const existing = fs.existsSync(resolvedTarget) ? JSON.parse(fs.readFileSync(resolvedTarget, 'utf8')) : {};
      const merged = mergeBaselineUpdate(existing, incoming, { capturedUtc });
      fs.mkdirSync(path.dirname(resolvedTarget), { recursive: true });
      fs.writeFileSync(resolvedTarget, JSON.stringify(merged, null, 2) + '\n', 'utf8');
      if (asJson) {
        console.log(JSON.stringify(merged, null, 2));
      } else {
        console.log('BENCH BASELINE UPDATED | target=' + (path.relative(REPO_ROOT, resolvedTarget) || resolvedTarget) + ' provider=' + merged.runner_profile.provider + ' tolerances_preserved=' + Boolean(merged.tolerances));
      }
      return;
    } catch (e) {
      console.error('BENCH UPDATE BASELINE ERROR: ' + e.message);
      process.exit(2);
    }
  }
  const report = runAll({ withRust });
  let regression = null;
  if (baselinePath) {
    try {
      const baseline = JSON.parse(fs.readFileSync(path.resolve(baselinePath), 'utf8'));
      regression = compareToBaseline(report, baseline, maxPct);
      regression.baseline_path = path.relative(REPO_ROOT, path.resolve(baselinePath)) || baselinePath;
    } catch (e) {
      console.error('BENCH BASELINE ERROR: ' + e.message);
      process.exit(2);
    }
    report.regression_check = regression;
  }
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
  if (regression && !asJson) {
    console.log(
      (regression.regression_detected ? 'BENCH REGRESSION DETECTED' : 'BENCH BASELINE OK') +
      ' | worst_delta_pct=' + regression.delta_pct +
      ' max_regression_pct=' + regression.max_regression_pct + ' tolerance_sources=' + (regression.tolerance_sources || []).join(',') +
      ' determinism_ok=' + regression.determinism.ok +
      ' regression_detected=' + regression.regression_detected
    );
    for (const rsn of regression.reasons) console.log('  - ' + rsn);
  }
  if (!report.determinism.deterministic) {
    console.error('DETERMINISM FAIL: head_hash varied across runs!');
    process.exit(1);
  }
  if (regression && regression.regression_detected) {
    process.exit(1);
  }
}

if (require.main === module) main(process.argv);

module.exports = { TIMING_ROUNDS, medianRound, runAll, checkDeterminism, benchEvaluate, benchVerify, compareToBaseline, metricTolerance, captureRunnerProfile, mergeBaselineUpdate, DEFAULT_MAX_REGRESSION_PCT };
