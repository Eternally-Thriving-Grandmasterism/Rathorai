'use strict';

// Tests for C3 Benchmark & Determinism Harness
const assert = require('assert');
const { runAll, checkDeterminism } = require('../tools/bench/run-bench');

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
console.log('\n2 passed, 0 failed');
