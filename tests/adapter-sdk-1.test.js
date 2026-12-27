'use strict';

// Tests for C1 Adapter / Plugin SDK (rathor-policy-pack-1)
const assert = require('assert');
const path = require('path');
const sdk = require('../tools/adapter-sdk/lib');

let passed = 0;
let failed = 0;
async function test(name, fn) {
  try {
    await fn();
    passed += 1;
    console.log('  PASS  ' + name);
  } catch (e) {
    failed += 1;
    console.error('  FAIL  ' + name + ': ' + e.message);
  }
}

(async () => {
  console.log('=== adapter-sdk-1.test.js ===');
  const policyDir = path.resolve(__dirname, '..', 'tools', 'foundry-adapter', 'policies');
  const fixturesPath = path.resolve(__dirname, '..', 'tools', 'adapter-sdk', 'fixtures', 'default-policy-fixtures.json');
  const samplesDir = path.resolve(__dirname, '..', 'tools', 'adapter-sdk', 'samples');

  await test('lints all 3 built-in policy packs cleanly', () => {
    for (const f of ['default-governance.json', 'canadian-residency.json', 'strict-safety.json']) {
      const res = sdk.lintPolicyPackFile(path.join(policyDir, f));
      assert.strictEqual(res.ok, true, f + ': ' + res.errors.join('; '));
    }
  });

  await test('rejects malformed policy pack with duplicate rule_ids and bad format', () => {
    const res = sdk.lintPolicyPackObject({
      policy_pack_format: 'wrong-format',
      name: 'BAD NAME',
      policy_version: '',
      prohibited_actions: ['a', 'a'],
      residency: { allowed_jurisdictions: [], outside_result: 'ALLOW' },
      approval: { impacts_requiring_approval: ['ultra'] },
      rule_ids: ['r_1', 'r_1'],
    });
    assert.strictEqual(res.ok, false);
    assert.ok(res.errors.length >= 6);
  });

  await test('runs expected-decision fixtures against default-governance', () => {
    const res = sdk.testPolicyPack(path.join(policyDir, 'default-governance.json'), fixturesPath);
    assert.strictEqual(res.ok, true, res.failures.join('; '));
    assert.strictEqual(res.passed, 4);
  });

  for (const sample of ['mcp-host-adapter.js', 'http-loopback-adapter.js', 'batch-file-adapter.js']) {
    await test('conformance passes for sample adapter: ' + sample, async () => {
      const res = await sdk.runConformance(path.join(samplesDir, sample));
      assert.strictEqual(res.ok, true, res.errors.join('; '));
      assert.strictEqual(res.passed, res.total);
    });
  }

  console.log('\n' + passed + ' passed, ' + failed + ' failed');
  process.exit(failed ? 1 : 0);
})();
