'use strict';
// C4 + Wave E (E1) + Wave F (F5): assert all 5 deterministic fuzz suites pass.
const assert = require('assert');
const fuzz = require('../tools/fuzz/run-fuzz');

console.log('=== fuzz-regression-1.test.js ===');
fuzz.main();

const p = fuzz.fuzzPolicyParsing();
assert.strictEqual(p.rejected, p.cases, 'policy JSON corpus: all malformed rejected');
console.log('  PASS  suite 1 policy JSON (' + p.rejected + '/' + p.cases + ')');

const r = fuzz.fuzzReceiptVerifierMutations();
assert.strictEqual(r.rejected, r.mutations, 'receipt mutations: all rejected');
console.log('  PASS  suite 2 RT-RECEIPT-v1 mutations (' + r.rejected + '/' + r.mutations + ')');

const m = fuzz.fuzzMcpStdioFraming();
assert.strictEqual(m.recovered, true, 'MCP framing recovered');
console.log('  PASS  suite 3 MCP stdio framing (' + m.cases + ' frames)');

const kr = fuzz.fuzzKeyringLifecycle();
assert.strictEqual(kr.control_ok, true, 'clean keyring control verifies');
assert.strictEqual(kr.rejected, kr.cases, 'keyring corpus: 100% invalid keyrings/chains rejected');
assert.strictEqual(kr.panics, 0, 'keyring corpus: zero panics');
for (const cat of ['malformed_json', 'expired', 'not_before', 'revoked', 'broken_chain', 'unknown_key_id']) {
  assert.ok(kr.categories[cat] >= 1, 'keyring corpus covers category ' + cat);
}
console.log('  PASS  suite 4 RT-KEYRING-v1 differential corpus (' + kr.rejected + '/' + kr.cases + ', categories=' + Object.keys(kr.categories).sort().join(',') + ')');

const pm = fuzz.fuzzProvenanceManifest();
assert.strictEqual(pm.control_ok, true, 'clean provenance manifest control verifies');
assert.strictEqual(pm.rejected, pm.cases, 'provenance corpus: 100% invalid manifests/signatures/keyrings rejected');
assert.strictEqual(pm.panics, 0, 'provenance corpus: zero panics');
for (const cat of ['malformed', 'path_escape', 'build_path_escape', 'tampered_checksum', 'expired', 'not_before', 'revoked', 'broken_chain', 'unknown_key_id']) {
  assert.ok(pm.categories[cat] >= 1, 'provenance corpus covers category ' + cat);
}
console.log('  PASS  suite 5 RT-PROVENANCE-MANIFEST-v1 differential corpus (' + pm.rejected + '/' + pm.cases + ', categories=' + Object.keys(pm.categories).sort().join(',') + ')');
console.log('\n5 suites passed, 0 failed');
