'use strict';

// Tests for C5 Offline CycloneDX 1.5 SBOM Generator & Lockfile Auditor
const assert = require('assert');
const fs = require('fs');
const os = require('os');
const path = require('path');
const { auditAndBuildSbom } = require('../tools/sbom/generate-sbom');

let passed = 0;
let failed = 0;
function test(name, fn) {
  try {
    fn();
    passed += 1;
    console.log('  PASS  ' + name);
  } catch (e) {
    failed += 1;
    console.error('  FAIL  ' + name + ': ' + e.message);
  }
}

console.log('=== sbom-generator-1.test.js ===');

const repoRoot = path.resolve(__dirname, '..');

test('generates valid CycloneDX 1.5 SBOM for Rathorai repo', () => {
  const res = auditAndBuildSbom(repoRoot, { timestampUtc: '2026-12-26T00:00:00Z' });
  assert.strictEqual(res.ok, true, 'errors: ' + res.errors.join('; '));
  assert.strictEqual(res.sbom.bomFormat, 'CycloneDX');
  assert.strictEqual(res.sbom.specVersion, '1.5');
  assert.ok(res.cargo_count >= 9, 'expected at least 9 workspace cargo components');
  assert.ok(res.npm_count > 0, 'expected npm components from workers/api/package-lock.json');
  // Deterministic given fixed timestamp
  const res2 = auditAndBuildSbom(repoRoot, { timestampUtc: '2026-12-26T00:00:00Z' });
  assert.strictEqual(res.sbom_sha256, res2.sbom_sha256);
});

test('rejects disallowed Cargo.lock source and missing checksum', () => {
  const tmp = fs.mkdtempSync(path.join(os.tmpdir(), 'rathor-sbom-'));
  try {
    fs.writeFileSync(path.join(tmp, 'Cargo.lock'), [
      'version = 3',
      '[[package]]',
      'name = "evil-crate"',
      'version = "0.1.0"',
      'source = "git+https://example.invalid/evil.git"',
    ].join('\n'));
    const res = auditAndBuildSbom(tmp);
    assert.strictEqual(res.ok, false);
    assert.ok(res.errors.some((e) => e.includes('disallowed Cargo.lock source')));
    assert.ok(res.errors.some((e) => e.includes('missing or invalid SHA-256 checksum')));
  } finally {
    fs.rmSync(tmp, { recursive: true, force: true });
  }
});

test('rejects disallowed npm registry or missing SRI integrity', () => {
  const tmp = fs.mkdtempSync(path.join(os.tmpdir(), 'rathor-sbom-npm-'));
  try {
    fs.writeFileSync(path.join(tmp, 'Cargo.lock'), [
      'version = 3',
      '[[package]]',
      'name = "local-crate"',
      'version = "0.1.0"',
    ].join('\n'));
    fs.writeFileSync(path.join(tmp, 'package-lock.json'), JSON.stringify({
      lockfileVersion: 3,
      packages: {
        'node_modules/badpkg': {
          version: '1.0.0',
          resolved: 'http://evil.invalid/badpkg.tgz',
        },
      },
    }));
    const res = auditAndBuildSbom(tmp);
    assert.strictEqual(res.ok, false);
    assert.ok(res.errors.some((e) => e.includes('disallowed npm registry')));
    assert.ok(res.errors.some((e) => e.includes('missing or invalid SRI integrity')));
  } finally {
    fs.rmSync(tmp, { recursive: true, force: true });
  }
});

console.log('\n' + passed + ' passed, ' + failed + ' failed');
process.exit(failed ? 1 : 0);
