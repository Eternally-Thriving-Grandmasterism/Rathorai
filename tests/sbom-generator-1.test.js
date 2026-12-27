'use strict';

// Tests for C5 Offline CycloneDX 1.5 SBOM Generator & Lockfile Auditor
const assert = require('assert');
const fs = require('fs');
const os = require('os');
const path = require('path');
const { auditAndBuildSbom, parseDenyTomlLicenses, auditWorkspaceLicenses } = require('../tools/sbom/generate-sbom');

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


function makeLicenseFixture(crates) {
  const tmp = fs.mkdtempSync(path.join(os.tmpdir(), 'rathor-sbom-lic-'));
  const members = Object.keys(crates).map((n) => 'crates/' + n);
  fs.writeFileSync(path.join(tmp, 'Cargo.toml'), '[workspace]\nmembers = [\n' + members.map((m) => '    "' + m + '",').join('\n') + '\n]\n');
  const lock = ['version = 3'];
  for (const [n, lic] of Object.entries(crates)) {
    fs.mkdirSync(path.join(tmp, 'crates', n), { recursive: true });
    const body = ['[package]', 'name = "' + n + '"', 'version = "0.1.0"'];
    if (lic !== null) body.push('license = "' + lic + '"');
    fs.writeFileSync(path.join(tmp, 'crates', n, 'Cargo.toml'), body.join('\n') + '\n');
    lock.push('[[package]]', 'name = "' + n + '"', 'version = "0.1.0"');
  }
  fs.writeFileSync(path.join(tmp, 'Cargo.lock'), lock.join('\n') + '\n');
  fs.copyFileSync(path.join(repoRoot, 'deny.toml'), path.join(tmp, 'deny.toml'));
  return tmp;
}

test('parses allow/deny license lists from deny.toml without dependencies', () => {
  const policy = parseDenyTomlLicenses(fs.readFileSync(path.join(repoRoot, 'deny.toml'), 'utf8'));
  assert.strictEqual(policy.allow.length, 14);
  assert.ok(policy.allow.includes('MIT') && policy.allow.includes('Apache-2.0 WITH LLVM-exception'));
  const custom = parseDenyTomlLicenses('[licenses]\nallow = [\n  "MIT", # inline comment\n  "ISC",\n]\ndeny = ["GPL-3.0"]\n[[licenses.exceptions]]\ncrate = "special"\nallow = ["Zlib"]\n');
  assert.deepStrictEqual(custom.allow, ['ISC', 'MIT']);
  assert.deepStrictEqual(custom.deny, ['GPL-3.0']);
  assert.deepStrictEqual(custom.exceptions, [{ crate: 'special', allow: ['Zlib'] }]);
});

test('cross-checks workspace crate licenses against deny.toml (repo passes)', () => {
  const res = auditAndBuildSbom(repoRoot, { timestampUtc: '2026-12-26T00:00:00Z' });
  assert.strictEqual(res.license_audit.checked, true);
  assert.strictEqual(res.license_audit.crate_count, 9);
  assert.strictEqual(res.license_audit.disallowed_count, 0);
  assert.strictEqual(res.license_audit.missing_count, 0);
  const member = res.sbom.components.find((c) => c.name === 'council');
  assert.ok(member.licenses && /AG-SML v1\.2/.test(member.licenses[0].license.name));
});

test('accepts allowed SPDX licenses and flags disallowed or missing workspace licenses', () => {
  const okTmp = makeLicenseFixture({ alpha: 'MIT', beta: 'MIT OR Apache-2.0', gamma: 'AG-SML v1.2 — Autonomicity Games Sovereign Mercy License' });
  try {
    const res = auditAndBuildSbom(okTmp);
    assert.strictEqual(res.ok, true, 'errors: ' + res.errors.join('; '));
    assert.strictEqual(res.license_audit.allowed_count, 2);
    assert.strictEqual(res.license_audit.first_party_count, 1);
  } finally {
    fs.rmSync(okTmp, { recursive: true, force: true });
  }
  const badTmp = makeLicenseFixture({ good: 'BSD-3-Clause', copyleft: 'GPL-3.0-only', nolicense: null });
  try {
    const res = auditAndBuildSbom(badTmp);
    assert.strictEqual(res.ok, false);
    assert.ok(res.errors.some((e) => e.includes('disallowed workspace license: copyleft')), res.errors.join('; '));
    assert.ok(res.errors.some((e) => e.includes('missing workspace license: nolicense')), res.errors.join('; '));
    assert.strictEqual(res.license_audit.disallowed_count, 1);
    assert.strictEqual(res.license_audit.missing_count, 1);
  } finally {
    fs.rmSync(badTmp, { recursive: true, force: true });
  }
  const denyTmp = makeLicenseFixture({ mitcrate: 'MIT' });
  try {
    const dp = path.join(denyTmp, 'deny.toml');
    fs.writeFileSync(dp, fs.readFileSync(dp, 'utf8').replace('[licenses]', '[licenses]\ndeny = ["MIT"]'));
    const la = auditWorkspaceLicenses(denyTmp);
    assert.strictEqual(la.ok, false);
    assert.ok(la.errors.some((e) => e.includes('denied workspace license: mitcrate')), la.errors.join('; '));
  } finally {
    fs.rmSync(denyTmp, { recursive: true, force: true });
  }
});

console.log('\n' + passed + ' passed, ' + failed + ' failed');
process.exit(failed ? 1 : 0);
