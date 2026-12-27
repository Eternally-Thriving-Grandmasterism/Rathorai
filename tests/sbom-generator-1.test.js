'use strict';

// Tests for C5 Offline CycloneDX 1.5 SBOM Generator & Lockfile Auditor
const assert = require('assert');
const fs = require('fs');
const os = require('os');
const path = require('path');
const { auditAndBuildSbom, parseDenyTomlLicenses, auditWorkspaceLicenses } = require('../tools/sbom/generate-sbom');
const { refreshVendoredCargoLicenses } = require('../tools/sbom/generate-sbom');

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


// Wave F (F2): third-party dependency license coverage from cached crate manifests + package-lock license fields.
function makeThirdPartyFixture(opts) {
  const tmp = fs.mkdtempSync(path.join(os.tmpdir(), 'rathor-sbom-3p-'));
  const lock = ['version = 3', '[[package]]', 'name = "local-crate"', 'version = "0.1.0"'];
  for (const [n, v] of [['dep-allowed', '1.0.0'], ['dep-or', '2.0.0'], ['dep-denied', '3.0.0'], ['dep-uncached', '4.0.0']]) {
    lock.push('[[package]]', 'name = "' + n + '"', 'version = "' + v + '"', 'source = "registry+https://github.com/rust-lang/crates.io-index"', 'checksum = "' + 'a'.repeat(64) + '"');
  }
  fs.writeFileSync(path.join(tmp, 'Cargo.lock'), lock.join('\n') + '\n');
  const cargoHome = path.join(tmp, 'cargo-home');
  if (!opts.coldCache) {
    const src = path.join(cargoHome, 'registry', 'src', 'index.crates.io-test');
    const lics = { 'dep-allowed-1.0.0': 'MIT', 'dep-or-2.0.0': 'Unlicense OR MIT', 'dep-denied-3.0.0': opts.deniedLicense || 'GPL-3.0-only' };
    for (const [dir, lic] of Object.entries(lics)) {
      fs.mkdirSync(path.join(src, dir), { recursive: true });
      fs.writeFileSync(path.join(src, dir, 'Cargo.toml'), '[package]\nname = "x"\nversion = "1"\nlicense = "' + lic + '"\n');
    }
  } else {
    fs.mkdirSync(cargoHome, { recursive: true });
  }
  fs.writeFileSync(path.join(tmp, 'package-lock.json'), JSON.stringify({
    lockfileVersion: 3,
    packages: {
      '': { name: 'root', version: '1.0.0' },
      'node_modules/np-ok': { version: '1.0.0', resolved: 'https://registry.npmjs.org/np-ok/-/np-ok-1.0.0.tgz', integrity: 'sha512-' + Buffer.alloc(64).toString('base64'), license: 'ISC' },
      'node_modules/np-bad': { version: '1.0.0', resolved: 'https://registry.npmjs.org/np-bad/-/np-bad-1.0.0.tgz', integrity: 'sha512-' + Buffer.alloc(64).toString('base64'), license: opts.npmDenied ? 'GPL-3.0-only' : 'MIT' },
      'node_modules/np-unknown': { version: '1.0.0', resolved: 'https://registry.npmjs.org/np-unknown/-/np-unknown-1.0.0.tgz', integrity: 'sha512-' + Buffer.alloc(64).toString('base64') },
    },
  }));
  let deny = fs.readFileSync(path.join(repoRoot, 'deny.toml'), 'utf8');
  if (opts.withDeny) deny = deny.replace('[licenses]', '[licenses]\ndeny = ["GPL-3.0-only"]');
  fs.writeFileSync(path.join(tmp, 'deny.toml'), deny);
  return { tmp, cargoHome };
}

test('records third-party licenses from cached crate manifests and package-lock, reporting uncached crates as unknown', () => {
  const fx = makeThirdPartyFixture({});
  try {
    const res = auditAndBuildSbom(fx.tmp, { timestampUtc: '2026-12-26T00:00:00Z', cargoHome: fx.cargoHome });
    assert.strictEqual(res.ok, true, 'errors: ' + res.errors.join('; '));
    const tp = res.third_party_license_audit;
    const by = Object.fromEntries(tp.dependencies.map((d) => [d.name, d]));
    assert.strictEqual(by['dep-allowed'].license, 'MIT');
    assert.strictEqual(by['dep-allowed'].status, 'allowed');
    assert.strictEqual(by['dep-allowed'].license_source, 'cargo-registry-cache');
    assert.strictEqual(by['dep-or'].status, 'allowed', 'SPDX OR is allowed when one alternative is allowed');
    assert.strictEqual(by['dep-uncached'].status, 'unknown');
    assert.strictEqual(by['dep-uncached'].license_source, 'not_in_local_cache');
    assert.strictEqual(by['np-ok'].license, 'ISC');
    assert.strictEqual(by['np-ok'].license_source, 'package-lock');
    assert.strictEqual(by['np-unknown'].status, 'unknown');
    assert.ok(!by['local-crate'], 'workspace members are covered by the workspace license audit');
    const comp = res.sbom.components.find((c) => c.name === 'dep-or');
    assert.deepStrictEqual(comp.licenses, [{ expression: 'Unlicense OR MIT' }]);
    assert.ok(comp.properties.some((p) => p.name === 'rathor:license_status' && p.value === 'allowed'));
    assert.ok(!res.sbom.components.some((c) => Object.prototype.hasOwnProperty.call(c, '_npm_license')), 'internal npm license field must not leak into SBOM');
    const again = auditAndBuildSbom(fx.tmp, { timestampUtc: '2026-12-26T00:00:00Z', cargoHome: fx.cargoHome });
    assert.strictEqual(res.sbom_sha256, again.sbom_sha256);
  } finally {
    fs.rmSync(fx.tmp, { recursive: true, force: true });
  }
});

test('cold cache reports cargo dependencies as unknown without failing', () => {
  const fx = makeThirdPartyFixture({ coldCache: true });
  try {
    const res = auditAndBuildSbom(fx.tmp, { cargoHome: fx.cargoHome });
    assert.strictEqual(res.ok, true, 'errors: ' + res.errors.join('; '));
    const cargo = res.third_party_license_audit.dependencies.filter((d) => d.ecosystem === 'cargo');
    assert.strictEqual(cargo.length, 4);
    assert.ok(cargo.every((d) => d.status === 'unknown'));
    assert.strictEqual(res.third_party_license_audit.cargo_registry_cache_found, false);
  } finally {
    fs.rmSync(fx.tmp, { recursive: true, force: true });
  }
});

test('fails on explicitly denied third-party cargo and npm licenses', () => {
  const fx = makeThirdPartyFixture({ withDeny: true, npmDenied: true });
  try {
    const res = auditAndBuildSbom(fx.tmp, { cargoHome: fx.cargoHome });
    assert.strictEqual(res.ok, false);
    assert.ok(res.errors.some((e) => e.includes('denied third-party license: cargo dep-denied@3.0.0')), res.errors.join('; '));
    assert.ok(res.errors.some((e) => e.includes('denied third-party license: npm np-bad@1.0.0')), res.errors.join('; '));
    assert.strictEqual(res.third_party_license_audit.denied_count, 2);
    const comp = res.sbom.components.find((c) => c.name === 'dep-denied');
    assert.ok(comp.properties.some((p) => p.name === 'rathor:license_status' && p.value === 'denied'));
  } finally {
    fs.rmSync(fx.tmp, { recursive: true, force: true });
  }
});

test('repo third-party license audit records dependency metadata and has zero denied licenses', () => {
  const res = auditAndBuildSbom(repoRoot, { timestampUtc: '2026-12-26T00:00:00Z' });
  const tp = res.third_party_license_audit;
  assert.strictEqual(tp.checked, true);
  assert.ok(tp.dependency_count >= 200, 'expected third-party dependencies, got ' + tp.dependency_count);
  assert.strictEqual(tp.denied_count, 0);
  assert.strictEqual(tp.allowed_count + tp.denied_count + tp.not_in_allow_list_count + tp.unknown_count, tp.dependency_count);
});


test('Wave G (G1): vendored cargo-licenses.lock.json resolves cold-cache cargo deps and rejects checksum mismatch', () => {
  const fx = makeThirdPartyFixture({ coldCache: true });
  try {
    const lockDir = path.join(fx.tmp, 'tools', 'sbom');
    fs.mkdirSync(lockDir, { recursive: true });
    fs.writeFileSync(path.join(lockDir, 'cargo-licenses.lock.json'), JSON.stringify({
      schema: 'RT-CARGO-LICENSES-v1',
      crate_count: 3,
      crates: {
        'dep-allowed@1.0.0': { name: 'dep-allowed', version: '1.0.0', checksum: 'a'.repeat(64), license: 'MIT' },
        'dep-or@2.0.0': { name: 'dep-or', version: '2.0.0', checksum: 'a'.repeat(64), license: 'Unlicense OR MIT' },
        'dep-denied@3.0.0': { name: 'dep-denied', version: '3.0.0', checksum: 'f'.repeat(64), license: 'MIT' },
      },
    }, null, 2));
    const res = auditAndBuildSbom(fx.tmp, { cargoHome: fx.cargoHome });
    assert.strictEqual(res.ok, true, 'errors: ' + res.errors.join('; '));
    const tp = res.third_party_license_audit;
    assert.strictEqual(tp.vendored_license_lock_found, true);
    const by = Object.fromEntries(tp.dependencies.map((d) => [d.name, d]));
    assert.strictEqual(by['dep-allowed'].status, 'allowed');
    assert.strictEqual(by['dep-allowed'].license_source, 'vendored-license-lock');
    assert.strictEqual(by['dep-or'].status, 'allowed');
    assert.strictEqual(by['dep-or'].license_source, 'vendored-license-lock');
    assert.strictEqual(by['dep-denied'].status, 'unknown', 'checksum mismatch must fail closed to unknown');
    assert.strictEqual(by['dep-denied'].license_source, 'vendored_checksum_mismatch');
    assert.strictEqual(by['dep-uncached'].status, 'unknown');
  } finally {
    fs.rmSync(fx.tmp, { recursive: true, force: true });
  }
});

test('Wave G (G1): cargoMetadata offline fallback resolves missing cache entries', () => {
  const fx = makeThirdPartyFixture({ coldCache: true });
  try {
    const res = auditAndBuildSbom(fx.tmp, {
      cargoHome: fx.cargoHome,
      cargoMetadata: {
        packages: [
          { name: 'dep-allowed', version: '1.0.0', license: 'Apache-2.0' },
        ],
      },
    });
    assert.strictEqual(res.ok, true);
    const by = Object.fromEntries(res.third_party_license_audit.dependencies.map((d) => [d.name, d]));
    assert.strictEqual(by['dep-allowed'].status, 'allowed');
    assert.strictEqual(by['dep-allowed'].license_source, 'cargo-metadata-offline');
  } finally {
    fs.rmSync(fx.tmp, { recursive: true, force: true });
  }
});

test('Wave G (G1): repo third-party audit resolves 100% of dependencies offline (zero unknown even with cold cargoHome)', () => {
  const coldHome = fs.mkdtempSync(path.join(os.tmpdir(), 'rathor-sbom-cold-'));
  try {
    const warm = auditAndBuildSbom(repoRoot, { timestampUtc: '2026-12-26T00:00:00Z' });
    assert.strictEqual(warm.ok, true, warm.errors.join('; '));
    assert.strictEqual(warm.third_party_license_audit.unknown_count, 0, 'warm audit should have 0 unknown');
    assert.strictEqual(warm.third_party_license_audit.allowed_count, warm.third_party_license_audit.dependency_count);

    const cold = auditAndBuildSbom(repoRoot, { timestampUtc: '2026-12-26T00:00:00Z', cargoHome: coldHome });
    assert.strictEqual(cold.ok, true, cold.errors.join('; '));
    assert.strictEqual(cold.third_party_license_audit.vendored_license_lock_found, true);
    assert.strictEqual(cold.third_party_license_audit.unknown_count, 0, 'cold audit should resolve all cargo deps via vendored lock');
    assert.strictEqual(cold.third_party_license_audit.allowed_count, cold.third_party_license_audit.dependency_count);
  } finally {
    fs.rmSync(coldHome, { recursive: true, force: true });
  }
});


test('Wave H (H1): --check-vendored-sync fails on missing crate, checksum drift, or absent lock file', () => {
  const fx = makeThirdPartyFixture({ coldCache: true });
  try {
    // 1. Absent lock file fails under checkVendoredSync
    const absent = auditAndBuildSbom(fx.tmp, { cargoHome: fx.cargoHome, checkVendoredSync: true });
    assert.strictEqual(absent.ok, false);
    assert.strictEqual(absent.third_party_license_audit.vendored_sync.checked, true);
    assert.strictEqual(absent.third_party_license_audit.vendored_sync.ok, false);
    assert.ok(absent.errors.some((e) => e.includes('vendored license lock missing')));

    // 2. Partial lock + checksum mismatch fails with exact diagnostic lists
    const lockDir = path.join(fx.tmp, 'tools', 'sbom');
    fs.mkdirSync(lockDir, { recursive: true });
    fs.writeFileSync(path.join(lockDir, 'cargo-licenses.lock.json'), JSON.stringify({
      schema: 'RT-CARGO-LICENSES-v1',
      crate_count: 4,
      crates: {
        'dep-allowed@1.0.0': { name: 'dep-allowed', version: '1.0.0', checksum: 'a'.repeat(64), license: 'MIT' },
        'dep-or@2.0.0': { name: 'dep-or', version: '2.0.0', checksum: 'a'.repeat(64), license: 'Unlicense OR MIT' },
        'dep-denied@3.0.0': { name: 'dep-denied', version: '3.0.0', checksum: 'f'.repeat(64), license: 'MIT' },
        'dep-stale@9.9.9': { name: 'dep-stale', version: '9.9.9', checksum: 'b'.repeat(64), license: 'MIT' },
      },
    }, null, 2));
    const drift = auditAndBuildSbom(fx.tmp, { cargoHome: fx.cargoHome, checkVendoredSync: true });
    assert.strictEqual(drift.ok, false);
    const vs = drift.third_party_license_audit.vendored_sync;
    assert.strictEqual(vs.ok, false);
    assert.deepStrictEqual(vs.missing_entries, ['dep-uncached@4.0.0']);
    assert.deepStrictEqual(vs.checksum_mismatches, ['dep-denied@3.0.0']);
    assert.deepStrictEqual(vs.extra_entries, ['dep-stale@9.9.9']);
    assert.ok(drift.errors.some((e) => e.includes('missing from cargo-licenses.lock.json')));
    assert.ok(drift.errors.some((e) => e.includes('checksum mismatch(es)')));
  } finally {
    fs.rmSync(fx.tmp, { recursive: true, force: true });
  }
});

test('Wave H (H1): repo passes --check-vendored-sync via API and CLI with zero drift', () => {
  const res = auditAndBuildSbom(repoRoot, { timestampUtc: '2026-12-26T00:00:00Z', checkVendoredSync: true });
  assert.strictEqual(res.ok, true, res.errors.join('; '));
  assert.strictEqual(res.third_party_license_audit.vendored_sync.checked, true);
  assert.strictEqual(res.third_party_license_audit.vendored_sync.ok, true);
  assert.strictEqual(res.third_party_license_audit.vendored_sync.missing_entries.length, 0);
  assert.strictEqual(res.third_party_license_audit.vendored_sync.checksum_mismatches.length, 0);
  assert.strictEqual(res.third_party_license_audit.vendored_sync.extra_entries.length, 0);

  const cp = require('child_process');
  const cli = cp.spawnSync(process.execPath, [path.join(repoRoot, 'tools', 'sbom', 'generate-sbom.js'), '--check', '--check-vendored-sync'], { cwd: repoRoot, encoding: 'utf8' });
  assert.strictEqual(cli.status, 0, cli.stderr + cli.stdout);
  assert.ok(cli.stdout.includes('vendored_sync=ok'), cli.stdout);
});


test('Wave I (I1): refreshVendoredCargoLicenses merges cache + preserved entries, drops stale crates, and fails closed on unresolved', () => {
  const fx = makeThirdPartyFixture({ coldCache: false });
  try {
    const lockDir = path.join(fx.tmp, 'tools', 'sbom');
    fs.mkdirSync(lockDir, { recursive: true });
    const lockPath = path.join(lockDir, 'cargo-licenses.lock.json');
    // Seed lock with dep-uncached (not in cache, valid checksum) + a stale crate
    fs.writeFileSync(lockPath, JSON.stringify({
      schema: 'RT-CARGO-LICENSES-v1',
      crate_count: 2,
      crates: {
        'dep-uncached@4.0.0': { name: 'dep-uncached', version: '4.0.0', checksum: 'a'.repeat(64), license: 'BSD-3-Clause' },
        'dep-old@0.1.0': { name: 'dep-old', version: '0.1.0', checksum: 'c'.repeat(64), license: 'MIT' },
      },
    }, null, 2));

    const ref = refreshVendoredCargoLicenses(fx.tmp, { cargoHome: fx.cargoHome, outPath: lockPath });
    assert.strictEqual(ref.ok, true, ref.errors.join('; '));
    assert.strictEqual(ref.resolved_count, 4);
    assert.strictEqual(ref.from_cache, 3);
    assert.strictEqual(ref.preserved, 1);
    assert.strictEqual(ref.dropped_count, 1);
    const written = JSON.parse(fs.readFileSync(lockPath, 'utf8'));
    assert.strictEqual(written.schema, 'RT-CARGO-LICENSES-v1');
    assert.strictEqual(written.crates['dep-uncached@4.0.0'].license, 'BSD-3-Clause');
    assert.strictEqual(written.crates['dep-old@0.1.0'], undefined);

    // Fail-closed when a crate is unresolved (cold cache + empty lock)
    const emptyLock = path.join(fx.tmp, 'empty.lock.json');
    const bad = refreshVendoredCargoLicenses(fx.tmp, { cargoHome: path.join(fx.tmp, 'no-cache'), vendoredLicensesPath: emptyLock, outPath: emptyLock });
    assert.strictEqual(bad.ok, false);
    assert.strictEqual(bad.unresolved.length, 4);
    assert.strictEqual(fs.existsSync(emptyLock), false, 'failed refresh must not write partial lock');
  } finally {
    fs.rmSync(fx.tmp, { recursive: true, force: true });
  }
});

test('Wave I (I1): CLI --refresh-vendored-lock reproduces byte-identical repo lock into temp path', () => {
  const tmpOut = path.join(fs.mkdtempSync(path.join(os.tmpdir(), 'rathor-sbom-ref-')), 'cargo-licenses.lock.json');
  try {
    const cp = require('child_process');
    const r = cp.spawnSync(process.execPath, [
      path.join(repoRoot, 'tools', 'sbom', 'generate-sbom.js'),
      '--refresh-vendored-lock', tmpOut,
    ], { cwd: repoRoot, encoding: 'utf8' });
    assert.strictEqual(r.status, 0, r.stderr + r.stdout);
    assert.ok(r.stdout.includes('SBOM VENDORED LOCK REFRESHED'), r.stdout);
    const committed = path.join(repoRoot, 'tools', 'sbom', 'cargo-licenses.lock.json');
    assert.strictEqual(fs.readFileSync(tmpOut, 'utf8'), fs.readFileSync(committed, 'utf8'));
  } finally {
    fs.rmSync(path.dirname(tmpOut), { recursive: true, force: true });
  }
});


test('Wave J (J4): --strict-extra fails on orphaned cargo-licenses.lock.json entries and repo passes cleanly', () => {
  const fx = makeThirdPartyFixture({ coldCache: true });
  try {
    const lockDir = path.join(fx.tmp, 'tools', 'sbom');
    fs.mkdirSync(lockDir, { recursive: true });
    fs.writeFileSync(path.join(lockDir, 'cargo-licenses.lock.json'), JSON.stringify({
      schema: 'RT-CARGO-LICENSES-v1',
      crate_count: 5,
      crates: {
        'dep-allowed@1.0.0': { name: 'dep-allowed', version: '1.0.0', checksum: 'a'.repeat(64), license: 'MIT' },
        'dep-or@2.0.0': { name: 'dep-or', version: '2.0.0', checksum: 'a'.repeat(64), license: 'Unlicense OR MIT' },
        'dep-denied@3.0.0': { name: 'dep-denied', version: '3.0.0', checksum: 'a'.repeat(64), license: 'MIT' },
        'dep-uncached@4.0.0': { name: 'dep-uncached', version: '4.0.0', checksum: 'a'.repeat(64), license: 'Apache-2.0' },
        'dep-orphan@9.9.9': { name: 'dep-orphan', version: '9.9.9', checksum: 'b'.repeat(64), license: 'MIT' },
      },
    }, null, 2));

    // Without strictExtra, extra_entries is reported but does not fail sync
    const nonStrict = auditAndBuildSbom(fx.tmp, { cargoHome: fx.cargoHome, checkVendoredSync: true });
    assert.strictEqual(nonStrict.ok, true, nonStrict.errors.join('; '));
    assert.deepStrictEqual(nonStrict.third_party_license_audit.vendored_sync.extra_entries, ['dep-orphan@9.9.9']);

    // With strictExtra, orphaned entry fails sync
    const strict = auditAndBuildSbom(fx.tmp, { cargoHome: fx.cargoHome, checkVendoredSync: true, strictExtra: true });
    assert.strictEqual(strict.ok, false);
    assert.strictEqual(strict.third_party_license_audit.vendored_sync.strict_extra, true);
    assert.strictEqual(strict.third_party_license_audit.vendored_sync.ok, false);
    assert.ok(strict.errors.some((e) => e.includes('--strict-extra') && e.includes('dep-orphan@9.9.9')), strict.errors.join('; '));
  } finally {
    fs.rmSync(fx.tmp, { recursive: true, force: true });
  }

  // Real repo passes --check-vendored-sync --strict-extra via CLI
  const cp = require('child_process');
  const cli = cp.spawnSync(process.execPath, [
    path.join(repoRoot, 'tools', 'sbom', 'generate-sbom.js'),
    '--check', '--check-vendored-sync', '--strict-extra',
  ], { cwd: repoRoot, encoding: 'utf8' });
  assert.strictEqual(cli.status, 0, cli.stderr + cli.stdout);
  assert.ok(cli.stdout.includes('vendored_sync=ok'), cli.stdout);
});

// Wave N (N2): rathor sbom --timestamp rejects non-strict ISO-8601 UTC values fail closed
{
  const cp = require('child_process');
  const rathor = path.join(repoRoot, 'tools', 'rathor-cli', 'cli.js');
  for (const bad of ['nope', '2026-13-45T99:00:00Z', '2026-02-30T00:00:00Z', '2026-12-26T00:00:00+00:00']) {
    const out = path.join(os.tmpdir(), 'rathor-sbom-bad-ts-' + process.pid + '.json');
    try { fs.rmSync(out, { force: true }); } catch (e) {}
    const r = cp.spawnSync(process.execPath, [rathor, 'sbom', '--out', out, '--timestamp', bad], { cwd: repoRoot, encoding: 'utf8' });
    assert.notStrictEqual(r.status, 0, 'invalid sbom --timestamp ' + bad + ' must fail closed');
    assert.ok(/SBOM INVALID TIMESTAMP/.test(r.stderr), 'expected SBOM INVALID TIMESTAMP: ' + r.stderr);
    assert.ok(!fs.existsSync(out), 'invalid sbom --timestamp must not write an SBOM for ' + bad);
  }
  const good = cp.spawnSync(process.execPath, [rathor, 'sbom', '--check', '--timestamp', '2026-12-26T00:00:00.000Z'], { cwd: repoRoot, encoding: 'utf8' });
  assert.strictEqual(good.status, 0, good.stderr + good.stdout);
  passed += 1;
  console.log('  PASS  Wave N (N2): rathor sbom --timestamp rejects non-strict ISO-8601 UTC values fail closed');
}

// Wave O (O3): rathor sbom --timestamp with a missing value fails closed
{
  const cp = require('child_process');
  const rathor = path.join(repoRoot, 'tools', 'rathor-cli', 'cli.js');
  const out = path.join(os.tmpdir(), 'rathor-sbom-missing-ts-' + process.pid + '.json');
  try { fs.rmSync(out, { force: true }); } catch (e) {}
  const r1 = cp.spawnSync(process.execPath, [rathor, 'sbom', '--out', out, '--timestamp'], { cwd: repoRoot, encoding: 'utf8' });
  assert.strictEqual(r1.status, 2, 'trailing --timestamp without a value must exit 2: ' + r1.stderr + r1.stdout);
  assert.ok(/SBOM MISSING TIMESTAMP/.test(r1.stderr), 'expected SBOM MISSING TIMESTAMP: ' + r1.stderr);
  assert.ok(!fs.existsSync(out), 'missing --timestamp value must not write an SBOM');
  const r2 = cp.spawnSync(process.execPath, [rathor, 'sbom', '--timestamp', '--check'], { cwd: repoRoot, encoding: 'utf8' });
  assert.strictEqual(r2.status, 2, '--timestamp followed by another flag must exit 2: ' + r2.stderr + r2.stdout);
  passed += 1;
  console.log('  PASS  Wave O (O3): rathor sbom --timestamp with a missing value fails closed');
}

console.log('\n' + passed + ' passed, ' + failed + ' failed');
process.exit(failed ? 1 : 0);
