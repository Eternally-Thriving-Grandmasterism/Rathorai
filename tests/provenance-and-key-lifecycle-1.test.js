'use strict';

// Tests for C6 Signed Provenance & Caller-Held Ed25519 Key Lifecycle
const assert = require('assert');
const fs = require('fs');
const os = require('os');
const path = require('path');
const rathorVerify = require('../tools/rathor-verify');
const prov = require('../tools/provenance/lib');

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

console.log('=== provenance-and-key-lifecycle-1.test.js ===');

const tmp = fs.mkdtempSync(path.join(os.tmpdir(), 'rathor-c6-'));
try {
  const k1 = prov.generateEd25519Keypair({
    key_id: 'key-2026-q3',
    status: 'rotated',
    not_before_utc: '2026-07-01T00:00:00Z',
    expires_at_utc: '2026-12-31T23:59:59Z',
  });
  const k2 = prov.generateEd25519Keypair({
    key_id: 'key-2026-q4',
    status: 'active',
    rotated_from: 'key-2026-q3',
    not_before_utc: '2026-10-01T00:00:00Z',
    expires_at_utc: '2027-06-30T23:59:59Z',
  });
  const kRevoked = prov.generateEd25519Keypair({
    key_id: 'key-revoked',
    status: 'revoked',
    not_before_utc: '2026-01-01T00:00:00Z',
    expires_at_utc: '2028-01-01T00:00:00Z',
  });

  const k2PrivPath = path.join(tmp, 'k2.private.pem');
  const kRevPrivPath = path.join(tmp, 'krev.private.pem');
  fs.writeFileSync(k2PrivPath, k2.private_key_pem);
  fs.writeFileSync(kRevPrivPath, kRevoked.private_key_pem);

  const keyring = prov.buildKeyring([k1.keyring_entry, k2.keyring_entry, kRevoked.keyring_entry]);
  const keyringPath = path.join(tmp, 'keyring.json');
  fs.writeFileSync(keyringPath, JSON.stringify(keyring, null, 2));

  const bundleDir = path.join(tmp, 'bundle');
  rathorVerify.buildRtReceiptBundle(
    [
      {
        source: 'foundry-adapter',
        receipt_id: 'r-1',
        actor: 'ops@example.com',
        action: 'read_record',
        verdict: 'ALLOW',
        policy_version: 'foundry-adapter-policy-1',
        reason_codes: [],
        engine_record: { ok: true },
      },
    ],
    bundleDir,
    {
      privateKeyPath: k2PrivPath,
      signatureMeta: {
        key_id: 'key-2026-q4',
        rotated_from: 'key-2026-q3',
        not_before_utc: '2026-10-01T00:00:00Z',
        expires_at_utc: '2027-06-30T23:59:59Z',
      },
    }
  );

  test('verifies RT-RECEIPT-v1 bundle signed by rotated active key in keyring', () => {
    const res = rathorVerify.verifyTarget(bundleDir, {
      keyringPath,
      requireSignature: true,
      asOfUtc: '2026-12-26T12:00:00Z',
    });
    assert.strictEqual(res.ok, true, 'errors: ' + res.errors.join('; '));
    assert.strictEqual(res.signature.key_id, 'key-2026-q4');
    assert.strictEqual(res.signature.rotated_from, 'key-2026-q3');
  });

  test('rejects expired key when asOfUtc is past expires_at_utc', () => {
    const res = rathorVerify.verifyTarget(bundleDir, {
      keyringPath,
      requireSignature: true,
      asOfUtc: '2027-07-01T00:00:00Z',
    });
    assert.strictEqual(res.ok, false);
    assert.ok(res.errors.some((e) => e.includes('expired')));
  });

  test('rejects not-yet-valid key when asOfUtc is before not_before_utc', () => {
    const res = rathorVerify.verifyTarget(bundleDir, {
      keyringPath,
      requireSignature: true,
      asOfUtc: '2026-09-01T00:00:00Z',
    });
    assert.strictEqual(res.ok, false);
    assert.ok(res.errors.some((e) => e.includes('not yet valid')));
  });

  test('rejects revoked key in keyring', () => {
    const revBundle = path.join(tmp, 'rev-bundle');
    rathorVerify.buildRtReceiptBundle(
      [{ source: 'council', receipt_id: 'c-1', verdict: 'ADMIT', policy_version: 'council-1' }],
      revBundle,
      { privateKeyPath: kRevPrivPath, signatureMeta: { key_id: 'key-revoked' } }
    );
    const res = rathorVerify.verifyTarget(revBundle, {
      keyringPath,
      requireSignature: true,
      asOfUtc: '2026-12-26T12:00:00Z',
    });
    assert.strictEqual(res.ok, false);
    assert.ok(res.errors.some((e) => e.includes('revoked')));
  });

  test('rejects unknown key_id not in keyring', () => {
    const unknownKey = prov.generateEd25519Keypair({ key_id: 'rogue-key' });
    const roguePriv = path.join(tmp, 'rogue.pem');
    fs.writeFileSync(roguePriv, unknownKey.private_key_pem);
    const rogueBundle = path.join(tmp, 'rogue-bundle');
    rathorVerify.buildRtReceiptBundle(
      [{ source: 'council', receipt_id: 'c-2', verdict: 'ADMIT', policy_version: 'council-1' }],
      rogueBundle,
      { privateKeyPath: roguePriv, signatureMeta: { key_id: 'rogue-key' } }
    );
    const res = rathorVerify.verifyTarget(rogueBundle, { keyringPath, requireSignature: true });
    assert.strictEqual(res.ok, false);
    assert.ok(res.errors.some((e) => e.includes('not found in keyring')));
  });

  test('generates, signs, and verifies deterministic release manifest + detects file tamper', () => {
    const releaseDir = path.join(tmp, 'release-demo');
    fs.mkdirSync(releaseDir, { recursive: true });
    fs.writeFileSync(path.join(releaseDir, 'demo.txt'), 'deterministic-demo-payload\n');
    const manifest = prov.buildReleaseManifest(releaseDir, { name: 'demo-bundle', version: '1.0.0' });
    const sig = prov.signReleaseManifest(manifest, k2.private_key_pem, {
      key_id: 'key-2026-q4',
      rotated_from: 'key-2026-q3',
    });
    const okRes = prov.verifyReleaseManifest(manifest, sig, {
      baseDir: releaseDir,
      keyring,
      requireSignature: true,
      asOfUtc: '2026-12-26T12:00:00Z',
    });
    assert.strictEqual(okRes.ok, true, 'errors: ' + okRes.errors.join('; '));

    // Tamper file on disk -> must fail
    fs.writeFileSync(path.join(releaseDir, 'demo.txt'), 'tampered-payload\n');
    const badRes = prov.verifyReleaseManifest(manifest, sig, {
      baseDir: releaseDir,
      keyring,
      requireSignature: true,
      asOfUtc: '2026-12-26T12:00:00Z',
    });
    assert.strictEqual(badRes.ok, false);
    assert.ok(badRes.errors.some((e) => e.includes('checksum mismatch')));
  });

  test('Wave G (G5): rejects URL-encoded traversal, normalized duplicate paths, and symlinked directory escapes', () => {
    const k = prov.generateEd25519Keypair({ key_id: 'g5-k1', status: 'active' });
    const kr = prov.buildKeyring([k.keyring_entry]);
    const relDir = path.join(tmp, 'g5-release');
    fs.mkdirSync(relDir, { recursive: true });
    fs.writeFileSync(path.join(relDir, 'ok.txt'), 'ok-content\n');
    const outsideFile = path.join(tmp, 'g5-outside.txt');
    fs.writeFileSync(outsideFile, 'outside-secret\n');

    const base = prov.buildReleaseManifest(relDir, { name: 'g5', version: '0.1.0', created_utc: '2026-12-26T00:00:00Z' });
    const { canonical, sha256 } = require('../tools/rathor-cli/verify');
    const resign = (m) => {
      const w = {};
      for (const kk of Object.keys(m)) if (kk !== 'root_sha256') w[kk] = m[kk];
      m.root_sha256 = sha256(canonical(w));
      return prov.signReleaseManifest(m, k.private_key_pem, { key_id: 'g5-k1' });
    };

    // URL-encoded and double-encoded traversal rejected structurally (even without baseDir)
    for (const badPath of ['%2e%2e/g5-outside.txt', '%2e%2e%2fg5-outside.txt', '%252e%252e/g5-outside.txt', '..%5cg5-outside.txt']) {
      const m = JSON.parse(JSON.stringify(base));
      m.files[0].path = badPath;
      const s = resign(m);
      const res = prov.verifyReleaseManifest(m, s, { keyring: kr, requireSignature: true, asOfUtc: '2026-12-26T12:00:00Z' });
      assert.strictEqual(res.ok, false, 'must reject encoded traversal: ' + badPath);
      assert.ok(res.errors.some((e) => e.includes('escapes base directory')), res.errors.join('; '));
    }

    // Normalized duplicate path (ok.txt + ./ok.txt) rejected
    {
      const m = JSON.parse(JSON.stringify(base));
      m.files.push({ path: './ok.txt', bytes: m.files[0].bytes, sha256: m.files[0].sha256 });
      m.file_count = m.files.length;
      const s = resign(m);
      const res = prov.verifyReleaseManifest(m, s, { baseDir: relDir, keyring: kr, requireSignature: true, asOfUtc: '2026-12-26T12:00:00Z' });
      assert.strictEqual(res.ok, false, 'must reject ./ok.txt normalized duplicate');
      assert.ok(res.errors.some((e) => e.includes('duplicate manifest file path')), res.errors.join('; '));
    }

    // Symlinked directory component resolving outside baseDir rejected with explicit directory symlink error
    {
      const linkDir = path.join(relDir, 'extdir');
      fs.symlinkSync(tmp, linkDir);
      const m = JSON.parse(JSON.stringify(base));
      m.files[0].path = 'extdir/g5-outside.txt';
      const s = resign(m);
      const res = prov.verifyReleaseManifest(m, s, { baseDir: relDir, keyring: kr, requireSignature: true, asOfUtc: '2026-12-26T12:00:00Z' });
      assert.strictEqual(res.ok, false, 'must reject symlinked directory escape');
      assert.ok(res.errors.some((e) => e.includes('directory component symlink resolves outside base directory')), res.errors.join('; '));
    }
  });

  test('Wave H (H2): buildReleaseManifest fails closed on escaping file/dir symlinks and dangling symlinks', () => {
    const outside = path.join(tmp, 'h2-outside.txt');
    fs.writeFileSync(outside, 'secret\n');

    // 1. Escaping file symlink
    const d1 = path.join(tmp, 'h2-rel-file');
    fs.mkdirSync(d1, { recursive: true });
    fs.writeFileSync(path.join(d1, 'ok.txt'), 'ok\n');
    fs.symlinkSync(outside, path.join(d1, 'escape.txt'));
    assert.throws(() => prov.buildReleaseManifest(d1), /symlink escaping targetDir/);

    // 2. Escaping directory symlink
    const d2 = path.join(tmp, 'h2-rel-dir');
    fs.mkdirSync(d2, { recursive: true });
    fs.symlinkSync(tmp, path.join(d2, 'extdir'));
    assert.throws(() => prov.buildReleaseManifest(d2), /symlink escaping targetDir/);

    // 3. Nested escaping directory symlink
    const d3 = path.join(tmp, 'h2-rel-nested');
    fs.mkdirSync(path.join(d3, 'sub'), { recursive: true });
    fs.symlinkSync(tmp, path.join(d3, 'sub', 'extdir'));
    assert.throws(() => prov.buildReleaseManifest(d3), /symlink escaping targetDir/);

    // 4. Dangling symlink
    const d4 = path.join(tmp, 'h2-rel-dangling');
    fs.mkdirSync(d4, { recursive: true });
    fs.symlinkSync(path.join(tmp, 'does-not-exist.txt'), path.join(d4, 'broken'));
    assert.throws(() => prov.buildReleaseManifest(d4), /dangling symlink/);
  });
} finally {
  fs.rmSync(tmp, { recursive: true, force: true });
}

console.log('\n' + passed + ' passed, ' + failed + ' failed');
process.exit(failed ? 1 : 0);
