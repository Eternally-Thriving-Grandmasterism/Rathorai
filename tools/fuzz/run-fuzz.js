#!/usr/bin/env node
'use strict';

// RATHOR.AI™ Deterministic Fuzz & Mutation Regression Harness (C4, Wave E E1)
// Zero external dependencies. Offline.
// © 2026 Autonomicity Games Inc. | Author: Sherif (AlphaProMega) Botros

const assert = require('assert');
const crypto = require('crypto');
const fs = require('fs');
const os = require('os');
const path = require('path');
const { PassThrough } = require('stream');
const sdk = require('../adapter-sdk/lib');
const rathorVerify = require('../rathor-cli/verify');
const mcp = require('../rathor-mcp/server');

const CORPUS_DIR = path.join(__dirname, 'corpus');

function fuzzPolicyParsing() {
  const corpus = JSON.parse(fs.readFileSync(path.join(CORPUS_DIR, 'policy-json-corpus.json'), 'utf8'));
  const tmp = fs.mkdtempSync(path.join(os.tmpdir(), 'rathor-fuzz-pol-'));
  try {
    let rejected = 0;
    for (let i = 0; i < corpus.length; i++) {
      const f = path.join(tmp, 'case-' + i + '.json');
      fs.writeFileSync(f, corpus[i], 'utf8');
      const res = sdk.lintPolicyPackFile(f);
      assert.strictEqual(res.ok, false, 'malformed policy corpus #' + i + ' should not lint ok');
      rejected += 1;
    }
    return { cases: corpus.length, rejected };
  } finally {
    fs.rmSync(tmp, { recursive: true, force: true });
  }
}

function fuzzReceiptVerifierMutations() {
  const tmp = fs.mkdtempSync(path.join(os.tmpdir(), 'rathor-fuzz-rcpt-'));
  try {
    const { privateKey, publicKey } = crypto.generateKeyPairSync('ed25519');
    const privPath = path.join(tmp, 'priv.pem');
    const pubPath = path.join(tmp, 'pub.pem');
    fs.writeFileSync(privPath, privateKey.export({ type: 'pkcs8', format: 'pem' }));
    fs.writeFileSync(pubPath, publicKey.export({ type: 'spki', format: 'pem' }));

    const baseEntries = [
      { source: 'foundry-adapter', receipt_id: 'm-1', verdict: 'ALLOW', policy_version: 'p1', actor: 'a', action: 'read', reason_codes: [], engine_record: { n: 1 } },
      { source: 'council', receipt_id: 'm-2', verdict: 'ADMIT', policy_version: 'p1', actor: 'b', action: 'vote', reason_codes: [], engine_record: { n: 2 } },
      { source: 'mercy-security', receipt_id: 'm-3', verdict: 'BLOCK', policy_version: 'p1', actor: 'c', action: 'scan', reason_codes: ['X'], engine_record: { n: 3 } },
    ];

    function makeFresh(name) {
      const d = path.join(tmp, name);
      rathorVerify.buildRtReceiptBundle(baseEntries, d, { privateKeyPath: privPath });
      const clean = rathorVerify.verifyTarget(d, { publicKeyPath: pubPath, requireSignature: true });
      assert.strictEqual(clean.ok, true, 'fresh bundle must verify');
      return d;
    }

    const mutations = [
      ['mut_verdict_flip', (d) => {
        const p = path.join(d, 'receipts.jsonl');
        fs.writeFileSync(p, fs.readFileSync(p, 'utf8').replace('"ALLOW"', '"DENY"'));
      }],
      ['mut_swap_prev_and_hash', (d) => {
        const p = path.join(d, 'receipts.jsonl');
        const lines = fs.readFileSync(p, 'utf8').trim().split('\n').map((l) => JSON.parse(l));
        const t = lines[1].hash; lines[1].hash = lines[1].prev_hash; lines[1].prev_hash = t;
        fs.writeFileSync(p, lines.map((l) => JSON.stringify(l)).join('\n') + '\n');
      }],
      ['mut_reorder_entries', (d) => {
        const p = path.join(d, 'receipts.jsonl');
        const lines = fs.readFileSync(p, 'utf8').trim().split('\n');
        fs.writeFileSync(p, [lines[0], lines[2], lines[1]].join('\n') + '\n');
      }],
      ['mut_seq_gap', (d) => {
        const p = path.join(d, 'receipts.jsonl');
        const lines = fs.readFileSync(p, 'utf8').trim().split('\n').map((l) => JSON.parse(l));
        lines[2].seq = 4;
        fs.writeFileSync(p, lines.map((l) => JSON.stringify(l)).join('\n') + '\n');
      }],
      ['mut_forged_signature', (d) => {
        const p = path.join(d, 'signature.json');
        const sig = JSON.parse(fs.readFileSync(p, 'utf8'));
        const buf = Buffer.from(sig.signature_base64, 'base64');
        buf[0] ^= 0xff;
        sig.signature_base64 = buf.toString('base64');
        fs.writeFileSync(p, JSON.stringify(sig));
      }],
      ['mut_truncated_signature', (d) => {
        const p = path.join(d, 'signature.json');
        const sig = JSON.parse(fs.readFileSync(p, 'utf8'));
        sig.signature_base64 = sig.signature_base64.slice(0, 12);
        fs.writeFileSync(p, JSON.stringify(sig));
      }],
      ['mut_stripped_signature', (d) => {
        fs.unlinkSync(path.join(d, 'signature.json'));
      }],
      ['mut_manifest_head_hash', (d) => {
        const p = path.join(d, 'manifest.json');
        const m = JSON.parse(fs.readFileSync(p, 'utf8'));
        m.head_hash = 'f'.repeat(64);
        fs.writeFileSync(p, JSON.stringify(m));
      }],
      ['mut_manifest_event_count', (d) => {
        const p = path.join(d, 'manifest.json');
        const m = JSON.parse(fs.readFileSync(p, 'utf8'));
        m.event_count = 99;
        fs.writeFileSync(p, JSON.stringify(m));
      }],
      ['mut_corrupt_json_line', (d) => {
        const p = path.join(d, 'receipts.jsonl');
        fs.appendFileSync(p, '{corrupt json\n');
      }],
    ];

    for (const [name, mutate] of mutations) {
      const d = makeFresh(name);
      mutate(d);
      const res = rathorVerify.verifyTarget(d, { publicKeyPath: pubPath, requireSignature: true });
      assert.strictEqual(res.ok, false, 'verifier MUST reject mutation: ' + name);
    }
    return { mutations: mutations.length, rejected: mutations.length };
  } finally {
    fs.rmSync(tmp, { recursive: true, force: true });
  }
}

function fuzzMcpStdioFraming() {
  const corpus = JSON.parse(fs.readFileSync(path.join(CORPUS_DIR, 'mcp-frames-corpus.json'), 'utf8'));
  const input = new PassThrough();
  const output = new PassThrough();
  const outChunks = [];
  output.on('data', (c) => outChunks.push(c));

  mcp.startStdioServer(input, output);
  for (const item of corpus) {
    if (Array.isArray(item.chunks)) {
      for (const ch of item.chunks) input.write(ch);
    } else {
      input.write(item.raw);
    }
  }
  // Oversized >1 MiB frame followed by valid recovery ping
  input.write('{"jsonrpc":"2.0","id":99,"method":"ping","pad":"' + 'x'.repeat(1024 * 1024 + 64) + '"}\n');
  input.write('{"jsonrpc":"2.0","id":100,"method":"ping"}\n');
  input.end();

  const lines = Buffer.concat(outChunks).toString('utf8').split('\n').filter(Boolean);
  const parsed = lines.map((l) => JSON.parse(l));
  const recovery = parsed.find((m) => m.id === 100);
  assert.ok(recovery && recovery.result && !recovery.error, 'MCP framing must recover cleanly after fuzz + oversized frame');
  return { cases: corpus.length + 1, responses: parsed.length, recovered: true };
}


function fuzzKeyringLifecycle() {
  const prov = require('../provenance/lib');
  const corpus = JSON.parse(fs.readFileSync(path.join(CORPUS_DIR, 'keyring-corpus.json'), 'utf8'));
  const asOf = corpus.as_of_utc;
  const tmp = fs.mkdtempSync(path.join(os.tmpdir(), 'rathor-fuzz-keyring-'));
  try {
    const k1 = prov.generateEd25519Keypair({ key_id: 'fuzz-k1', status: 'rotated' });
    const k2 = prov.generateEd25519Keypair({ key_id: 'fuzz-k2', status: 'active', rotated_from: 'fuzz-k1' });
    const k3 = prov.generateEd25519Keypair({ key_id: 'fuzz-k3', status: 'active' });
    const privPath = path.join(tmp, 'k2.private.pem');
    fs.writeFileSync(privPath, k2.private_key_pem);
    const bundle = path.join(tmp, 'bundle');
    rathorVerify.buildRtReceiptBundle(
      [{ source: 'council', receipt_id: 'kr-1', verdict: 'ADMIT', policy_version: 'p1', actor: 'a', action: 'vote', reason_codes: [], engine_record: { n: 1 } }],
      bundle,
      { privateKeyPath: privPath, signatureMeta: { key_id: 'fuzz-k2', rotated_from: 'fuzz-k1' } }
    );
    const sigPath = path.join(bundle, 'signature.json');
    const cleanSig = fs.readFileSync(sigPath, 'utf8');

    const baseKeyring = () => JSON.parse(JSON.stringify(prov.buildKeyring([k1.keyring_entry, k2.keyring_entry])));
    const mutators = {
      null_entry: (k) => { k.keys.push(null); },
      string_entry: (k) => { k.keys.push('fuzz-k9'); },
      missing_key_id: (k) => { delete k.keys[0].key_id; },
      duplicate_key_id: (k) => { const c = JSON.parse(JSON.stringify(k.keys[1])); c.status = 'revoked'; k.keys.unshift(c); },
      unknown_status: (k) => { k.keys[1].status = 'trusted-forever'; },
      invalid_expiry: (k) => { k.keys[1].expires_at_utc = 'not-a-date'; },
      expired: (k) => { k.keys[1].expires_at_utc = '2026-11-30T23:59:59Z'; },
      not_before: (k) => { k.keys[1].not_before_utc = '2027-01-01T00:00:00Z'; },
      revoked_status: (k) => { k.keys[1].status = 'revoked'; },
      revoked_at: (k) => { k.keys[1].revoked_at_utc = '2026-11-01T00:00:00Z'; },
      missing_predecessor: (k) => { k.keys = k.keys.filter((e) => e.key_id !== 'fuzz-k1'); },
      self_rotation: (k) => { k.keys[1].rotated_from = 'fuzz-k2'; },
      cycle: (k) => { k.keys[0].rotated_from = 'fuzz-k2'; },
      rotated_from_number: (k) => { k.keys[1].rotated_from = 42; },
      sig_rotated_mismatch: () => {
        const sig = JSON.parse(cleanSig);
        sig.rotated_from = 'fuzz-k3';
        fs.writeFileSync(sigPath, JSON.stringify(sig));
      },
      unknown_key_id: (k) => { k.keys[1].key_id = 'fuzz-k2-renamed'; },
      fingerprint_mismatch: (k) => { k.keys[1].public_key_pem = k3.public_key_pem; k.keys[1].public_key_sha256 = k3.public_key_sha256; },
    };

    function verifyWith(keyringPath) {
      return rathorVerify.verifyTarget(bundle, { keyringPath, asOfUtc: asOf, requireSignature: true });
    }

    // Differential control: the clean keyring must verify, otherwise every rejection is meaningless.
    const cleanPath = path.join(tmp, 'clean-keyring.json');
    fs.writeFileSync(cleanPath, JSON.stringify(baseKeyring(), null, 2));
    const control = verifyWith(cleanPath);
    assert.strictEqual(control.ok, true, 'clean RT-KEYRING-v1 control must verify: ' + JSON.stringify(control.errors));

    let rejected = 0;
    let panics = 0;
    const categories = {};
    corpus.cases.forEach((c, i) => {
      fs.writeFileSync(sigPath, cleanSig);
      const kp = path.join(tmp, 'case-' + i + '.json');
      if (typeof c.raw === 'string') {
        fs.writeFileSync(kp, c.raw, 'utf8');
      } else {
        const k = c.keyring ? c.keyring : baseKeyring();
        if (c.mutate) {
          assert.ok(mutators[c.mutate], 'unknown mutator ' + c.mutate);
          mutators[c.mutate](k);
          if (c.mutate === 'sig_rotated_mismatch' && k.keys[0]) {
            // ensure the signature-declared predecessor exists so only the mismatch is under test
            if (!k.keys.some((e) => e && e.key_id === 'fuzz-k3')) k.keys.push(JSON.parse(JSON.stringify(k3.keyring_entry)));
          }
        }
        fs.writeFileSync(kp, JSON.stringify(k, null, 2));
      }
      let res;
      try {
        res = verifyWith(kp);
      } catch (e) {
        panics += 1;
        res = { ok: true, errors: ['uncaught exception: ' + e.message] };
      }
      assert.strictEqual(res.ok, false, 'verifier MUST reject keyring fuzz case: ' + c.name);
      rejected += 1;
      categories[c.category] = (categories[c.category] || 0) + 1;
    });
    fs.writeFileSync(sigPath, cleanSig);
    assert.strictEqual(panics, 0, 'keyring fuzz must produce zero panics');
    return { cases: corpus.cases.length, rejected, panics, categories, control_ok: true };
  } finally {
    fs.rmSync(tmp, { recursive: true, force: true });
  }
}


// Wave F (F5): RT-PROVENANCE-MANIFEST-v1 differential fuzz corpus.
// Drives tools/provenance/lib.js verifyReleaseManifest against malformed, expired,
// revoked, broken-chain, and tampered-checksum manifests/signatures/keyrings.
function fuzzProvenanceManifest() {
  const prov = require('../provenance/lib');
  const { canonical, sha256 } = rathorVerify;
  const corpus = JSON.parse(fs.readFileSync(path.join(CORPUS_DIR, 'provenance-manifest-corpus.json'), 'utf8'));
  const asOf = corpus.as_of_utc;
  const tmp = fs.mkdtempSync(path.join(os.tmpdir(), 'rathor-fuzz-prov-'));
  try {
    const release = path.join(tmp, 'release');
    fs.mkdirSync(release);
    fs.writeFileSync(path.join(release, 'a.txt'), 'provenance-fuzz-a\n');
    fs.writeFileSync(path.join(release, 'b.txt'), 'provenance-fuzz-b\n');
    fs.writeFileSync(path.join(tmp, 'outside.txt'), 'provenance-fuzz-a\n');
    const k1 = prov.generateEd25519Keypair({ key_id: 'pf-k1', status: 'rotated' });
    const k2 = prov.generateEd25519Keypair({ key_id: 'pf-k2', status: 'active', rotated_from: 'pf-k1' });
    const k3 = prov.generateEd25519Keypair({ key_id: 'pf-k3', status: 'active' });
    const baseManifest = prov.buildReleaseManifest(release, { name: 'fuzz-release', version: '0.0.0-fuzz', created_utc: '2026-12-26T00:00:00Z' });
    const baseSig = prov.signReleaseManifest(baseManifest, k2.private_key_pem, { key_id: 'pf-k2', rotated_from: 'pf-k1' });
    const clone = (x) => JSON.parse(JSON.stringify(x));
    const baseKeyring = () => clone(prov.buildKeyring([k1.keyring_entry, k2.keyring_entry]));
    const resign = (m, key, meta) => {
      const w = {};
      for (const k of Object.keys(m)) if (k !== 'root_sha256') w[k] = m[k];
      m.root_sha256 = sha256(canonical(w));
      return prov.signReleaseManifest(m, (key || k2).private_key_pem, meta || { key_id: 'pf-k2', rotated_from: 'pf-k1' });
    };

    const control = prov.verifyReleaseManifest(baseManifest, baseSig, { baseDir: release, keyring: baseKeyring(), asOfUtc: asOf, requireSignature: true });
    assert.strictEqual(control.ok, true, 'clean RT-PROVENANCE-MANIFEST-v1 control must verify: ' + JSON.stringify(control.errors));

    let rejected = 0;
    let panics = 0;
    const categories = {};
    for (const c of corpus.cases) {
      // Wave I (I2): build-time buildReleaseManifest symlink-escape fuzz cases
      if (c.category === 'build_path_escape') {
        const bdir = fs.mkdtempSync(path.join(tmp, 'build-esc-'));
        fs.writeFileSync(path.join(bdir, 'ok.txt'), 'ok\n');
        if (c.mutate === 'build_symlink_file_escape') {
          fs.symlinkSync(path.join(tmp, 'outside.txt'), path.join(bdir, 'escape.txt'));
        } else if (c.mutate === 'build_symlink_dir_escape') {
          fs.symlinkSync(tmp, path.join(bdir, 'extdir'));
        } else if (c.mutate === 'build_nested_symlink_dir_escape') {
          fs.mkdirSync(path.join(bdir, 'sub'), { recursive: true });
          fs.symlinkSync(tmp, path.join(bdir, 'sub', 'extdir'));
        } else if (c.mutate === 'build_dangling_symlink') {
          fs.symlinkSync(path.join(tmp, 'missing-target.txt'), path.join(bdir, 'broken'));
        } else {
          throw new Error('unknown build_path_escape mutator ' + c.mutate);
        }
        let threw = false;
        let msg = '';
        try {
          prov.buildReleaseManifest(bdir, { name: 'fuzz-build', version: '0.0.0-fuzz' });
        } catch (e) {
          threw = true;
          msg = e && e.message ? e.message : String(e);
        }
        assert.strictEqual(threw, true, 'buildReleaseManifest MUST reject fuzz case: ' + c.name);
        assert.ok(/symlink escaping targetDir|dangling symlink/.test(msg), 'unexpected build error for ' + c.name + ': ' + msg);
        rejected += 1;
        categories[c.category] = (categories[c.category] || 0) + 1;
        continue;
      }
      let manifest = clone(baseManifest);
      let sig = clone(baseSig);
      let keyring = baseKeyring();
      let baseDir = release;
      let asOfUtc = asOf;
      const diskA = path.join(release, 'a.txt');
      fs.writeFileSync(diskA, 'provenance-fuzz-a\n');
      switch (c.mutate) {
        case 'manifest_null': manifest = null; break;
        case 'manifest_array': manifest = []; break;
        case 'manifest_wrong_schema': manifest.schema = 'RT-PROVENANCE-MANIFEST-v0'; break;
        case 'files_not_array': manifest.files = {}; break;
        case 'null_file_entry': manifest.files.push(null); manifest.file_count = manifest.files.length; sig = resign(manifest); break;
        case 'string_file_entry': manifest.files.push('a.txt'); manifest.file_count = manifest.files.length; sig = resign(manifest); break;
        case 'non_hex_sha': manifest.files[0].sha256 = 'zz'; sig = resign(manifest); break;
        case 'duplicate_path': manifest.files.push(clone(manifest.files[0])); manifest.file_count = manifest.files.length; sig = resign(manifest); break;
        case 'path_traversal': manifest.files[0].path = '../outside.txt'; sig = resign(manifest); break;
        case 'absolute_path': manifest.files[0].path = diskA; sig = resign(manifest); break;
        case 'symlink_file_escape': {
          const linkFile = path.join(release, 'escape-file.txt');
          try { fs.unlinkSync(linkFile); } catch (e) {}
          fs.symlinkSync(path.join(tmp, 'outside.txt'), linkFile);
          manifest.files[0].path = 'escape-file.txt';
          sig = resign(manifest);
          break;
        }
        case 'symlink_dir_escape': {
          const linkDir = path.join(release, 'linkdir');
          try { fs.unlinkSync(linkDir); } catch (e) {}
          fs.symlinkSync(tmp, linkDir);
          manifest.files[0].path = 'linkdir/outside.txt';
          sig = resign(manifest);
          break;
        }
        case 'nested_symlink_dir_escape': {
          const subDir = path.join(release, 'sub');
          fs.mkdirSync(subDir, { recursive: true });
          const nestedLink = path.join(subDir, 'linkdir');
          try { fs.unlinkSync(nestedLink); } catch (e) {}
          fs.symlinkSync(tmp, nestedLink);
          manifest.files[0].path = 'sub/linkdir/outside.txt';
          sig = resign(manifest);
          break;
        }
        case 'url_encoded_dotdot': manifest.files[0].path = '%2e%2e/outside.txt'; sig = resign(manifest); break;
        case 'url_encoded_dotdot_slash': manifest.files[0].path = '%2e%2e%2foutside.txt'; sig = resign(manifest); break;
        case 'double_url_encoded_dotdot': manifest.files[0].path = '%252e%252e/outside.txt'; sig = resign(manifest); break;
        case 'url_encoded_backslash_traversal': manifest.files[0].path = '..%5coutside.txt'; sig = resign(manifest); break;
        case 'sig_wrong_schema': sig.schema = 'RT-PROVENANCE-SIGNATURE-v0'; break;
        case 'sig_missing_base64': delete sig.signature_base64; break;
        case 'sig_truncated': sig.signature_base64 = sig.signature_base64.slice(0, 12); break;
        case 'sig_stripped': sig = null; break;
        case 'keyring_bad_schema': keyring = { schema: 'RT-KEYRING-v0', keys: [] }; break;
        case 'keyring_null_entry': keyring.keys.push(null); break;
        case 'invalid_expiry': keyring.keys[1].expires_at_utc = 'not-a-date'; break;
        case 'bad_as_of': asOfUtc = 'nope'; break;
        case 'tamper_manifest_checksum': manifest.files[0].sha256 = '0'.repeat(64); break;
        case 'tamper_disk': fs.writeFileSync(diskA, 'tampered\n'); break;
        case 'tamper_root': manifest.root_sha256 = 'f'.repeat(64); break;
        case 'tamper_file_count': manifest.file_count = 99; break;
        case 'sig_forged': { const b = Buffer.from(sig.signature_base64, 'base64'); b[0] ^= 0xff; sig.signature_base64 = b.toString('base64'); break; }
        case 'sig_wrong_signer': sig = prov.signReleaseManifest(baseManifest, k3.private_key_pem, { key_id: 'pf-k2', rotated_from: 'pf-k1' }); break;
        case 'expired': keyring.keys[1].expires_at_utc = '2026-11-30T23:59:59Z'; break;
        case 'sig_expired': sig = prov.signReleaseManifest(baseManifest, k2.private_key_pem, { key_id: 'pf-k2', rotated_from: 'pf-k1', expires_at_utc: '2026-11-01T00:00:00Z' }); keyring = null; break;
        case 'not_before': keyring.keys[1].not_before_utc = '2027-01-01T00:00:00Z'; break;
        case 'revoked_status': keyring.keys[1].status = 'revoked'; break;
        case 'revoked_at': keyring.keys[1].revoked_at_utc = '2026-11-01T00:00:00Z'; break;
        case 'missing_predecessor': keyring.keys = keyring.keys.filter((e) => e.key_id !== 'pf-k1'); break;
        case 'self_rotation': keyring.keys[1].rotated_from = 'pf-k2'; break;
        case 'cycle': keyring.keys[0].rotated_from = 'pf-k2'; break;
        case 'sig_rotated_mismatch': sig.rotated_from = 'pf-k3'; keyring.keys.push(clone(k3.keyring_entry)); break;
        case 'unknown_key_id': keyring.keys[1].key_id = 'pf-k2-renamed'; break;
        case 'fingerprint_mismatch': keyring.keys[1].public_key_pem = k3.public_key_pem; keyring.keys[1].public_key_sha256 = k3.public_key_sha256; break;
        default: throw new Error('unknown provenance mutator ' + c.mutate);
      }
      const opts = { baseDir, asOfUtc, requireSignature: true };
      if (keyring) opts.keyring = keyring;
      let res;
      try {
        res = prov.verifyReleaseManifest(manifest, sig, opts);
      } catch (e) {
        panics += 1;
        res = { ok: true, errors: ['uncaught exception: ' + e.message] };
      }
      assert.ok(res && res.ok === false, 'provenance verifier MUST reject fuzz case: ' + c.name + ' -> ' + JSON.stringify(res));
      rejected += 1;
      categories[c.category] = (categories[c.category] || 0) + 1;
    }
    fs.writeFileSync(path.join(release, 'a.txt'), 'provenance-fuzz-a\n');
    assert.strictEqual(panics, 0, 'provenance manifest fuzz must produce zero panics');
    return { cases: corpus.cases.length, rejected, panics, categories, control_ok: true };
  } finally {
    fs.rmSync(tmp, { recursive: true, force: true });
  }
}

function main() {
  console.log('=== fuzz-regression-1 (C4) ===');
  const p = fuzzPolicyParsing();
  console.log('  PASS  policy JSON fuzz corpus (' + p.rejected + '/' + p.cases + ' malformed rejected, 0 panics)');
  const r = fuzzReceiptVerifierMutations();
  console.log('  PASS  RT-RECEIPT-v1 verifier mutations (' + r.rejected + '/' + r.mutations + ' rejected)');
  const m = fuzzMcpStdioFraming();
  console.log('  PASS  MCP stdio framing corpus (' + m.cases + ' frames, ' + m.responses + ' JSON-RPC replies, recovered)');
  const kr = fuzzKeyringLifecycle();
  console.log('  PASS  RT-KEYRING-v1 differential fuzz corpus (' + kr.rejected + '/' + kr.cases + ' invalid keyrings/chains rejected, ' + kr.panics + ' panics, clean control verified)');
  const pm = fuzzProvenanceManifest();
  console.log('  PASS  RT-PROVENANCE-MANIFEST-v1 differential fuzz corpus (' + pm.rejected + '/' + pm.cases + ' invalid manifests/signatures/keyrings rejected, ' + pm.panics + ' panics, clean control verified)');
  console.log('\n5 suites passed, 0 failed');
}

if (require.main === module) main();

module.exports = { main, fuzzPolicyParsing, fuzzReceiptVerifierMutations, fuzzMcpStdioFraming, fuzzKeyringLifecycle, fuzzProvenanceManifest };
