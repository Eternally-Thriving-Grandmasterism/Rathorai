'use strict';

// RATHOR.AI™ Offline Signed Provenance & Key Lifecycle Library
// Zero external dependencies (Node built-in crypto/fs/path only).
// © 2026 Autonomicity Games Inc. | Author: Sherif (AlphaProMega) Botros

const crypto = require('crypto');
const fs = require('fs');
const path = require('path');
const { canonical, sha256, RT_KEYRING_SCHEMA, verifyKeyLifecycle } = require('../rathor-cli/verify');

const PROVENANCE_MANIFEST_SCHEMA = 'RT-PROVENANCE-MANIFEST-v1';
const PROVENANCE_SIGNATURE_SCHEMA = 'RT-PROVENANCE-SIGNATURE-v1';

function sha256File(filePath) {
  return crypto.createHash('sha256').update(fs.readFileSync(filePath)).digest('hex');
}

function generateEd25519Keypair(options) {
  const opts = options || {};
  const keyId = opts.key_id || ('rathor-key-' + crypto.randomBytes(4).toString('hex'));
  const { publicKey, privateKey } = crypto.generateKeyPairSync('ed25519');
  const publicPem = publicKey.export({ type: 'spki', format: 'pem' }).toString('utf8');
  const privatePem = privateKey.export({ type: 'pkcs8', format: 'pem' }).toString('utf8');
  const fingerprint = sha256(publicPem);
  const entry = {
    key_id: keyId,
    algorithm: 'Ed25519',
    status: opts.status || 'active',
    public_key_sha256: fingerprint,
    public_key_pem: publicPem,
    not_before_utc: opts.not_before_utc || '2026-01-01T00:00:00Z',
    expires_at_utc: opts.expires_at_utc || '2028-01-01T00:00:00Z',
  };
  if (opts.rotated_from) entry.rotated_from = opts.rotated_from;
  return { key_id: keyId, public_key_pem: publicPem, private_key_pem: privatePem, public_key_sha256: fingerprint, keyring_entry: entry };
}

function buildKeyring(entries) {
  return {
    schema: RT_KEYRING_SCHEMA,
    keys: entries,
  };
}

function walkDeterministic(baseDir, relPrefix) {
  const out = [];
  const entries = fs.readdirSync(baseDir, { withFileTypes: true }).sort((a, b) => a.name.localeCompare(b.name));
  for (const ent of entries) {
    if (ent.name === '.git' || ent.name === 'node_modules') continue;
    const abs = path.join(baseDir, ent.name);
    const rel = relPrefix ? relPrefix + '/' + ent.name : ent.name;
    if (ent.isDirectory()) {
      out.push(...walkDeterministic(abs, rel));
    } else if (ent.isFile()) {
      const stat = fs.statSync(abs);
      out.push({ path: rel, bytes: stat.size, sha256: sha256File(abs) });
    }
  }
  return out;
}

function buildReleaseManifest(targetDir, options) {
  const opts = options || {};
  const absDir = path.resolve(targetDir);
  if (!fs.existsSync(absDir) || !fs.statSync(absDir).isDirectory()) {
    throw new Error('target directory not found: ' + targetDir);
  }
  const files = walkDeterministic(absDir, '');
  const body = {
    schema: PROVENANCE_MANIFEST_SCHEMA,
    name: opts.name || path.basename(absDir),
    version: opts.version || '0.0.0-draft',
    created_utc: opts.created_utc || '2026-12-26T00:00:00Z',
    file_count: files.length,
    files,
  };
  body.root_sha256 = sha256(canonical(body));
  return body;
}

function signReleaseManifest(manifest, privateKeyPem, meta) {
  const m = meta || {};
  const privateKey = crypto.createPrivateKey(privateKeyPem);
  const publicKey = crypto.createPublicKey(privateKey);
  const pubPem = publicKey.export({ type: 'spki', format: 'pem' }).toString('utf8');
  const payload = Buffer.from(canonical(manifest), 'utf8');
  const sig = crypto.sign(null, payload, privateKey).toString('base64');
  const sigDoc = {
    schema: PROVENANCE_SIGNATURE_SCHEMA,
    algorithm: 'Ed25519',
    manifest_root_sha256: manifest.root_sha256,
    public_key_sha256: sha256(pubPem),
    public_key_pem: pubPem,
    signature_base64: sig,
  };
  if (m.key_id) sigDoc.key_id = m.key_id;
  if (m.rotated_from) sigDoc.rotated_from = m.rotated_from;
  if (m.not_before_utc) sigDoc.not_before_utc = m.not_before_utc;
  if (m.expires_at_utc) sigDoc.expires_at_utc = m.expires_at_utc;
  if (m.signed_at_utc) sigDoc.signed_at_utc = m.signed_at_utc;
  return sigDoc;
}

function verifyReleaseManifest(manifest, sigDoc, options) {
  const opts = options || {};
  const errors = [];

  if (!manifest || manifest.schema !== PROVENANCE_MANIFEST_SCHEMA || !Array.isArray(manifest.files)) {
    return { ok: false, errors: ['invalid manifest schema'] };
  }
  const withoutRoot = {};
  for (const k of Object.keys(manifest)) {
    if (k !== 'root_sha256') withoutRoot[k] = manifest[k];
  }
  const computedRoot = sha256(canonical(withoutRoot));
  if (computedRoot !== manifest.root_sha256) {
    errors.push('manifest root_sha256 mismatch (expected ' + computedRoot + ', got ' + manifest.root_sha256 + ')');
  }
  if (manifest.file_count !== manifest.files.length) {
    errors.push('manifest file_count mismatch');
  }

  if (opts.baseDir) {
    const absBase = path.resolve(opts.baseDir);
    for (const f of manifest.files) {
      const full = path.join(absBase, f.path);
      if (!fs.existsSync(full)) {
        errors.push('missing file: ' + f.path);
        continue;
      }
      const actual = sha256File(full);
      if (actual !== f.sha256) {
        errors.push('checksum mismatch for ' + f.path + ' (expected ' + f.sha256 + ', got ' + actual + ')');
      }
    }
  }

  if (sigDoc) {
    if (sigDoc.schema !== PROVENANCE_SIGNATURE_SCHEMA || sigDoc.algorithm !== 'Ed25519') {
      errors.push('invalid provenance signature schema');
    } else {
      if (sigDoc.manifest_root_sha256 !== manifest.root_sha256) {
        errors.push('signature manifest_root_sha256 does not match manifest');
      }
      const lifecycle = verifyKeyLifecycle(sigDoc, opts);
      if (!lifecycle.ok) {
        errors.push(lifecycle.error);
      } else {
        let pubPem = lifecycle.public_key_pem || sigDoc.public_key_pem;
        if (opts.publicKeyPem) {
          pubPem = opts.publicKeyPem;
        } else if (opts.publicKeyPath) {
          pubPem = fs.readFileSync(opts.publicKeyPath, 'utf8');
        }
        if (pubPem && sigDoc.public_key_sha256 && sha256(pubPem) !== sigDoc.public_key_sha256) {
          errors.push('public key fingerprint mismatch');
        }
        if (!pubPem) {
          errors.push('no public key available for verification');
        } else {
          try {
            const pubKey = crypto.createPublicKey(pubPem);
            const ok = crypto.verify(
              null,
              Buffer.from(canonical(manifest), 'utf8'),
              pubKey,
              Buffer.from(sigDoc.signature_base64, 'base64')
            );
            if (!ok) errors.push('Ed25519 signature verification failed');
          } catch (e) {
            errors.push('Ed25519 verify error: ' + e.message);
          }
        }
      }
    }
  } else if (opts.requireSignature) {
    errors.push('signature required but missing');
  }

  return {
    ok: errors.length === 0,
    root_sha256: manifest.root_sha256,
    file_count: manifest.files.length,
    errors,
  };
}

module.exports = {
  PROVENANCE_MANIFEST_SCHEMA,
  PROVENANCE_SIGNATURE_SCHEMA,
  generateEd25519Keypair,
  buildKeyring,
  buildReleaseManifest,
  signReleaseManifest,
  verifyReleaseManifest,
};
