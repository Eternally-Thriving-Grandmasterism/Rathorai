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

/**
 * Wave H (H2): Deterministically walk targetDir while failing closed on any symlink
 * that is dangling or resolves outside realRoot (preventing build-time escapes).
 */
function walkDeterministic(baseDir, relPrefix, realRoot) {
  const out = [];
  const entries = fs.readdirSync(baseDir, { withFileTypes: true }).sort((a, b) => a.name.localeCompare(b.name));
  for (const ent of entries) {
    if (ent.name === '.git' || ent.name === 'node_modules') continue;
    const abs = path.join(baseDir, ent.name);
    const rel = relPrefix ? relPrefix + '/' + ent.name : ent.name;
    if (ent.isSymbolicLink()) {
      let realTarget;
      try {
        realTarget = fs.realpathSync(abs);
      } catch (e) {
        throw new Error('release directory contains dangling symlink: ' + rel);
      }
      if (realTarget !== realRoot && !realTarget.startsWith(realRoot + path.sep)) {
        throw new Error('release directory contains symlink escaping targetDir: ' + rel);
      }
      // Internal symlinks are skipped so manifests only record canonical real files once.
      continue;
    }
    if (ent.isDirectory()) {
      out.push(...walkDeterministic(abs, rel, realRoot));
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
  const realRoot = fs.realpathSync(absDir);
  const files = walkDeterministic(absDir, '', realRoot);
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


/**
 * Wave F (F5): structural validation of manifest file entries. Returns error strings.
 * Rejects non-object entries, non-string/empty paths, absolute paths, parent-directory
 * traversal segments (which could escape baseDir), malformed sha256 values, and duplicate paths.
 */
/**
 * Wave G (G5): Iteratively URL-decode a path (up to 3 passes) to detect single- or
 * double-encoded traversal segments (%2e%2e, %2f, %5c, %00) without throwing on malformed %.
 */
function decodePathVariants(raw) {
  const variants = [raw];
  let cur = raw;
  for (let pass = 0; pass < 3; pass++) {
    let next;
    try {
      next = decodeURIComponent(cur);
    } catch (e) {
      next = cur
        .replace(/%2e/gi, '.')
        .replace(/%2f/gi, '/')
        .replace(/%5c/gi, '\\')
        .replace(/%00/gi, '\0')
        .replace(/%25/gi, '%');
    }
    if (next === cur) break;
    variants.push(next);
    cur = next;
  }
  return variants;
}

function validateManifestFiles(files) {
  const errors = [];
  const seen = new Set();
  files.forEach((f, idx) => {
    if (!f || typeof f !== 'object' || Array.isArray(f)) {
      errors.push('manifest files[' + idx + '] must be an object');
      return;
    }
    if (typeof f.path !== 'string' || f.path.length === 0) {
      errors.push('manifest files[' + idx + '] path must be a non-empty string');
    } else {
      const variants = decodePathVariants(f.path);
      let isAbs = false;
      let escapes = false;
      let hasControl = false;
      for (const v of variants) {
        if (/[\x00-\x1f]/.test(v)) hasControl = true;
        const vn = v.replace(/\\/g, '/');
        if (path.isAbsolute(v) || /^[A-Za-z]:\//.test(vn) || vn.startsWith('/')) isAbs = true;
        if (vn.split('/').some((seg) => seg === '..')) escapes = true;
      }
      if (hasControl) {
        errors.push('manifest file path contains control or NUL byte: ' + f.path);
      }
      if (isAbs) {
        errors.push('manifest file path must be relative: ' + f.path);
      }
      if (escapes) {
        errors.push('manifest file path escapes base directory: ' + f.path);
      }
      const norm = path.posix.normalize(f.path.replace(/\\/g, '/'));
      if (seen.has(norm)) errors.push('duplicate manifest file path: ' + f.path);
      seen.add(norm);
    }
    if (typeof f.sha256 !== 'string' || !/^[0-9a-f]{64}$/.test(f.sha256)) {
      errors.push('manifest files[' + idx + '] sha256 must be 64 lowercase hex characters');
    }
  });
  return errors;
}

function verifyReleaseManifestInner(manifest, sigDoc, options) {
  const opts = options || {};
  const errors = [];

  if (!manifest || typeof manifest !== 'object' || Array.isArray(manifest) || manifest.schema !== PROVENANCE_MANIFEST_SCHEMA || !Array.isArray(manifest.files)) {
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
  const fileErrors = validateManifestFiles(manifest.files);
  errors.push(...fileErrors);

  if (opts.baseDir && fileErrors.length === 0) {
    const absBase = path.resolve(opts.baseDir);
    let realBase = absBase;
    try { realBase = fs.realpathSync(absBase); } catch (e) { realBase = absBase; }
    for (const f of manifest.files) {
      // Wave G (G5): check every intermediate directory component for symlinks escaping baseDir.
      const parts = f.path.replace(/\\/g, '/').split('/').filter(Boolean);
      let curPath = absBase;
      let escapedComponent = false;
      for (let pi = 0; pi < parts.length - 1; pi++) {
        curPath = path.join(curPath, parts[pi]);
        try {
          const lst = fs.lstatSync(curPath);
          if (lst.isSymbolicLink()) {
            const realComp = fs.realpathSync(curPath);
            if (realComp !== realBase && !realComp.startsWith(realBase + path.sep)) {
              errors.push('manifest directory component symlink resolves outside base directory: ' + f.path);
              escapedComponent = true;
              break;
            }
          }
        } catch (e) {
          // Non-existent intermediate component will be caught by missing file check below.
          break;
        }
      }
      if (escapedComponent) continue;

      const full = path.join(absBase, f.path);
      if (!fs.existsSync(full)) {
        errors.push('missing file: ' + f.path);
        continue;
      }
      // Refuse symlinks that resolve outside baseDir.
      try {
        const real = fs.realpathSync(full);
        if (real !== realBase && !real.startsWith(realBase + path.sep)) {
          errors.push('manifest file resolves outside base directory: ' + f.path);
          continue;
        }
      } catch (e) {
        errors.push('unreadable file: ' + f.path);
        continue;
      }
      const actual = sha256File(full);
      if (actual !== f.sha256) {
        errors.push('checksum mismatch for ' + f.path + ' (expected ' + f.sha256 + ', got ' + actual + ')');
      }
    }
  }

  if (sigDoc) {
    if (typeof sigDoc !== 'object' || Array.isArray(sigDoc) || sigDoc.schema !== PROVENANCE_SIGNATURE_SCHEMA || sigDoc.algorithm !== 'Ed25519') {
      errors.push('invalid provenance signature schema');
    } else if (typeof sigDoc.signature_base64 !== 'string' || sigDoc.signature_base64.length === 0) {
      errors.push('provenance signature_base64 missing or not a string');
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

/**
 * Fail-closed wrapper: malformed keyrings, invalid lifecycle dates, or unreadable
 * key material return ok:false with an error instead of throwing (zero panics).
 */
function verifyReleaseManifest(manifest, sigDoc, options) {
  try {
    return verifyReleaseManifestInner(manifest, sigDoc, options);
  } catch (e) {
    return {
      ok: false,
      root_sha256: manifest && typeof manifest === 'object' ? manifest.root_sha256 : undefined,
      file_count: manifest && Array.isArray(manifest.files) ? manifest.files.length : 0,
      errors: ['provenance verification error: ' + (e && e.message ? e.message : String(e))],
    };
  }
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
