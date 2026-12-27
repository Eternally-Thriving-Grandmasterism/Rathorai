'use strict';

// RATHOR.AI™ Unified Receipt Verifier (RT-RECEIPT-v1, foundry-adapter, RT-EVIDENCE-v1)
// Zero external dependencies (Node built-in crypto/fs/path only).
// © 2026 Autonomicity Games Inc. | Author: Sherif (AlphaProMega) Botros

const crypto = require('crypto');
const fs = require('fs');
const path = require('path');
const adapterLib = require('../foundry-adapter/lib');

const RT_RECEIPT_SCHEMA = 'RT-RECEIPT-v1';
const RT_EVIDENCE_SCHEMA = 'RT-EVIDENCE-v1';
const GENESIS_HASH = '0'.repeat(64);
const HEX64 = /^[0-9a-f]{64}$/;
const VALID_SOURCES = new Set([
  'foundry-adapter',
  'mercy-security',
  'mercy-demo-harness',
  'lattice-conductor-v14',
  'council',
  'rathor-dogfood',
]);
const VALID_VERDICTS = new Set([
  'ALLOW', 'REVIEW', 'DENY',
  'ADMIT', 'BLOCK', 'OVERRIDE',
  'PASS', 'FAIL', 'RECORD', 'INFO',
]);

function canonical(value) {
  if (value === null || typeof value !== 'object') return JSON.stringify(value);
  if (Array.isArray(value)) return '[' + value.map(canonical).join(',') + ']';
  const keys = Object.keys(value).sort();
  return '{' + keys.map((k) => JSON.stringify(k) + ':' + canonical(value[k])).join(',') + '}';
}

function sha256(text) {
  return crypto.createHash('sha256').update(text, 'utf8').digest('hex');
}

function without(obj, key) {
  const out = {};
  for (const k of Object.keys(obj)) {
    if (k !== key) out[k] = obj[k];
  }
  return out;
}

function verifyRtReceiptJsonl(text, manifest) {
  const errors = [];
  const rawLines = text.split('\n');
  let expectedPrev = GENESIS_HASH;
  let seq = 0;
  const sources = new Set();

  for (let i = 0; i < rawLines.length; i++) {
    const trimmed = rawLines[i].trim();
    if (!trimmed) continue;
    const lineNo = i + 1;
    let obj;
    try {
      obj = JSON.parse(trimmed);
    } catch (e) {
      errors.push('line ' + lineNo + ': invalid JSON (' + e.message + ')');
      continue;
    }
    if (!obj || typeof obj !== 'object' || Array.isArray(obj)) {
      errors.push('line ' + lineNo + ': receipt must be a JSON object');
      continue;
    }
    if (obj.schema !== RT_RECEIPT_SCHEMA) {
      errors.push('line ' + lineNo + ': expected schema ' + RT_RECEIPT_SCHEMA + ', got ' + String(obj.schema));
    }
    seq += 1;
    if (obj.seq !== seq) {
      errors.push('line ' + lineNo + ': expected seq ' + seq + ', got ' + String(obj.seq));
    }
    if (!VALID_SOURCES.has(obj.source)) {
      errors.push('line ' + lineNo + ': unknown source ' + String(obj.source));
    } else {
      sources.add(obj.source);
    }
    if (!VALID_VERDICTS.has(obj.verdict)) {
      errors.push('line ' + lineNo + ': invalid verdict ' + String(obj.verdict));
    }
    if (typeof obj.prev_hash !== 'string' || !HEX64.test(obj.prev_hash)) {
      errors.push('line ' + lineNo + ': invalid prev_hash format');
    } else if (obj.prev_hash !== expectedPrev) {
      errors.push('line ' + lineNo + ': prev_hash mismatch (expected ' + expectedPrev + ', got ' + obj.prev_hash + ')');
    }
    if (typeof obj.hash !== 'string' || !HEX64.test(obj.hash)) {
      errors.push('line ' + lineNo + ': invalid hash format');
    } else {
      const computed = sha256(canonical(without(obj, 'hash')));
      if (computed !== obj.hash) {
        errors.push('line ' + lineNo + ': hash mismatch (expected ' + computed + ', got ' + obj.hash + ')');
      }
      expectedPrev = obj.hash;
    }
  }

  if (seq === 0) {
    errors.push('receipt stream contains no receipts');
  }

  if (manifest) {
    if (manifest.schema && manifest.schema !== RT_RECEIPT_SCHEMA) {
      errors.push('manifest schema mismatch: ' + String(manifest.schema));
    }
    if (typeof manifest.event_count === 'number' && manifest.event_count !== seq) {
      errors.push('manifest event_count ' + manifest.event_count + ' != verified count ' + seq);
    }
    if (typeof manifest.head_hash === 'string' && manifest.head_hash !== expectedPrev) {
      errors.push('manifest head_hash ' + manifest.head_hash + ' != computed head ' + expectedPrev);
    }
  }

  return {
    ok: errors.length === 0,
    format: RT_RECEIPT_SCHEMA,
    count: seq,
    head_hash: seq > 0 ? expectedPrev : null,
    sources: Array.from(sources).sort(),
    errors,
  };
}

function verifyRtEvidenceJsonl(text) {
  const errors = [];
  let records;
  const trimmedAll = text.trim();
  if (trimmedAll.startsWith('[')) {
    try {
      records = JSON.parse(trimmedAll).map((r, idx) => ({ lineNo: idx + 1, obj: r }));
    } catch (e) {
      return { ok: false, format: RT_EVIDENCE_SCHEMA, count: 0, head_hash: null, sources: ['lattice-conductor-v14'], errors: ['invalid JSON array: ' + e.message] };
    }
  } else {
    records = [];
    const lines = text.split('\n');
    for (let i = 0; i < lines.length; i++) {
      const t = lines[i].trim();
      if (!t) continue;
      try {
        records.push({ lineNo: i + 1, obj: JSON.parse(t) });
      } catch (e) {
        errors.push('line ' + (i + 1) + ': invalid JSON (' + e.message + ')');
      }
    }
  }

  let expectedPrev = GENESIS_HASH;
  let count = 0;
  for (const { lineNo, obj } of records) {
    if (!obj || typeof obj !== 'object') {
      errors.push('line ' + lineNo + ': evidence record must be an object');
      continue;
    }
    count += 1;
    if (obj.previous_hash !== expectedPrev) {
      errors.push('line ' + lineNo + ': previous_hash mismatch (expected ' + expectedPrev + ', got ' + String(obj.previous_hash) + ')');
    }
    const map = {
      actor: String(obj.actor ?? ''),
      auditor: String(obj.auditor ?? ''),
      claim: String(obj.claim ?? ''),
      decision: String(obj.decision ?? ''),
      directive: String(obj.directive ?? ''),
      evidence_pointers: Array.isArray(obj.evidence_pointers) ? obj.evidence_pointers.join(',') : String(obj.evidence_pointers ?? ''),
      input: String(obj.input ?? ''),
      kind: String(obj.kind ?? ''),
      previous_hash: String(obj.previous_hash ?? ''),
      scope: String(obj.scope ?? ''),
      subject: String(obj.subject ?? ''),
      timestamp: String(obj.timestamp ?? ''),
    };
    const preimage = RT_EVIDENCE_SCHEMA + '\n' + canonical(map);
    const computed = sha256(preimage);
    if (computed !== obj.hash) {
      errors.push('line ' + lineNo + ': hash mismatch (expected ' + computed + ', got ' + String(obj.hash) + ')');
    }
    expectedPrev = String(obj.hash || '');
  }
  if (count === 0) errors.push('evidence stream contains no records');

  return {
    ok: errors.length === 0,
    format: RT_EVIDENCE_SCHEMA,
    count,
    head_hash: count > 0 ? expectedPrev : null,
    sources: ['lattice-conductor-v14'],
    errors,
  };
}

function receiptSignedPayload(manifest, receiptsText) {
  return Buffer.from(canonical(manifest) + '\n' + receiptsText, 'utf8');
}

const RT_KEYRING_SCHEMA = 'RT-KEYRING-v1';

function parseIsoMs(iso, label) {
  if (iso === undefined || iso === null) return null;
  if (typeof iso !== 'string' || !iso.trim()) throw new Error(label + ' must be an ISO-8601 UTC string');
  const ms = Date.parse(iso);
  if (Number.isNaN(ms)) throw new Error('invalid ' + label + ': ' + iso);
  return ms;
}

function loadKeyring(keyringPathOrObj) {
  if (!keyringPathOrObj) return null;
  const doc = typeof keyringPathOrObj === 'string'
    ? JSON.parse(fs.readFileSync(keyringPathOrObj, 'utf8'))
    : keyringPathOrObj;
  if (!doc || typeof doc !== 'object' || Array.isArray(doc) || doc.schema !== RT_KEYRING_SCHEMA || !Array.isArray(doc.keys)) {
    throw new Error('invalid keyring: expected schema ' + RT_KEYRING_SCHEMA + ' with keys array');
  }
  validateKeyringStructure(doc);
  return doc;
}

const RT_KEYRING_STATUSES = new Set(['active', 'rotated', 'revoked']);

/**
 * Structural + rotation-chain validation for RT-KEYRING-v1 (Wave E, E1).
 * Fails closed (throws) on malformed entries, duplicate key_id values, unknown
 * status values, and broken rotated_from chains (missing predecessor,
 * self-rotation, or rotation cycles). Never panics on hostile input.
 */
function validateKeyringStructure(doc) {
  const ids = new Set();
  const byId = new Map();
  doc.keys.forEach((k, idx) => {
    if (!k || typeof k !== 'object' || Array.isArray(k)) {
      throw new Error('invalid keyring: keys[' + idx + '] must be an object');
    }
    if (typeof k.key_id !== 'string' || !k.key_id.trim()) {
      throw new Error('invalid keyring: keys[' + idx + '] missing non-empty key_id');
    }
    if (ids.has(k.key_id)) {
      throw new Error('invalid keyring: duplicate key_id ' + k.key_id);
    }
    ids.add(k.key_id);
    byId.set(k.key_id, k);
    if (k.status !== undefined && !RT_KEYRING_STATUSES.has(k.status)) {
      throw new Error('invalid keyring: unknown status ' + JSON.stringify(k.status) + ' for ' + k.key_id);
    }
    if (k.rotated_from !== undefined && k.rotated_from !== null &&
        (typeof k.rotated_from !== 'string' || !k.rotated_from.trim())) {
      throw new Error('invalid keyring: rotated_from for ' + k.key_id + ' must be a non-empty string');
    }
  });
  for (const k of doc.keys) {
    if (!k.rotated_from) continue;
    if (k.rotated_from === k.key_id) {
      throw new Error('broken rotated_from chain: key ' + k.key_id + ' rotates from itself');
    }
    if (!byId.has(k.rotated_from)) {
      throw new Error('broken rotated_from chain: predecessor key not found in keyring: ' + k.rotated_from);
    }
    const seen = new Set([k.key_id]);
    let cur = k.rotated_from;
    while (cur) {
      if (seen.has(cur)) {
        throw new Error('broken rotated_from chain: rotation cycle involving ' + cur);
      }
      seen.add(cur);
      const prev = byId.get(cur);
      cur = prev && typeof prev.rotated_from === 'string' ? prev.rotated_from : null;
    }
  }
  return true;
}

function verifyKeyLifecycle(sigDoc, options) {
  const opts = options || {};
  const asOfMs = opts.asOfUtc ? parseIsoMs(opts.asOfUtc, 'asOfUtc') : Date.now();
  const keyring = opts.keyring ? loadKeyring(opts.keyring) : (opts.keyringPath ? loadKeyring(opts.keyringPath) : null);

  let matchedEntry = null;
  if (keyring) {
    if (sigDoc.key_id) {
      matchedEntry = keyring.keys.find((k) => k.key_id === sigDoc.key_id) || null;
      if (!matchedEntry) {
        return { ok: false, error: 'key_id not found in keyring: ' + sigDoc.key_id };
      }
    } else if (sigDoc.public_key_sha256) {
      matchedEntry = keyring.keys.find((k) => k.public_key_sha256 === sigDoc.public_key_sha256) || null;
      if (!matchedEntry) {
        return { ok: false, error: 'public_key_sha256 not found in keyring' };
      }
    } else {
      return { ok: false, error: 'signature missing key_id and public_key_sha256 for keyring lookup' };
    }

    if (matchedEntry.status === 'revoked') {
      return { ok: false, error: 'key ' + matchedEntry.key_id + ' is revoked' };
    }
    if (matchedEntry.revoked_at_utc) {
      const revMs = parseIsoMs(matchedEntry.revoked_at_utc, 'revoked_at_utc');
      if (asOfMs >= revMs) {
        return { ok: false, error: 'key ' + matchedEntry.key_id + ' revoked at ' + matchedEntry.revoked_at_utc };
      }
    }
    if (matchedEntry.public_key_pem && sigDoc.public_key_sha256) {
      if (sha256(matchedEntry.public_key_pem) !== sigDoc.public_key_sha256) {
        return { ok: false, error: 'keyring public key fingerprint mismatch for ' + matchedEntry.key_id };
      }
    }
    if (matchedEntry.public_key_sha256 && sigDoc.public_key_sha256 && matchedEntry.public_key_sha256 !== sigDoc.public_key_sha256) {
      return { ok: false, error: 'keyring public_key_sha256 mismatch for ' + matchedEntry.key_id };
    }
    if (sigDoc.rotated_from && matchedEntry.rotated_from && sigDoc.rotated_from !== matchedEntry.rotated_from) {
      return { ok: false, error: 'rotated_from mismatch between signature and keyring for ' + matchedEntry.key_id };
    }
    const predecessorId = sigDoc.rotated_from || matchedEntry.rotated_from;
    if (predecessorId && !keyring.keys.some((k) => k.key_id === predecessorId)) {
      return { ok: false, error: 'rotated_from predecessor key not found in keyring: ' + predecessorId };
    }
  }

  const notBeforeIso = (matchedEntry && matchedEntry.not_before_utc) || sigDoc.not_before_utc || null;
  const expiresIso = (matchedEntry && matchedEntry.expires_at_utc) || sigDoc.expires_at_utc || null;
  if (notBeforeIso) {
    const nbMs = parseIsoMs(notBeforeIso, 'not_before_utc');
    if (asOfMs < nbMs) {
      return { ok: false, error: 'key not yet valid (not_before_utc ' + notBeforeIso + ')' };
    }
  }
  if (expiresIso) {
    const expMs = parseIsoMs(expiresIso, 'expires_at_utc');
    if (asOfMs > expMs) {
      return { ok: false, error: 'key expired (expires_at_utc ' + expiresIso + ')' };
    }
  }
  return {
    ok: true,
    error: null,
    key_id: (matchedEntry && matchedEntry.key_id) || sigDoc.key_id || null,
    rotated_from: (matchedEntry && matchedEntry.rotated_from) || sigDoc.rotated_from || null,
    status: (matchedEntry && matchedEntry.status) || 'unpinned',
    public_key_pem: (matchedEntry && matchedEntry.public_key_pem) || null,
  };
}

function signRtReceiptBundle(dir, privateKeyPath, meta) {
  const m = meta || {};
  const manifestPath = path.join(dir, 'manifest.json');
  const receiptsPath = path.join(dir, 'receipts.jsonl');
  const manifest = JSON.parse(fs.readFileSync(manifestPath, 'utf8'));
  const receiptsText = fs.readFileSync(receiptsPath, 'utf8');
  const privPem = fs.readFileSync(privateKeyPath, 'utf8');
  const privateKey = crypto.createPrivateKey(privPem);
  const publicKey = crypto.createPublicKey(privateKey);
  const pubPem = publicKey.export({ type: 'spki', format: 'pem' }).toString('utf8');
  const fingerprint = sha256(pubPem);
  const sig = crypto.sign(null, receiptSignedPayload(manifest, receiptsText), privateKey).toString('base64');
  const sigDoc = {
    schema: 'RT-RECEIPT-SIGNATURE-v1',
    algorithm: 'Ed25519',
    public_key_sha256: fingerprint,
    public_key_pem: pubPem,
    signature_base64: sig,
  };
  if (m.key_id) sigDoc.key_id = m.key_id;
  if (m.rotated_from) sigDoc.rotated_from = m.rotated_from;
  if (m.not_before_utc) sigDoc.not_before_utc = m.not_before_utc;
  if (m.expires_at_utc) sigDoc.expires_at_utc = m.expires_at_utc;
  if (m.signed_at_utc) sigDoc.signed_at_utc = m.signed_at_utc;
  fs.writeFileSync(path.join(dir, 'signature.json'), JSON.stringify(sigDoc, null, 2) + '\n', 'utf8');
  return sigDoc;
}

function verifyRtReceiptSignature(dir, manifest, receiptsText, options) {
  const sigPath = path.join(dir, 'signature.json');
  const hasSig = fs.existsSync(sigPath);
  if (!hasSig) {
    if (options && options.requireSignature) {
      return { checked: true, valid: false, error: 'signature.json missing (--require-signature set)' };
    }
    return { checked: false, valid: null, error: null };
  }
  try {
    const sigDoc = JSON.parse(fs.readFileSync(sigPath, 'utf8'));
    if (sigDoc.algorithm !== 'Ed25519' || typeof sigDoc.signature_base64 !== 'string') {
      return { checked: true, valid: false, error: 'invalid signature.json format' };
    }
    const lifecycle = verifyKeyLifecycle(sigDoc, options);
    if (!lifecycle.ok) {
      return { checked: true, valid: false, error: lifecycle.error, key_id: sigDoc.key_id || null };
    }
    let pubPem = lifecycle.public_key_pem || sigDoc.public_key_pem;
    if (options && options.publicKeyPath) {
      pubPem = fs.readFileSync(options.publicKeyPath, 'utf8');
      if (sigDoc.public_key_sha256 && sha256(pubPem) !== sigDoc.public_key_sha256) {
        return { checked: true, valid: false, error: 'public key fingerprint mismatch' };
      }
    }
    if (!pubPem) {
      return { checked: true, valid: false, error: 'no public key available to verify signature' };
    }
    const pubKey = crypto.createPublicKey(pubPem);
    const ok = crypto.verify(
      null,
      receiptSignedPayload(manifest, receiptsText),
      pubKey,
      Buffer.from(sigDoc.signature_base64, 'base64')
    );
    return {
      checked: true,
      valid: ok,
      key_id: lifecycle.key_id,
      rotated_from: lifecycle.rotated_from,
      key_status: lifecycle.status,
      error: ok ? null : 'Ed25519 signature verification failed',
    };
  } catch (e) {
    return { checked: true, valid: false, error: 'signature check error: ' + e.message };
  }
}

const DOGFOOD_REPORT_SCHEMA = 'RATHOR-DOGFOOD-REPORT-1';

// Wave O (O5): dogfood-report.json consistency check against the verified receipt chain.
function crossCheckDogfoodReport(reportPath, receiptsText, manifest, chain, bundleDir) {
  const errors = [];
  let report;
  try {
    report = JSON.parse(fs.readFileSync(reportPath, 'utf8'));
  } catch (e) {
    return ['dogfood-report.json is not valid JSON: ' + e.message];
  }
  if (!report || typeof report !== 'object' || Array.isArray(report)) {
    return ['dogfood-report.json must be a JSON object'];
  }
  const receipts = receiptsText.split('\n').map((l) => l.trim()).filter(Boolean).map((l) => {
    try { return JSON.parse(l); } catch (e) { return null; }
  });
  // Wave Q (Q1): dogfood-report.json schema must be RATHOR-DOGFOOD-REPORT-1.
  if (report.schema !== DOGFOOD_REPORT_SCHEMA) {
    errors.push('dogfood-report.json schema ' + JSON.stringify(report.schema) + ' != ' + DOGFOOD_REPORT_SCHEMA);
  }
  const passCount = receipts.filter((r) => r && r.verdict === 'PASS').length;
  const expectedStagesPassed = typeof manifest.stages_passed === 'number' ? manifest.stages_passed : passCount;
  if (report.stages_passed !== expectedStagesPassed) {
    errors.push('dogfood-report.json stages_passed ' + JSON.stringify(report.stages_passed) + ' != verified stages_passed ' + expectedStagesPassed);
  }
  if (typeof report.stages_total === 'number' && report.stages_total !== receipts.length) {
    errors.push('dogfood-report.json stages_total ' + report.stages_total + ' != verified receipt count ' + receipts.length);
  }
  const expectedOk = Boolean(chain.ok) && passCount === receipts.length && receipts.length > 0;
  if (report.ok !== expectedOk) {
    errors.push('dogfood-report.json ok ' + JSON.stringify(report.ok) + ' != verified chain ok ' + expectedOk);
  }
  if (typeof report.head_hash === 'string' && chain.head_hash && report.head_hash !== chain.head_hash) {
    errors.push('dogfood-report.json head_hash ' + report.head_hash + ' != computed head ' + chain.head_hash);
  }
  // Wave P (P3): each report stages[].passed must match the matching receipt verdict (PASS).
  // Wave Q: a present dogfood-report.json must carry stages (fail closed when deleted).
  if (report.stages === undefined) {
    errors.push('dogfood-report.json stages missing');
  }
  if (report.stages !== undefined) {
    if (!Array.isArray(report.stages)) {
      errors.push('dogfood-report.json stages must be an array');
    } else {
      if (report.stages.length !== receipts.length) {
        errors.push('dogfood-report.json stages length ' + report.stages.length + ' != verified receipt count ' + receipts.length);
      }
      const n = Math.min(report.stages.length, receipts.length);
      for (let i = 0; i < n; i++) {
        const st = report.stages[i];
        const rc = receipts[i];
        const stagePassed = Boolean(st && st.passed === true);
        const receiptPassed = Boolean(rc && rc.verdict === 'PASS');
        if (stagePassed !== receiptPassed) {
          errors.push('dogfood-report.json stages[' + i + '].passed ' + JSON.stringify(st && st.passed) + ' != receipt verdict ' + JSON.stringify(rc && rc.verdict));
        }
        if (st && typeof st.name === 'string' && rc && typeof rc.action === 'string' && st.name !== rc.action) {
          errors.push('dogfood-report.json stages[' + i + '].name ' + st.name + ' != receipt action ' + rc.action);
        }
        // Wave Q (Q5): each report stages[i].reason_codes must equal the matching receipt reason_codes.
        const stageReasons = st && Array.isArray(st.reason_codes) ? st.reason_codes : undefined;
        const receiptReasons = rc && Array.isArray(rc.reason_codes) ? rc.reason_codes : undefined;
        if (stageReasons === undefined || receiptReasons === undefined || canonical(stageReasons) !== canonical(receiptReasons)) {
          errors.push('dogfood-report.json stages[' + i + '].reason_codes ' + JSON.stringify(st && st.reason_codes) + ' != receipt reason_codes ' + JSON.stringify(rc && rc.reason_codes));
        }
      }
    }
  }
  // Wave P (P4): report verify_result.ok must agree with the verified chain result.
  // Wave Q: a present dogfood-report.json must carry verify_result (fail closed when deleted).
  if (report.verify_result === undefined) {
    errors.push('dogfood-report.json verify_result missing');
  }
  if (report.verify_result !== undefined) {
    const vr = report.verify_result;
    if (!vr || typeof vr !== 'object' || typeof vr.ok !== 'boolean') {
      errors.push('dogfood-report.json verify_result.ok must be a boolean');
    } else if (vr.ok !== Boolean(chain.ok)) {
      errors.push('dogfood-report.json verify_result.ok ' + vr.ok + ' != verified chain ok ' + Boolean(chain.ok));
    }
    if (vr && typeof vr === 'object' && !Array.isArray(vr)) {
      // Wave Q (Q2): verify_result.count must equal the verified receipt count.
      if (vr.count !== receipts.length) {
        errors.push('dogfood-report.json verify_result.count ' + JSON.stringify(vr.count) + ' != verified receipt count ' + receipts.length);
      }
      // Wave Q (Q3): verify_result.head_hash must equal the computed chain head.
      if (typeof vr.head_hash !== 'string' || !chain.head_hash || vr.head_hash !== chain.head_hash) {
        errors.push('dogfood-report.json verify_result.head_hash ' + JSON.stringify(vr.head_hash) + ' != computed head ' + String(chain.head_hash));
      }
    }
  }
  // Wave P (P5): report signed must agree with the presence of signature.json.
  // Wave Q: a present dogfood-report.json must carry signed (fail closed when deleted).
  if (report.signed === undefined) {
    errors.push('dogfood-report.json signed missing');
  }
  if (report.signed !== undefined && bundleDir) {
    const hasSignature = fs.existsSync(path.join(bundleDir, 'signature.json'));
    if (report.signed !== hasSignature) {
      errors.push('dogfood-report.json signed ' + JSON.stringify(report.signed) + ' != signature.json present ' + hasSignature);
    }
  }
  return errors;
}

// Wave P (P1 + P2): manifest stages_passed / stages_total consistency for dogfood bundles,
// checked whether or not dogfood-report.json is present.
function crossCheckDogfoodManifestStages(receiptsText, manifest) {
  const errors = [];
  const receipts = receiptsText.split('\n').map((l) => l.trim()).filter(Boolean).map((l) => {
    try { return JSON.parse(l); } catch (e) { return null; }
  });
  const passCount = receipts.filter((r) => r && r.verdict === 'PASS').length;
  if (manifest.stages_passed !== undefined && manifest.stages_passed !== passCount) {
    errors.push('manifest stages_passed ' + JSON.stringify(manifest.stages_passed) + ' != PASS receipts ' + passCount);
  }
  if (manifest.stages_total !== undefined && manifest.stages_total !== receipts.length) {
    errors.push('manifest stages_total ' + JSON.stringify(manifest.stages_total) + ' != verified receipt count ' + receipts.length);
  }
  // Wave Q (Q4): manifest sources must equal the sorted distinct receipt sources.
  const distinctSources = Array.from(new Set(receipts.filter((r) => r && typeof r.source === 'string').map((r) => r.source))).sort();
  if (!Array.isArray(manifest.sources) || canonical(manifest.sources) !== canonical(distinctSources)) {
    errors.push('manifest sources ' + JSON.stringify(manifest.sources) + ' != distinct receipt sources ' + JSON.stringify(distinctSources));
  }
  return errors;
}

function verifyTarget(targetPath, options) {
  const opts = options || {};
  if (!fs.existsSync(targetPath)) {
    return { ok: false, format: 'unknown', count: 0, head_hash: null, sources: [], errors: ['path not found: ' + targetPath] };
  }
  const stat = fs.statSync(targetPath);

  if (stat.isDirectory()) {
    const receiptsPath = path.join(targetPath, 'receipts.jsonl');
    const eventsPath = path.join(targetPath, 'events.jsonl');
    const manifestPath = path.join(targetPath, 'manifest.json');

    if (fs.existsSync(receiptsPath)) {
      const receiptsText = fs.readFileSync(receiptsPath, 'utf8');
      const manifest = fs.existsSync(manifestPath) ? JSON.parse(fs.readFileSync(manifestPath, 'utf8')) : null;
      const res = verifyRtReceiptJsonl(receiptsText, manifest);
      const sigRes = manifest
        ? verifyRtReceiptSignature(targetPath, manifest, receiptsText, opts)
        : { checked: false, valid: null, error: null };
      res.signature = sigRes;
      if (sigRes.checked && !sigRes.valid) {
        res.ok = false;
        res.errors.push(sigRes.error || 'signature invalid');
      }
      // Wave O (O5): when a dogfood bundle carries dogfood-report.json, cross-check its ok,
      // stages_passed and head_hash against the verified RT-RECEIPT-v1 chain.
      if (manifest && manifest.bundle_type === 'rathor-dogfood-self-audit') {
        const manifestErrors = crossCheckDogfoodManifestStages(receiptsText, manifest);
        if (manifestErrors.length > 0) {
          res.ok = false;
          res.errors.push(...manifestErrors);
        }
      }
      const reportPath = path.join(targetPath, 'dogfood-report.json');
      if (manifest && manifest.bundle_type === 'rathor-dogfood-self-audit' && fs.existsSync(reportPath)) {
        const reportErrors = crossCheckDogfoodReport(reportPath, receiptsText, manifest, res, targetPath);
        if (reportErrors.length > 0) {
          res.ok = false;
          res.errors.push(...reportErrors);
        }
        res.dogfood_report_checked = true;
      }
      return res;
    }

    if (fs.existsSync(eventsPath) && fs.existsSync(manifestPath)) {
      const { eventsText, manifest } = adapterLib.readBundleDir(targetPath);
      const v = adapterLib.verifyBundle(eventsText, manifest, { allowLegacyPolicies: true });
      const sigOpts = {};
      if (opts.publicKeyPath) sigOpts.publicKeyPath = opts.publicKeyPath;
      if (opts.requireSignature) sigOpts.requireSignature = true;
      const sig = adapterLib.verifySignature(targetPath, manifest, sigOpts);
      const errors = Array.isArray(v.problems) ? v.problems.slice() : [];
      if (sig && Array.isArray(sig.problems) && sig.problems.length > 0) {
        errors.push(...sig.problems);
      }
      if (opts.requireSignature && (!sig || !sig.checked || !sig.valid)) {
        errors.push('signature required but not valid');
      }
      return {
        ok: Boolean(v.valid) && (!sig || Boolean(sig.valid)) && errors.length === 0,
        format: 'foundry-aip-audit-bundle-1',
        count: typeof v.events === 'number' ? v.events : (typeof manifest.events === 'number' ? manifest.events : eventsText.trim().split('\n').filter(Boolean).length),
        head_hash: v.head_hash || manifest.head_hash || null,
        sources: Array.isArray(manifest.sources) ? manifest.sources : ['foundry-adapter'],
        signature: sig,
        errors,
      };
    }

    return {
      ok: false,
      format: 'unknown',
      count: 0,
      head_hash: null,
      sources: [],
      errors: ['directory contains neither receipts.jsonl nor events.jsonl + manifest.json'],
    };
  }

  // Single file: auto-detect RT-RECEIPT-v1 vs RT-EVIDENCE-v1
  const text = fs.readFileSync(targetPath, 'utf8');
  const firstNonEmpty = text.split('\n').map((l) => l.trim()).find(Boolean);
  if (!firstNonEmpty) {
    return { ok: false, format: 'unknown', count: 0, head_hash: null, sources: [], errors: ['file is empty'] };
  }
  let sample;
  try {
    sample = firstNonEmpty.startsWith('[') ? JSON.parse(text)[0] : JSON.parse(firstNonEmpty);
  } catch (e) {
    return { ok: false, format: 'unknown', count: 0, head_hash: null, sources: [], errors: ['line 1: invalid JSON (' + e.message + ')'] };
  }
  if (sample && sample.schema === RT_RECEIPT_SCHEMA) {
    return verifyRtReceiptJsonl(text, null);
  }
  if (sample && typeof sample.previous_hash === 'string' && typeof sample.directive === 'string') {
    return verifyRtEvidenceJsonl(text);
  }
  return {
    ok: false,
    format: 'unknown',
    count: 0,
    head_hash: null,
    sources: [],
    errors: ['unrecognized receipt/evidence format in ' + targetPath],
  };
}

function buildRtReceiptBundle(entries, outDir, options) {
  const opts = options || {};
  let prev = GENESIS_HASH;
  const lines = [];
  const sources = new Set();
  for (let i = 0; i < entries.length; i++) {
    const e = entries[i];
    const body = {
      schema: RT_RECEIPT_SCHEMA,
      seq: i + 1,
      prev_hash: prev,
      source: e.source,
      receipt_id: e.receipt_id,
      timestamp_utc: e.timestamp_utc || '2026-12-26T00:00:00Z',
      actor: e.actor || 'system',
      action: e.action || 'evaluate',
      verdict: e.verdict,
      policy_version: e.policy_version || 'unknown',
      reason_codes: Array.isArray(e.reason_codes) ? e.reason_codes : [],
      engine_record: e.engine_record || {},
    };
    if (e.payload_sha256) body.payload_sha256 = e.payload_sha256;
    const hash = sha256(canonical(body));
    body.hash = hash;
    prev = hash;
    sources.add(e.source);
    lines.push(canonical(body));
  }
  const receiptsText = lines.join('\n') + (lines.length ? '\n' : '');
  const manifest = {
    schema: RT_RECEIPT_SCHEMA,
    bundle_version: '1',
    event_count: lines.length,
    head_hash: prev,
    sources: Array.from(sources).sort(),
  };
  if (outDir) {
    fs.mkdirSync(outDir, { recursive: true });
    fs.writeFileSync(path.join(outDir, 'receipts.jsonl'), receiptsText, 'utf8');
    fs.writeFileSync(path.join(outDir, 'manifest.json'), JSON.stringify(manifest, null, 2) + '\n', 'utf8');
    if (opts.privateKeyPath) {
      signRtReceiptBundle(outDir, opts.privateKeyPath, opts.signatureMeta);
    }
  }
  return { receiptsText, manifest };
}

module.exports = {
  RT_RECEIPT_SCHEMA,
  RT_KEYRING_SCHEMA,
  loadKeyring,
  validateKeyringStructure,
  verifyKeyLifecycle,
  RT_EVIDENCE_SCHEMA,
  GENESIS_HASH,
  canonical,
  sha256,
  verifyRtReceiptJsonl,
  verifyRtEvidenceJsonl,
  verifyTarget,
  buildRtReceiptBundle,
  signRtReceiptBundle,
  verifyRtReceiptSignature,
};
