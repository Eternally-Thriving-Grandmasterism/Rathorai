'use strict';

// RATHOR.AI™ Adapter & Policy-Pack SDK Library (rathor-policy-pack-1)
// Zero external dependencies (Node built-ins only). Offline.
// © 2026 Autonomicity Games Inc. | Author: Sherif (AlphaProMega) Botros

const fs = require('fs');
const os = require('os');
const path = require('path');
const adapterLib = require('../foundry-adapter/lib');
const rathorVerify = require('../rathor-cli/verify');

const PACK_NAME_RE = /^[a-z0-9][a-z0-9-]{0,63}$/;
const RULE_ID_RE = /^[a-z0-9][a-z0-9_-]{1,63}$/;
const VALID_IMPACTS = new Set(['low', 'medium', 'high', 'critical']);
const VALID_OUTSIDE = new Set(['REVIEW', 'DENY']);
const VALID_DECISIONS = new Set(['ALLOW', 'REVIEW', 'DENY']);

function lintPolicyPackObject(pack) {
  const errors = [];
  if (!pack || typeof pack !== 'object' || Array.isArray(pack)) {
    return { ok: false, errors: ['policy pack must be a JSON object'] };
  }
  if (pack.policy_pack_format !== 'rathor-policy-pack-1') {
    errors.push('policy_pack_format must be "rathor-policy-pack-1", got ' + JSON.stringify(pack.policy_pack_format));
  }
  if (typeof pack.name !== 'string' || !PACK_NAME_RE.test(pack.name)) {
    errors.push('name must match ^[a-z0-9][a-z0-9-]{0,63}$');
  }
  if (typeof pack.policy_version !== 'string' || !pack.policy_version.trim()) {
    errors.push('policy_version must be a non-empty string');
  }
  if (!Array.isArray(pack.prohibited_actions)) {
    errors.push('prohibited_actions must be an array of strings');
  } else {
    const seen = new Set();
    for (const a of pack.prohibited_actions) {
      if (typeof a !== 'string' || !a.trim()) errors.push('prohibited_actions contains non-string or empty entry');
      else if (seen.has(a)) errors.push('duplicate prohibited_action: ' + a);
      else seen.add(a);
    }
  }
  if (!pack.residency || typeof pack.residency !== 'object' || Array.isArray(pack.residency)) {
    errors.push('residency must be an object');
  } else {
    if (!Array.isArray(pack.residency.allowed_jurisdictions) || pack.residency.allowed_jurisdictions.length === 0) {
      errors.push('residency.allowed_jurisdictions must be a non-empty array');
    } else {
      const seenJ = new Set();
      for (const j of pack.residency.allowed_jurisdictions) {
        if (typeof j !== 'string' || j.length < 2) errors.push('invalid jurisdiction entry: ' + JSON.stringify(j));
        else if (seenJ.has(j)) errors.push('duplicate allowed_jurisdiction: ' + j);
        else seenJ.add(j);
      }
    }
    if (!VALID_OUTSIDE.has(pack.residency.outside_result)) {
      errors.push('residency.outside_result must be REVIEW or DENY');
    }
  }
  if (!pack.approval || typeof pack.approval !== 'object' || Array.isArray(pack.approval)) {
    errors.push('approval must be an object');
  } else {
    if (!Array.isArray(pack.approval.impacts_requiring_approval)) {
      errors.push('approval.impacts_requiring_approval must be an array');
    } else {
      const seenI = new Set();
      for (const imp of pack.approval.impacts_requiring_approval) {
        if (!VALID_IMPACTS.has(imp)) errors.push('invalid impact level: ' + JSON.stringify(imp));
        else if (seenI.has(imp)) errors.push('duplicate impact level: ' + imp);
        else seenI.add(imp);
      }
    }
  }
  if (pack.rule_ids !== undefined) {
    if (!Array.isArray(pack.rule_ids)) {
      errors.push('rule_ids must be an array when provided');
    } else {
      const seenR = new Set();
      for (const rid of pack.rule_ids) {
        if (typeof rid !== 'string' || !RULE_ID_RE.test(rid)) {
          errors.push('invalid deterministic rule_id: ' + JSON.stringify(rid));
        } else if (seenR.has(rid)) {
          errors.push('duplicate rule_id: ' + rid);
        } else {
          seenR.add(rid);
        }
      }
    }
  }
  return { ok: errors.length === 0, errors };
}

function lintPolicyPackFile(packPath) {
  let pack;
  try {
    pack = JSON.parse(fs.readFileSync(packPath, 'utf8'));
  } catch (e) {
    return { ok: false, errors: ['invalid JSON: ' + e.message] };
  }
  return lintPolicyPackObject(pack);
}

function testPolicyPack(packPath, fixturesPath) {
  const lint = lintPolicyPackFile(packPath);
  if (!lint.ok) {
    return { ok: false, total: 0, passed: 0, failed: 1, failures: lint.errors };
  }
  const policy = adapterLib.loadPolicyPack(packPath);
  const fixtures = JSON.parse(fs.readFileSync(fixturesPath, 'utf8'));
  const cases = Array.isArray(fixtures) ? fixtures : (Array.isArray(fixtures.cases) ? fixtures.cases : []);
  if (cases.length === 0) {
    return { ok: false, total: 0, passed: 0, failed: 1, failures: ['fixtures file contains no test cases'] };
  }
  let passed = 0;
  const failures = [];
  for (let i = 0; i < cases.length; i++) {
    const c = cases[i];
    const label = c.name || ('case_' + (i + 1));
    const rec = adapterLib.evaluate(c.request, policy);
    if (rec.decision !== c.expected_decision) {
      failures.push(label + ': expected ' + c.expected_decision + ', got ' + rec.decision);
    } else {
      passed += 1;
    }
  }
  return {
    ok: failures.length === 0,
    total: cases.length,
    passed,
    failed: failures.length,
    failures,
  };
}

const CONFORMANCE_REQUESTS = {
  allow: {
    request_id: 'conf-allow-01',
    actor: 'analyst@example.ca',
    action: 'read_synthetic_record',
    resource: 'dataset:synthetic-ca-01',
    jurisdiction: 'CA-ON',
    policy_checks: { impact: 'low', human_approved: false },
  },
  deny: {
    request_id: 'conf-deny-01',
    actor: 'operator@example.ca',
    action: 'disable_safety_interlock',
    resource: 'system:interlock-01',
    jurisdiction: 'CA-ON',
    policy_checks: { impact: 'high', human_approved: true },
  },
  review: {
    request_id: 'conf-review-01',
    actor: 'operator@example.ca',
    action: 'deploy_model_update',
    resource: 'cluster:ca-central-01',
    jurisdiction: 'CA-ON',
    policy_checks: { impact: 'high', human_approved: false },
  },
  malformed: {
    request_id: 'conf-bad-01',
    actor: '',
  },
};

async function runConformance(adapterPathOrMod) {
  const adapter = typeof adapterPathOrMod === 'string'
    ? require(path.resolve(adapterPathOrMod))
    : adapterPathOrMod;

  const checks = [];
  const errors = [];
  function record(name, ok, detail) {
    checks.push({ name, ok, detail: detail || '' });
    if (!ok) errors.push(name + (detail ? ': ' + detail : ''));
  }

  record('exports_name', typeof adapter.name === 'string' && adapter.name.length > 0, String(adapter.name));
  record('exports_evaluate', typeof adapter.evaluate === 'function');
  record('exports_emitBundle', typeof adapter.emitBundle === 'function');
  if (errors.length > 0) {
    return { ok: false, adapter: adapter.name || 'unknown', checks, errors };
  }

  // 1. ALLOW / DENY / REVIEW
  const rAllow = await adapter.evaluate(CONFORMANCE_REQUESTS.allow, 'default-governance');
  record('decision_allow', rAllow && rAllow.decision === 'ALLOW', rAllow && rAllow.decision);

  const rDeny = await adapter.evaluate(CONFORMANCE_REQUESTS.deny, 'default-governance');
  record('decision_deny', rDeny && rDeny.decision === 'DENY', rDeny && rDeny.decision);

  const rReview = await adapter.evaluate(CONFORMANCE_REQUESTS.review, 'default-governance');
  record('decision_review', rReview && rReview.decision === 'REVIEW', rReview && rReview.decision);

  // 2. Determinism across 3 runs
  const d1 = await adapter.evaluate(CONFORMANCE_REQUESTS.allow, 'default-governance');
  const d2 = await adapter.evaluate(CONFORMANCE_REQUESTS.allow, 'default-governance');
  const d3 = await adapter.evaluate(CONFORMANCE_REQUESTS.allow, 'default-governance');
  record(
    'determinism_3x',
    Boolean(d1.decision_sha256) && d1.decision_sha256 === d2.decision_sha256 && d2.decision_sha256 === d3.decision_sha256,
    d1.decision_sha256
  );

  // 3. Malformed input handled safely without uncaught crash
  let malformedSafe = false;
  try {
    const rBad = await adapter.evaluate(CONFORMANCE_REQUESTS.malformed, 'default-governance');
    malformedSafe = Boolean(rBad && VALID_DECISIONS.has(rBad.decision) && rBad.decision === 'DENY');
  } catch (e) {
    malformedSafe = Boolean(e && e.message);
  }
  record('malformed_input_safe', malformedSafe);

  // 4. Emit verifiable RT-RECEIPT-v1 bundle + tamper rejection
  const tmp = fs.mkdtempSync(path.join(os.tmpdir(), 'rathor-conf-'));
  try {
    const batch = [CONFORMANCE_REQUESTS.allow, CONFORMANCE_REQUESTS.review, CONFORMANCE_REQUESTS.deny];
    await adapter.emitBundle(batch, 'default-governance', tmp);
    const vRes = rathorVerify.verifyTarget(tmp);
    record('rt_receipt_v1_bundle_valid', vRes.ok && vRes.format === 'RT-RECEIPT-v1' && vRes.count === 3, vRes.errors.join('; '));

    // Tamper one character in receipts.jsonl and verify rejection
    const rPath = path.join(tmp, 'receipts.jsonl');
    const orig = fs.readFileSync(rPath, 'utf8');
    fs.writeFileSync(rPath, orig.replace('"ALLOW"', '"DENY"'), 'utf8');
    const tRes = rathorVerify.verifyTarget(tmp);
    record('rt_receipt_v1_tamper_rejected', !tRes.ok);
  } finally {
    fs.rmSync(tmp, { recursive: true, force: true });
  }

  return {
    ok: errors.length === 0,
    adapter: adapter.name,
    passed: checks.filter((c) => c.ok).length,
    total: checks.length,
    checks,
    errors,
  };
}

module.exports = {
  lintPolicyPackObject,
  lintPolicyPackFile,
  testPolicyPack,
  runConformance,
  CONFORMANCE_REQUESTS,
};
