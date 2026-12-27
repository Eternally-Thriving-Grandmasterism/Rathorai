#!/usr/bin/env node
'use strict';
/*
 * rathor-mcp-stdio-1: universal Model Context Protocol (MCP) server over stdio.
 * Exposes the local Rathor.ai governance adapter (tools/foundry-adapter) as MCP tools.
 * Zero dependencies (Node.js built-ins only). Offline. No network listeners.
 *
 *   node tools/rathor-mcp/server.js
 *
 * Transport: newline-delimited JSON-RPC 2.0 on stdin/stdout. Diagnostics go to stderr only.
 * Optional: RATHOR_MCP_ALLOW_ROOT=<dir> confines bundle and key paths read by
 * rathor_verify_audit_bundle to that directory (symlinks resolved).
 */
var fs = require('fs');
var os = require('os');
var path = require('path');
var lib = require('../foundry-adapter/lib.js');
var rathorVerify = require('../rathor-cli/verify.js');
var innovateLock = require('../innovate-lock/lib.js');
var cp = require('child_process');
var sbomLib = require('../sbom/generate-sbom.js');
var REPO_ROOT = path.join(__dirname, '..', '..');

var SERVER_NAME = 'rathor-mcp';
var SERVER_VERSION = '0.1.0';
var PROTOCOL_VERSION = '2024-11-05';
var SUPPORTED_PROTOCOL_VERSIONS = ['2024-11-05', '2025-03-26', '2025-06-18'];
var MAX_FRAME_BYTES = 1024 * 1024;
var POLICY_DIR = path.join(__dirname, '..', 'foundry-adapter', 'policies');
var FIXTURES = path.join(__dirname, '..', 'foundry-adapter', 'fixtures', 'sample-requests.json');
var DEFAULT_POLICY_PACK = 'default-governance';
var BUILTIN_NAME = /^[a-z0-9][a-z0-9-]{0,63}$/;
var PRIVATE_PEM = /-----BEGIN (?:[A-Z0-9]+ )*PRIVATE KEY-----/;
var EVALUATION_RULES = ['required_fields', 'schema_validation', 'prohibited_action', 'jurisdiction_residency', 'approval_threshold'];

var HONESTY = 'Local governance evaluation and audit verification only; not legal, regulatory or compliance certification.';

function rpcError(code, message, data) {
  var e = { code: code, message: message };
  if (data !== undefined) e.data = data;
  return e;
}

/* Tool-level failure: reported to the caller as a tool result with isError: true. */
function toolError(msg) {
  var e = new Error(msg);
  e.toolError = true;
  return e;
}

function isPlainObject(v) { return v !== null && typeof v === 'object' && !Array.isArray(v); }

function checkArgs(args, allowed, required) {
  if (args === undefined || args === null) args = {};
  if (!isPlainObject(args)) throw toolError('arguments must be a JSON object');
  var extra = Object.keys(args).filter(function (k) { return allowed.indexOf(k) === -1; }).sort();
  if (extra.length) throw toolError('unknown argument(s): ' + extra.join(', '));
  (required || []).forEach(function (k) {
    if (!(k in args)) throw toolError('missing required argument: ' + k);
  });
  return args;
}

/* Only built-in pack names are accepted: no paths, no "..", no separators. */
function resolvePolicy(name) {
  if (name === undefined || name === null || name === '') name = DEFAULT_POLICY_PACK;
  if (typeof name !== 'string') throw toolError('policy must be a built-in policy pack name (string)');
  if (name.indexOf('..') !== -1 || /[\/\\\0]/.test(name) || !BUILTIN_NAME.test(name)) {
    throw toolError('invalid policy pack name (path traversal or path characters rejected): ' + JSON.stringify(name));
  }
  var names = lib.listPolicyPacks().map(function (p) { return p.name; });
  if (names.indexOf(name) === -1) throw toolError('unknown policy pack: ' + name + ' (built-in packs: ' + names.join(', ') + ')');
  try { return { name: name, policy: lib.loadPolicyPack(name) }; } catch (e) { throw toolError('policy pack error: ' + e.message); }
}

/* ---------- Path guardrails for rathor_verify_audit_bundle ---------- */

function hasTraversal(p) {
  return p.split(/[\/\\]/).some(function (seg) { return seg === '..'; });
}

/* Resolve symlinks of the deepest existing ancestor, then re-append the missing tail. */
function realResolve(p) {
  var abs = path.resolve(p);
  var tail = [];
  var cur = abs;
  for (;;) {
    try {
      var real = fs.realpathSync(cur);
      return tail.length ? path.join.apply(path, [real].concat(tail.reverse())) : real;
    } catch (e) {
      var parent = path.dirname(cur);
      if (parent === cur) return abs;
      tail.push(path.basename(cur));
      cur = parent;
    }
  }
}

function insideRoot(root, target) {
  var rel = path.relative(root, target);
  return rel === '' || (rel.indexOf('..') !== 0 && !path.isAbsolute(rel) && rel.split(path.sep)[0] !== '..');
}

function guardPath(value, label, mustExist) {
  if (typeof value !== 'string' || value.trim() === '') throw toolError(label + ' must be a non-empty string path');
  if (value.indexOf('\0') !== -1) throw toolError(label + ' must not contain NUL bytes');
  if (hasTraversal(value)) throw toolError(label + ' must not contain ".." path segments (path traversal rejected)');
  var resolved = path.resolve(value);
  var allowRoot = process.env.RATHOR_MCP_ALLOW_ROOT;
  if (allowRoot !== undefined && allowRoot !== '') {
    var root;
    try { root = fs.realpathSync(allowRoot); } catch (e) { throw toolError('RATHOR_MCP_ALLOW_ROOT is set but cannot be resolved; refusing access (fail closed)'); }
    if (!insideRoot(root, realResolve(resolved))) {
      throw toolError(label + ' is outside RATHOR_MCP_ALLOW_ROOT; access refused');
    }
  }
  if (mustExist && !fs.existsSync(resolved)) throw toolError(label + ' does not exist: ' + value);
  return resolved;
}

function allowRootReal() {
  var allowRoot = process.env.RATHOR_MCP_ALLOW_ROOT;
  if (allowRoot === undefined || allowRoot === '') return null;
  try { return fs.realpathSync(allowRoot); } catch (e) { throw toolError('RATHOR_MCP_ALLOW_ROOT is set but cannot be resolved; refusing access (fail closed)'); }
}

/* lstat without following symlinks. Returns null when the entry does not exist. */
function lstatOrNull(p) {
  try { return fs.lstatSync(p); } catch (e) {
    if (e && e.code === 'ENOENT') return null;
    throw toolError('cannot inspect ' + p + ': ' + (e && e.code));
  }
}

/* Check a file that will be read. When present (including as a symlink), it must resolve,
   stay inside RATHOR_MCP_ALLOW_ROOT when that is set, and be a regular file (no directories,
   FIFOs, sockets or devices, which could block or mislead reads). Never reads the content.
   Returns true when the entry exists. */
function checkReadableFile(filePath, label, required) {
  var lst = lstatOrNull(filePath);
  if (!lst) {
    if (required) throw toolError(label + ' does not exist');
    return false;
  }
  var real;
  try { real = fs.realpathSync(filePath); } catch (e) {
    throw toolError(label + ' cannot be resolved (broken symlink or unreadable path); access refused');
  }
  var root = allowRootReal();
  if (root !== null && !insideRoot(root, real)) {
    throw toolError(label + ' resolves outside RATHOR_MCP_ALLOW_ROOT; access refused');
  }
  var st;
  try { st = fs.statSync(real); } catch (e) { throw toolError(label + ' cannot be inspected; access refused'); }
  if (!st.isFile()) throw toolError(label + ' is not a regular file; access refused');
  return true;
}

function rejectPrivateKeyPem(keyPath) {
  var text;
  try { text = fs.readFileSync(keyPath, 'utf8'); } catch (e) { throw toolError('cannot read verify_key_path: ' + e.code); }
  if (PRIVATE_PEM.test(text)) {
    throw toolError('verify_key_path must be an Ed25519 public key PEM; a private key PEM was supplied and is rejected');
  }
}

/* ---------- Tools ---------- */

function listPolicies() {
  return lib.listPolicyPacks().map(function (p) {
    var pack = JSON.parse(fs.readFileSync(path.join(POLICY_DIR, p.name + '.json'), 'utf8'));
    return {
      name: p.name,
      policy_version: p.policy_version,
      description: typeof pack.description === 'string' ? pack.description : '',
      default: p.name === DEFAULT_POLICY_PACK,
      rule_count: EVALUATION_RULES.length,
      rules: EVALUATION_RULES.slice(),
      prohibited_action_count: pack.prohibited_actions.length,
      allowed_jurisdiction_count: pack.residency.allowed_jurisdictions.length,
      outside_jurisdiction_result: pack.residency.outside_result,
      impacts_requiring_approval: pack.approval.impacts_requiring_approval.slice()
    };
  });
}

// Wave O: strict ISO-8601 UTC timestamp check (YYYY-MM-DDTHH:MM:SS[.fff]Z, real calendar date), matching tools/dogfood/cli.js and tools/sbom/generate-sbom.js.
function isStrictIso8601Utc(value) {
  if (typeof value !== 'string') return false;
  var m = /^(\d{4})-(\d{2})-(\d{2})T(\d{2}):(\d{2}):(\d{2})(\.\d{1,3})?Z$/.exec(value);
  if (!m) return false;
  var y = Number(m[1]), mo = Number(m[2]), d = Number(m[3]);
  var h = Number(m[4]), mi = Number(m[5]), s = Number(m[6]);
  if (mo < 1 || mo > 12 || h > 23 || mi > 59 || s > 59) return false;
  var leap = (y % 4 === 0 && y % 100 !== 0) || y % 400 === 0;
  var dim = [31, leap ? 29 : 28, 31, 30, 31, 30, 31, 31, 30, 31, 30, 31][mo - 1];
  return d >= 1 && d <= dim;
}

var TOOLS = [
  {
    name: 'rathor_list_policies',
    description: 'List the built-in Rathor.ai governance policy packs (read-only).',
    inputSchema: { type: 'object', properties: {}, additionalProperties: false },
    handler: function (args) {
      checkArgs(args, [], []);
      return { policies: listPolicies(), default_policy: DEFAULT_POLICY_PACK, note: HONESTY };
    }
  },
  {
    name: 'rathor_evaluate_action',
    description: 'Evaluate one structured action request against a built-in policy pack. Returns the decision (ALLOW, REVIEW or DENY), the rule trace and canonical SHA-256 hashes.',
    inputSchema: {
      type: 'object',
      properties: {
        action: {
          type: 'object',
          description: 'The governance request: request_id, actor, action, resource, jurisdiction (strings) and policy_checks (object), optional payload (object).'
        },
        policy: { type: 'string', description: 'Built-in policy pack name. Default: default-governance.', enum: undefined }
      },
      required: ['action'],
      additionalProperties: false
    },
    handler: function (args) {
      args = checkArgs(args, ['action', 'policy'], ['action']);
      if (!isPlainObject(args.action)) throw toolError('action must be a JSON object (the governance request)');
      var pol = resolvePolicy(args.policy);
      var rec = lib.evaluate(args.action, pol.policy);
      return {
        decision: rec.decision,
        request_id: rec.request_id,
        policy: pol.name,
        policy_version: rec.policy_version,
        matched_rules: rec.trace.filter(function (t) { return t.result !== 'PASS'; }),
        trace: rec.trace,
        input_sha256: rec.input_sha256,
        decision_sha256: rec.decision_sha256,
        note: HONESTY
      };
    }
  },
  {
    name: 'rathor_verify_audit_bundle',
    description: 'Verify a Rathor.ai audit bundle directory (events.jsonl + manifest.json, optional signature.json). Optionally check a customer-held Ed25519 signature with verify_key_path (public key PEM only); set require_signature: true to fail closed when the signature is missing.',
    inputSchema: {
      type: 'object',
      properties: {
        bundle_dir: { type: 'string', description: 'Path to the audit bundle directory.' },
        verify_key_path: { type: 'string', description: 'Path to the Ed25519 public key PEM. Private key PEMs are rejected.' },
        require_signature: { type: 'boolean', description: 'Fail closed unless a valid signature.json and verify_key_path are present. Recommended whenever signatures are used, to guard against signature stripping.' }
      },
      required: ['bundle_dir'],
      additionalProperties: false
    },
    handler: function (args) {
      args = checkArgs(args, ['bundle_dir', 'verify_key_path', 'require_signature'], ['bundle_dir']);
      if ('require_signature' in args && typeof args.require_signature !== 'boolean') throw toolError('require_signature must be a boolean');
      if ('verify_key_path' in args && args.verify_key_path !== null && typeof args.verify_key_path !== 'string') throw toolError('verify_key_path must be a string path');
      var requireSig = args.require_signature === true;
      var dir = guardPath(args.bundle_dir, 'bundle_dir', false);
      var st;
      try { st = fs.statSync(dir); } catch (e) { throw toolError('bundle_dir does not exist or cannot be read: ' + args.bundle_dir); }
      if (!st.isDirectory()) throw toolError('bundle_dir is not a directory: ' + args.bundle_dir);
      var keyPath = null;
      if (typeof args.verify_key_path === 'string' && args.verify_key_path !== '') {
        keyPath = guardPath(args.verify_key_path, 'verify_key_path', true);
        checkReadableFile(keyPath, 'verify_key_path', true);
        rejectPrivateKeyPem(keyPath);
      }
      if (requireSig && !keyPath) throw toolError('require_signature is true but verify_key_path was not supplied (fail closed)');
      // Bundle-internal entries are checked individually: symlinks inside an allowed bundle
      // must not reach files outside RATHOR_MCP_ALLOW_ROOT, and non-regular files are refused.
      checkReadableFile(path.join(dir, 'events.jsonl'), 'bundle file events.jsonl', false);
      checkReadableFile(path.join(dir, 'manifest.json'), 'bundle file manifest.json', false);
      var sigPresent = checkReadableFile(path.join(dir, lib.SIGNATURE_FILE), 'bundle file signature.json', false);
      if (requireSig && !sigPresent) throw toolError('require_signature is true but the bundle has no signature.json (fail closed; possible signature stripping)');
      var b;
      try { b = lib.readBundleDir(dir); } catch (e) { throw toolError('cannot read bundle in bundle_dir: ' + e.message); }
      var res = lib.verifyBundle(b.eventsText, b.manifest, {});
      var sig = lib.verifySignature(dir, b.manifest, { verifyKey: keyPath, requireSignature: requireSig });
      var valid = res.valid && sig.valid;
      return {
        valid: valid,
        bundle_valid: res.valid,
        record_count: res.record_count,
        head_hash: res.head_hash,
        problems: res.problems,
        signature: {
          present: sigPresent,
          checked: sig.checked,
          valid: sig.checked ? sig.valid : null,
          public_key_sha256: sig.public_key_sha256 || null,
          problems: sig.problems,
          require_signature: requireSig
        },
        note: HONESTY + ' An Ed25519 signature shows integrity and attestation by the holder of the customer-held key only. Callers using signatures should pass require_signature: true to guard against signature stripping.'
      };
    }
  },
  {
    name: 'rathor_replay_demo',
    description: 'Run the deterministic built-in sample replay (3 synthetic requests) with an optional built-in policy pack in a temporary directory that is always removed. Returns head_hash, event_count and decision counts.',
    inputSchema: {
      type: 'object',
      properties: { policy: { type: 'string', description: 'Built-in policy pack name. Default: default-governance.' } },
      additionalProperties: false
    },
    handler: function (args) {
      args = checkArgs(args, ['policy'], []);
      var pol = resolvePolicy(args.policy);
      var data = JSON.parse(fs.readFileSync(FIXTURES, 'utf8'));
      var requests = Array.isArray(data) ? data : data.requests;
      var work = fs.mkdtempSync(path.join(os.tmpdir(), 'rathor-mcp-replay-'));
      try {
        var bundleDir = path.join(work, 'bundle');
        var b = lib.writeBundle(requests, bundleDir, pol.policy);
        var again = lib.buildBundle(requests, pol.policy);
        var rb = lib.readBundleDir(bundleDir);
        var v = lib.verifyBundle(rb.eventsText, rb.manifest, { policyVersions: [pol.policy.policy_version] });
        var counts = { ALLOW: 0, REVIEW: 0, DENY: 0 };
        requests.forEach(function (r) { var d = lib.evaluate(r, pol.policy).decision; counts[d] = (counts[d] || 0) + 1; });
        var deterministic = again.manifest.head_hash === b.manifest.head_hash && again.eventsText === b.eventsText;
        return {
          ok: v.valid && deterministic,
          policy: pol.name,
          policy_version: pol.policy.policy_version,
          head_hash: b.manifest.head_hash,
          event_count: b.manifest.record_count,
          decision_counts: counts,
          deterministic: deterministic,
          verified: v.valid,
          note: HONESTY
        };
      } finally {
        fs.rmSync(work, { recursive: true, force: true });
      }
    }
  },
  {
    name: 'export_bundle',
    description: 'Evaluate structured action requests (or the built-in 3-request sample) and export a verifiable RT-RECEIPT-v1 evidence bundle. Optional out_dir writes receipts.jsonl + manifest.json (confined to RATHOR_MCP_ALLOW_ROOT when set).',
    inputSchema: {
      type: 'object',
      properties: {
        requests: {
          type: 'array',
          description: 'Optional list of governance action requests. Defaults to built-in synthetic sample requests.',
          items: { type: 'object' }
        },
        policy: { type: 'string', description: 'Built-in policy pack name. Default: default-governance.' },
        out_dir: { type: 'string', description: 'Optional directory path to write receipts.jsonl and manifest.json.' }
      },
      additionalProperties: false
    },
    handler: function (args) {
      args = checkArgs(args, ['requests', 'policy', 'out_dir'], []);
      var pol = resolvePolicy(args.policy);
      var reqs;
      if (args.requests !== undefined) {
        if (!Array.isArray(args.requests) || args.requests.length === 0) {
          throw toolError('requests must be a non-empty array of governance request objects');
        }
        reqs = args.requests;
      } else {
        var data = JSON.parse(fs.readFileSync(FIXTURES, 'utf8'));
        reqs = Array.isArray(data) ? data : data.requests;
      }
      var writtenDir = null;
      if (args.out_dir !== undefined && args.out_dir !== null && args.out_dir !== '') {
        writtenDir = guardPath(args.out_dir, 'out_dir', false);
      }
      var entries = reqs.map(function (r, idx) {
        if (!isPlainObject(r)) throw toolError('requests[' + idx + '] must be a JSON object');
        var rec = lib.evaluate(r, pol.policy);
        return {
          source: 'foundry-adapter',
          receipt_id: rec.request_id || ('export-' + (idx + 1)),
          timestamp_utc: '2026-12-26T00:00:00Z',
          actor: String(r.actor || 'mcp-caller'),
          action: String(r.action || 'evaluate'),
          verdict: rec.decision,
          policy_version: rec.policy_version,
          reason_codes: rec.trace.filter(function (t) { return t.result !== 'PASS'; }).map(function (t) { return t.rule; }),
          payload_sha256: rec.input_sha256,
          engine_record: { decision_sha256: rec.decision_sha256, policy: pol.name }
        };
      });
      var built = rathorVerify.buildRtReceiptBundle(entries, writtenDir);
      var v = rathorVerify.verifyRtReceiptJsonl(built.receiptsText, built.manifest);
      return {
        ok: v.ok,
        format: 'RT-RECEIPT-v1',
        policy: pol.name,
        policy_version: pol.policy.policy_version,
        event_count: built.manifest.event_count,
        head_hash: built.manifest.head_hash,
        sources: built.manifest.sources,
        manifest: built.manifest,
        receipts_jsonl: built.receiptsText,
        written_dir: writtenDir,
        verified: v.ok,
        note: HONESTY
      };
    }
  },
  {
    name: 'council_review',
    description: 'Run a deterministic offline council governance vote and admission check (admission block is final). Emits a verifiable RT-RECEIPT-v1 receipt.',
    inputSchema: {
      type: 'object',
      properties: {
        proposal_id: { type: 'string', description: 'Unique proposal identifier.' },
        title: { type: 'string', description: 'Short proposal title.' },
        risk_tier: { type: 'string', enum: ['low', 'medium', 'high', 'critical'], description: 'Proposal risk tier.' },
        mercy_score: { type: 'number', description: 'Normalized mercy alignment score in [0.0, 1.0].' },
        admission_blocked: { type: 'boolean', description: 'When true, Layer 0 admission block is final and forces BLOCK.' }
      },
      required: ['proposal_id', 'title', 'risk_tier', 'mercy_score'],
      additionalProperties: false
    },
    handler: function (args) {
      args = checkArgs(args, ['proposal_id', 'title', 'risk_tier', 'mercy_score', 'admission_blocked'], ['proposal_id', 'title', 'risk_tier', 'mercy_score']);
      if (typeof args.proposal_id !== 'string' || !args.proposal_id.trim()) throw toolError('proposal_id must be a non-empty string');
      if (typeof args.title !== 'string' || !args.title.trim()) throw toolError('title must be a non-empty string');
      if (['low', 'medium', 'high', 'critical'].indexOf(args.risk_tier) === -1) throw toolError('risk_tier must be low, medium, high, or critical');
      if (typeof args.mercy_score !== 'number' || Number.isNaN(args.mercy_score) || args.mercy_score < 0 || args.mercy_score > 1) {
        throw toolError('mercy_score must be a number in [0, 1]');
      }
      var admissionBlocked = args.admission_blocked === true;
      var thresholds = [
        { seat: 'MercySteward', min_mercy: 0.65, max_risk: 'high' },
        { seat: 'SafetySentinel', min_mercy: 0.70, max_risk: 'medium' },
        { seat: 'LegalGuardian', min_mercy: 0.60, max_risk: 'high' },
        { seat: 'AuditClerk', min_mercy: 0.55, max_risk: 'high' },
        { seat: 'SystemsArchitect', min_mercy: 0.50, max_risk: 'high' }
      ];
      var riskRank = { low: 1, medium: 2, high: 3, critical: 4 };
      var votes = thresholds.map(function (s) {
        var approve = !admissionBlocked && args.mercy_score >= s.min_mercy && riskRank[args.risk_tier] <= riskRank[s.max_risk];
        return { seat: s.seat, vote: approve ? 'APPROVE' : 'BLOCK' };
      });
      var approveCount = votes.filter(function (v) { return v.vote === 'APPROVE'; }).length;
      var verdict;
      var reasonCodes = [];
      if (admissionBlocked || args.risk_tier === 'critical' || args.mercy_score < 0.5) {
        verdict = 'BLOCK';
        if (admissionBlocked) reasonCodes.push('ADMISSION_BLOCK_FINAL');
        if (args.risk_tier === 'critical') reasonCodes.push('CRITICAL_RISK_TIER');
        if (args.mercy_score < 0.5) reasonCodes.push('MERCY_BELOW_FLOOR');
      } else if (approveCount >= 4) {
        verdict = 'ADMIT';
      } else {
        verdict = 'REVIEW';
        reasonCodes.push('QUORUM_BELOW_SUPERMAJORITY');
      }
      var built = rathorVerify.buildRtReceiptBundle([{
        source: 'council',
        receipt_id: 'council-' + args.proposal_id,
        timestamp_utc: '2026-12-26T00:00:00Z',
        actor: 'rathor-council',
        action: 'council_review:' + args.proposal_id,
        verdict: verdict,
        policy_version: 'council-policy-1',
        reason_codes: reasonCodes,
        engine_record: {
          proposal_id: args.proposal_id,
          title: args.title,
          risk_tier: args.risk_tier,
          mercy_score: args.mercy_score,
          admission_block_final: admissionBlocked,
          approve_count: approveCount,
          seat_count: votes.length,
          votes: votes
        }
      }], null);
      var receipt = JSON.parse(built.receiptsText.trim());
      return {
        ok: true,
        proposal_id: args.proposal_id,
        verdict: verdict,
        admission_block_final: admissionBlocked,
        approve_count: approveCount,
        seat_count: votes.length,
        votes: votes,
        reason_codes: reasonCodes,
        receipt: receipt,
        head_hash: built.manifest.head_hash,
        note: HONESTY
      };
    }
  },
  {
    name: 'innovate_lock',
    description: 'Run an offline INNOVATE-LOCK-1 packet check (base_ideas <= 40, Cap-of-3 seeds, claim-tier anchor gate, banned-overclaim precheck, name collision check, and recycler ledger summary).',
    inputSchema: {
      type: 'object',
      properties: {
        project: { type: 'string', description: 'Project or volume identifier.' },
        base_ideas: { type: 'array', items: { type: 'string' }, description: 'Up to 40 harvested base ideas.' },
        seeds: {
          type: 'array',
          description: 'Up to 3 synthesized Cap-of-3 seeds ({ title, claim_tier, source_anchor?, summary? }).',
          items: { type: 'object' }
        },
        names: { type: 'array', items: { type: 'string' }, description: 'Optional candidate names to screen.' }
      },
      required: ['project', 'base_ideas', 'seeds'],
      additionalProperties: false
    },
    handler: function (args) {
      args = checkArgs(args, ['project', 'base_ideas', 'seeds', 'names'], ['project', 'base_ideas', 'seeds']);
      if (typeof args.project !== 'string' || !args.project.trim()) throw toolError('project must be a non-empty string');
      if (!Array.isArray(args.base_ideas) || args.base_ideas.length === 0 || args.base_ideas.length > innovateLock.MAX_BASE_IDEAS) {
        throw toolError('base_ideas must contain 1..' + innovateLock.MAX_BASE_IDEAS + ' items');
      }
      if (!Array.isArray(args.seeds) || args.seeds.length === 0 || args.seeds.length > 3) {
        throw toolError('seeds must contain 1..3 Cap-of-3 items');
      }
      var BANNED = new RegExp('\\b(' + [['A','GI'],['A','SI'],['A','GSi'],['ONE ','Organism'],['sur','passing'],['Esa','check'],['Lean-','verified']].map(function (p) { return p.join(''); }).join('|') + ')\\b', 'i');
      var failures = [];
      var normalizedSeeds = args.seeds.map(function (s, idx) {
        if (!isPlainObject(s)) throw toolError('seeds[' + idx + '] must be an object');
        return {
          rank: idx + 1,
          title: String(s.title || ''),
          claim_tier: String(s.claim_tier || 'idea'),
          source_anchor: s.source_anchor || null,
          summary: String(s.summary || '')
        };
      });
      // Claim-tier gate + banned overclaim precheck
      normalizedSeeds.forEach(function (s) {
        if (!s.title.trim()) failures.push('seed #' + s.rank + ': empty title');
        if (s.claim_tier === 'idea' && (!s.source_anchor || !String(s.source_anchor).trim())) {
          failures.push('seed #' + s.rank + ': idea-tier seed missing cited source_anchor');
        }
        var combined = s.title + ' ' + s.summary;
        if (BANNED.test(combined)) {
          failures.push('seed #' + s.rank + ': contains banned overclaim marker');
        }
      });
      var names = Array.isArray(args.names) ? args.names : [];
      var seenNames = {};
      names.forEach(function (n) {
        var norm = String(n || '').trim().toLowerCase();
        if (!norm) failures.push('name_screen: empty candidate name');
        else if (seenNames[norm]) failures.push('name_screen: duplicate name ' + n);
        else seenNames[norm] = true;
      });
      var carriedForward = Math.max(0, args.base_ideas.length - normalizedSeeds.length);
      var packet = {
        schema: innovateLock.PACKET_SCHEMA,
        project: args.project.trim(),
        base_idea_count: args.base_ideas.length,
        seed_count: normalizedSeeds.length,
        seeds: normalizedSeeds,
        name_screen: { checked: names.length, passed: !failures.some(function (f) { return f.indexOf('name_screen:') === 0; }) },
        recycler_summary: { carried_forward_count: carriedForward },
        passed: failures.length === 0,
        failures: failures
      };
      packet.packet_sha256 = rathorVerify.sha256(rathorVerify.canonical(packet));
      return {
        ok: packet.passed,
        packet: packet,
        note: HONESTY
      };
    }
  },
  {
    name: 'dogfood_audit',
    description: 'Run the deterministic offline Rathor.ai self-audit (RATHORAI-DOGFOOD-1) using the Node self-audit stages, and return the verified RT-RECEIPT-v1 summary, stage results and head_hash. Writes only to a temporary directory that is removed.',
    inputSchema: {
      type: 'object',
      properties: {
        timestamp_utc: { type: 'string', description: 'Optional fixed ISO-8601 UTC timestamp for byte-identical receipts (default 2026-12-26T00:00:00Z).' }
      },
      additionalProperties: false
    },
    handler: function (args) {
      args = checkArgs(args, ['timestamp_utc'], []);
      var cliArgs = [path.join(REPO_ROOT, 'tools', 'dogfood', 'cli.js'), '--no-rust', '--json'];
      if (args.timestamp_utc !== undefined) {
        if (typeof args.timestamp_utc !== 'string' || Number.isNaN(Date.parse(args.timestamp_utc))) throw toolError('timestamp_utc must be an ISO-8601 UTC string');
        // Wave O (O2): reject non-strict ISO-8601 UTC values with a clear error before invoking the dogfood CLI.
        if (!isStrictIso8601Utc(args.timestamp_utc)) throw toolError('timestamp_utc must be a strict ISO-8601 UTC string with a real calendar date (e.g. 2026-12-26T00:00:00Z): ' + args.timestamp_utc);
        cliArgs.push('--timestamp', args.timestamp_utc);
      }
      var tmp = fs.mkdtempSync(path.join(os.tmpdir(), 'rathor-mcp-dogfood-'));
      try {
        cliArgs.push('--out', tmp);
        var res = cp.spawnSync(process.execPath, cliArgs, { cwd: REPO_ROOT, encoding: 'utf8', timeout: 240000, maxBuffer: 16 * 1024 * 1024 });
        var report;
        try { report = JSON.parse(res.stdout); } catch (e) { throw toolError('dogfood self-audit produced no JSON report');
        }
        var manifest = JSON.parse(fs.readFileSync(path.join(tmp, 'manifest.json'), 'utf8'));
        var verified = rathorVerify.verifyTarget(tmp, {});
        var sbomSt = (report.stages || []).find(function (st) { return st.name === 'sbom_lockfile_audit'; });
        var fuzzSt = (report.stages || []).find(function (st) { return st.name === 'fuzz_regression_suites'; });
        var benchSt = (report.stages || []).find(function (st) { return st.name === 'bench_baseline_tolerance_check'; });
        return {
          ok: Boolean(report.ok) && Boolean(verified.ok),
          mode: 'node',
          schema: manifest.schema,
          bundle_type: manifest.bundle_type,
          head_hash: manifest.head_hash,
          event_count: manifest.event_count,
          stages_passed: report.stages_passed,
          stages_total: report.stages_total,
          stages: (report.stages || []).map(function (st) { return { name: st.name, passed: Boolean(st.passed) }; }),
          sbom_third_party_license_audit: (sbomSt && sbomSt.engine_record && sbomSt.engine_record.third_party_license_audit) || null,
          fuzz_total_cases: (fuzzSt && fuzzSt.engine_record && fuzzSt.engine_record.total_cases) || 0,
          fuzz_suites_passed: (fuzzSt && fuzzSt.engine_record && fuzzSt.engine_record.suites_passed) || 0,
          fuzz_suites_total: (fuzzSt && fuzzSt.engine_record && fuzzSt.engine_record.suites_total) || 0,
          bench_baseline_runner_profile: (benchSt && benchSt.engine_record && benchSt.engine_record.baseline_runner_profile) || null,
          bench_tolerance_sources: (benchSt && benchSt.engine_record && benchSt.engine_record.tolerance_sources) || [],
          verified: Boolean(verified.ok),
          verify_errors: verified.errors || []
        };
      } finally {
        fs.rmSync(tmp, { recursive: true, force: true });
      }
    }
  },
  {
    name: 'sbom_audit',
    description: 'Run the offline CycloneDX 1.5 SBOM + lockfile audit and the deny.toml workspace license cross-check for this repository. Returns component counts, license counts and pass/fail status.',
    inputSchema: {
      type: 'object',
      properties: {
        timestamp_utc: { type: 'string', description: 'Optional fixed ISO-8601 UTC timestamp for a byte-identical SBOM (default 1970-01-01T00:00:00Z).' }
      },
      additionalProperties: false
    },
    handler: function (args) {
      args = checkArgs(args, ['timestamp_utc'], []);
      var ts = '1970-01-01T00:00:00Z';
      if (args.timestamp_utc !== undefined) {
        if (typeof args.timestamp_utc !== 'string' || Number.isNaN(Date.parse(args.timestamp_utc))) throw toolError('timestamp_utc must be an ISO-8601 UTC string');
        // Wave O (O1): strict ISO-8601 UTC calendar validation, matching the rathor sbom CLI.
        if (!isStrictIso8601Utc(args.timestamp_utc)) throw toolError('timestamp_utc must be a strict ISO-8601 UTC string with a real calendar date (e.g. 2026-12-26T00:00:00Z): ' + args.timestamp_utc);
        ts = args.timestamp_utc;
      }
      var res = sbomLib.auditAndBuildSbom(REPO_ROOT, { timestampUtc: ts, checkVendoredSync: true, strictExtra: true });
      var la = res.license_audit || {};
      var tp = res.third_party_license_audit || {};
      return {
        ok: Boolean(res.ok),
        status: res.ok ? 'PASS' : 'FAIL',
        format: 'CycloneDX-1.5',
        component_count: res.component_count,
        cargo_count: res.cargo_count,
        npm_count: res.npm_count,
        sbom_sha256: res.sbom_sha256,
        license_audit: {
          checked: Boolean(la.checked),
          ok: Boolean(la.ok),
          deny_toml_allow_count: (la.allowed_licenses || []).length,
          deny_toml_deny_count: (la.denied_licenses || []).length,
          workspace_crate_count: la.crate_count || 0,
          allowed_count: la.allowed_count || 0,
          first_party_source_available_count: la.first_party_count || 0,
          disallowed_count: la.disallowed_count || 0,
          missing_count: la.missing_count || 0
        },
        third_party_license_audit: {
          checked: Boolean(tp.checked),
          ok: Boolean(tp.ok),
          dependency_count: tp.dependency_count || 0,
          allowed_count: tp.allowed_count || 0,
          denied_count: tp.denied_count || 0,
          not_in_allow_list_count: tp.not_in_allow_list_count || 0,
          unknown_count: tp.unknown_count || 0,
          cargo_registry_cache_found: Boolean(tp.cargo_registry_cache_found),
          vendored_license_lock_found: Boolean(tp.vendored_license_lock_found),
          vendored_sync: tp.vendored_sync || { checked: false, ok: true, missing_entries: [], checksum_mismatches: [], extra_entries: [] },
          license_sources: tp.license_sources || {}
        },
        errors: res.errors,
        warnings: res.warnings
      };
    }
  }
];
TOOLS.forEach(function (t) {
  if (t.inputSchema.properties && 'policy' in t.inputSchema.properties) {
    t.inputSchema.properties.policy.enum = ['default-governance', 'canadian-residency', 'strict-safety'];
  }
});

function toolList() {
  return TOOLS.map(function (t) { return { name: t.name, description: t.description, inputSchema: t.inputSchema }; });
}

function findTool(name) {
  for (var i = 0; i < TOOLS.length; i++) if (TOOLS[i].name === name) return TOOLS[i];
  return null;
}

function toolResult(obj, isError) {
  return { content: [{ type: 'text', text: JSON.stringify(obj, null, 2) }], isError: !!isError };
}

/* ---------- JSON-RPC dispatch ---------- */

function handleRequest(msg) {
  var method = msg.method;
  var params = msg.params;
  switch (method) {
    case 'initialize': {
      var requested = isPlainObject(params) && typeof params.protocolVersion === 'string' ? params.protocolVersion : null;
      return {
        protocolVersion: requested && SUPPORTED_PROTOCOL_VERSIONS.indexOf(requested) !== -1 ? requested : PROTOCOL_VERSION,
        capabilities: { tools: {} },
        serverInfo: { name: SERVER_NAME, version: SERVER_VERSION },
        instructions: 'Rathor.ai local governance tools. ' + HONESTY
      };
    }
    case 'ping':
      return {};
    case 'tools/list':
      if (params !== undefined && params !== null && !isPlainObject(params)) throw rpcError(-32602, 'Invalid params: params must be an object');
      return { tools: toolList() };
    case 'tools/call': {
      if (!isPlainObject(params)) throw rpcError(-32602, 'Invalid params: params must be an object');
      if (typeof params.name !== 'string') throw rpcError(-32602, 'Invalid params: name must be a string');
      if (params.arguments !== undefined && params.arguments !== null && !isPlainObject(params.arguments)) {
        throw rpcError(-32602, 'Invalid params: arguments must be an object');
      }
      var tool = findTool(params.name);
      if (!tool) throw rpcError(-32602, 'Invalid params: unknown tool: ' + params.name);
      try {
        return toolResult(tool.handler(params.arguments || {}), false);
      } catch (e) {
        if (e && e.toolError) return toolResult({ error: e.message }, true);
        process.stderr.write('rathor-mcp: internal tool error in ' + tool.name + ': ' + (e && e.message) + '\n');
        return toolResult({ error: 'internal tool error' }, true);
      }
    }
    default:
      if (typeof method === 'string' && method.indexOf('notifications/') === 0) return undefined;
      throw rpcError(-32601, 'Method not found: ' + String(method));
  }
}

/* Handle one parsed message object, or a raw line string. Returns a response object,
   or null when no response should be sent (notifications). Synchronous. */
function handleMessage(input) {
  var msg = input;
  if (typeof input === 'string' || Buffer.isBuffer(input)) {
    try { msg = JSON.parse(String(input)); } catch (e) {
      return { jsonrpc: '2.0', id: null, error: rpcError(-32700, 'Parse error') };
    }
  }
  if (Array.isArray(msg)) return { jsonrpc: '2.0', id: null, error: rpcError(-32600, 'Invalid Request: batch requests are not supported') };
  if (!isPlainObject(msg)) return { jsonrpc: '2.0', id: null, error: rpcError(-32600, 'Invalid Request: message must be a JSON object') };
  var hasId = Object.prototype.hasOwnProperty.call(msg, 'id');
  var id = hasId ? msg.id : null;
  var idOk = !hasId || id === null || typeof id === 'string' || (typeof id === 'number' && isFinite(id));
  if (msg.jsonrpc !== '2.0' || typeof msg.method !== 'string' || !idOk) {
    return { jsonrpc: '2.0', id: idOk ? id : null, error: rpcError(-32600, 'Invalid Request') };
  }
  var isNotification = !hasId;
  if (isNotification) {
    // Notifications never get a response. notifications/initialized and notifications/cancelled are accepted silently.
    return null;
  }
  try {
    var result = handleRequest(msg);
    if (result === undefined) result = {};
    return { jsonrpc: '2.0', id: id, result: result };
  } catch (e) {
    if (e && typeof e.code === 'number' && typeof e.message === 'string' && !(e instanceof Error)) {
      return { jsonrpc: '2.0', id: id, error: e };
    }
    process.stderr.write('rathor-mcp: internal error: ' + (e && e.message) + '\n');
    return { jsonrpc: '2.0', id: id, error: rpcError(-32603, 'Internal error') };
  }
}

/* Newline-delimited framing with a hard 1 MiB per-frame cap. Oversized frames are
   discarded up to the next newline and answered with an error, so memory stays bounded. */
function startStdioServer(input, output) {
  input = input || process.stdin;
  output = output || process.stdout;
  var chunks = [];
  var size = 0;
  var dropping = false;
  var oversizedReported = false;

  function send(obj) { output.write(JSON.stringify(obj) + '\n'); }
  function frameError(code, message) { send({ jsonrpc: '2.0', id: null, error: rpcError(code, message) }); }

  function processLine(lineBuf) {
    var line = lineBuf.toString('utf8');
    if (line.charCodeAt(line.length - 1) === 13) line = line.slice(0, -1);
    if (line.trim() === '') return;
    var resp = handleMessage(line);
    if (resp) send(resp);
  }

  input.on('data', function (chunk) {
    var buf = Buffer.isBuffer(chunk) ? chunk : Buffer.from(chunk);
    var start = 0;
    while (start <= buf.length) {
      var nl = buf.indexOf(10, start);
      var end = nl === -1 ? buf.length : nl;
      var piece = buf.subarray(start, end);
      if (dropping) {
        if (nl === -1) return;
        dropping = false;
        oversizedReported = false;
      } else {
        if (size + piece.length > MAX_FRAME_BYTES) {
          chunks = []; size = 0;
          if (!oversizedReported) { frameError(-32600, 'Invalid Request: frame exceeds the 1 MiB limit'); oversizedReported = true; }
          if (nl === -1) { dropping = true; return; }
          oversizedReported = false;
        } else {
          if (piece.length) { chunks.push(piece); size += piece.length; }
          if (nl !== -1) {
            var lineBuf = chunks.length === 1 ? chunks[0] : Buffer.concat(chunks, size);
            chunks = []; size = 0;
            try { processLine(lineBuf); } catch (e) {
              process.stderr.write('rathor-mcp: internal error: ' + (e && e.message) + '\n');
              frameError(-32603, 'Internal error');
            }
          }
        }
      }
      if (nl === -1) return;
      start = nl + 1;
      if (start > buf.length) return;
    }
  });
  // A final frame without a trailing newline is processed when stdin closes.
  input.on('end', function () {
    if (dropping || size === 0) { chunks = []; size = 0; return; }
    var lineBuf = chunks.length === 1 ? chunks[0] : Buffer.concat(chunks, size);
    chunks = []; size = 0;
    try { processLine(lineBuf); } catch (e) {
      process.stderr.write('rathor-mcp: internal error: ' + (e && e.message) + '\n');
      frameError(-32603, 'Internal error');
    }
  });
  input.on('error', function (e) { process.stderr.write('rathor-mcp: stdin error: ' + e.message + '\n'); });
  return input;
}

if (require.main === module) {
  startStdioServer();
}

module.exports = {
  handleMessage: handleMessage,
  TOOLS: TOOLS,
  startStdioServer: startStdioServer,
  MAX_FRAME_BYTES: MAX_FRAME_BYTES,
  PROTOCOL_VERSION: PROTOCOL_VERSION
};
