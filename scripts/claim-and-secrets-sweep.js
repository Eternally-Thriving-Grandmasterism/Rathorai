#!/usr/bin/env node
'use strict';
/*
 * RATHOR.AI™ Claim-Discipline & Secrets Sweep (zero external dependencies).
 * Used by both .github/workflows/ci.yml and scripts/verify.sh.
 * © 2026 Autonomicity Games Inc. | Author: Sherif (AlphaProMega) Botros
 */
var fs = require('fs');
var path = require('path');

var args = process.argv.slice(2);
var rootIdx = args.indexOf('--root');
var ROOT = rootIdx !== -1 && args[rootIdx + 1] ? path.resolve(args[rootIdx + 1]) : path.resolve(__dirname, '..');

var SKIP_DIRS = new Set(['.git', 'node_modules', 'target']);
var CLAIM_SKIP_FILES = new Set([
  'LICENSE',
  'LICENSE_CLARIFICATION.md',
  '.github/workflows/ci.yml',
  'scripts/claim-and-secrets-sweep.js',
  'tests/claim-and-secrets-sweep-1.test.js',
  'crates/fenca/src/lib.rs',
  'crates/fenca/tests/can_fail.rs'
]);
var SECRETS_ALLOWLIST_PREFIXES = [
  'fixtures/mercy-security/',
  'crates/mercy-security/src/',
  'crates/mercy-security/tests/',
  'scripts/claim-and-secrets-sweep.js',
  'tests/claim-and-secrets-sweep-1.test.js'
];

var SLOGAN_RE = new RegExp(['thunder loc', 'ked|one org', 'anism|unified org', 'anism'].join(''), 'i');
var SLOGAN_ALLOW_RE = /No AGI \/ ASI \/ AGSi|research \/ ambition labels|Ambition labels\. Not certification evidence/i;

var CLAIM_RE = new RegExp(['\\b(AG', 'I|AS', 'I|AGS', 'i)\\b|surpass', 'ing|Lean-ver', 'ified|RATHOR\\.AI®|Ra-Thor®'].join(''), 'i');

/* Narrowed negation/governance filter: only explicit phrases that directly negate or classify the term.
 * A positive claim on a line containing "not" (e.g. "This is not a toy; we built AGI") will FAIL. */
var CLAIM_ALLOW_RE = new RegExp([
  'No AGI \\/ ASI \\/ AGSi',
  'No Esacheck \\/ Lean-verified',
  'has no AGI claim',
  'has no RATHOR\\.AI®',
  'AGSi stays SURMISE',
  'not an AGSi warranty',
  'not[^.\\n]{0,65}AGSi warranty',
  'Refuse\\. Research label only',
  'AGSi warranty.*superintelligence',
  'Forbidden by the work pack',
  'research \\/ ambition labels',
  'research identity label',
  'is a research label',
  'Ambition labels\\. Not certification evidence',
  'claim discipline',
  'Claim inflation',
  'README AGSi voice',
  'Combined AGSi are \\*\\*not\\*\\* deliverables',
  '^- Combined AGSi (is demonstrated\\.|as a demonstrated capability)$',
  'demonstrate Combined AGSi\\.'
].join('|'), 'i');

/* AGI-LOWER-I-1 (Mate, Jan 1 2027, 7:37 PM ET: "AGi with lower case i is Artificial Godly intelligence."):
 * narrow, case-sensitive allowance. Only these exact tokens are set aside before the claim checks:
 * the lineage names "QSA-AGi" and "NEXi-AGi", and the exact glossary sentence from docs/LINEAGE.md. Every other check runs
 * on the rest of the line. A bare "AGi" is never excused because the definition appears on the same line.
 * Needs Council review. */
var AGI_GLOSSARY_SENTENCE = 'AGi (lowercase i) stands for Artificial Godly intelligence, the name of the earlier research lineage (QSA-AGi, NEXi-AGi). It is not a claim of AGI (artificial general intelligence).';
var AGI_LINEAGE_NAMES_RE = /(?<![A-Za-z0-9_-])(?:QSA-AGi|NEXi-AGi)(?![A-Za-z0-9_-])/g;
function stripAllowedAGi(line) {
  var parts = [];
  var from = 0;
  while (true) {
    var at = line.indexOf(AGI_GLOSSARY_SENTENCE, from);
    if (at === -1) break;
    var end = at + AGI_GLOSSARY_SENTENCE.length;
    var before = at > 0 ? line[at - 1] : '';
    var after = end < line.length ? line[end] : '';
    if (/[A-Za-z0-9_-]/.test(before) || /[A-Za-z0-9_-]/.test(after)) {
      parts.push(line.slice(from, end));
    } else {
      parts.push(line.slice(from, at));
      parts.push(null);
    }
    from = end;
  }
  parts.push(line.slice(from));
  return parts.map(function (part) {
    return part === null ? ' ' : part.replace(AGI_LINEAGE_NAMES_RE, ' ');
  }).join('');
}

/* Certification, superiority and superintelligence claims on a line that uses, or mentions, the AGi lineage or its definition.
 * Runs on what is left after stripping; line-wide claim allowances do not exempt these. */
var AGI_CONTEXT_RE = /Artificial Godly intelligence|\b(?:QSA-AGi|NEXi-AGi|Quaternion Sentinel Architecture AGi)\b/;
var AGI_EXTRA_CLAIM_RE = /\b(?:certified|certifies|certify|certification|conformant|surpass(?:es|ed|ing)?|outperforms?|outperformed|unrivalled|unrivaled|unparalleled|unbeatable|world[- ]class|best[- ]in[- ](?:class|the[- ]world)|state[- ]of[- ]the[- ]art|greatest|smartest|most (?:powerful|advanced|intelligent)|number one|the best|super[- ]?intelligen(?:ce|ces|t)|sentient|conscious|self[- ]aware|general[- ]intelligence|godlike|leading|guaranteed|officially[- ]approved|beats[- ]every)\b/gi;
/* Explicit negative wording is not a claim, e.g. "Not certified" or "No certification". */
function hasExtraAGiClaim(rest) {
  var m;
  AGI_EXTRA_CLAIM_RE.lastIndex = 0;
  while ((m = AGI_EXTRA_CLAIM_RE.exec(rest)) !== null) {
    var before = rest.slice(0, m.index);
    if (/\b(?:not|no|never|without)\s+(?:(?:a|an|any)\s+)?$/i.test(before)) continue;
    return true;
  }
  return false;
}

var SECRET_PATTERNS = [
  { name: 'private-key-header', re: /-----BEGIN (?:RSA |EC |DSA |OPENSSH |PGP )?PRIVATE KEY-----/ },
  { name: 'github-classic-token', re: /\bghp_[A-Za-z0-9]{36}\b/ },
  { name: 'github-fine-grained-token', re: /\bgithub_pat_[A-Za-z0-9_]{20,}\b/ },
  { name: 'aws-access-key-id', re: /\bAKIA[0-9A-Z]{16}\b/ },
  { name: 'slack-token', re: /\bxox[baprs]-[0-9A-Za-z-]{10,}\b/ }
];

function isBinary(buf) {
  var len = Math.min(buf.length, 4096);
  for (var i = 0; i < len; i++) {
    if (buf[i] === 0) return true;
  }
  return false;
}

function walk(dir, relBase, out) {
  var entries = fs.readdirSync(dir, { withFileTypes: true });
  entries.forEach(function (ent) {
    if (SKIP_DIRS.has(ent.name)) return;
    var full = path.join(dir, ent.name);
    var rel = relBase ? relBase + '/' + ent.name : ent.name;
    if (ent.isDirectory()) walk(full, rel, out);
    else if (ent.isFile()) out.push({ full: full, rel: rel });
  });
}

function isSecretsAllowlisted(rel) {
  return SECRETS_ALLOWLIST_PREFIXES.some(function (p) { return rel === p || rel.indexOf(p) === 0; });
}

var files = [];
walk(ROOT, '', files);

var sloganHits = [];
var claimHits = [];
var crateHits = [];
var secretHits = [];

files.forEach(function (f) {
  var buf;
  try { buf = fs.readFileSync(f.full); } catch (e) { return; }
  if (isBinary(buf)) return;
  var text = buf.toString('utf8');
  var lines = text.split(/\r?\n/);

  lines.forEach(function (line, idx) {
    var ln = idx + 1;
    if (!CLAIM_SKIP_FILES.has(f.rel)) {
      if (SLOGAN_RE.test(line) && !SLOGAN_ALLOW_RE.test(line)) {
        sloganHits.push(f.rel + ':' + ln + ': ' + line.trim());
      }
      var rest = stripAllowedAGi(line);
      var extraClaim = AGI_CONTEXT_RE.test(line) && hasExtraAGiClaim(rest);
      if ((CLAIM_RE.test(rest) && !CLAIM_ALLOW_RE.test(rest.trim())) || extraClaim) {
        claimHits.push(f.rel + ':' + ln + ': ' + line.trim());
      }
    }
    if ((f.rel === 'Cargo.toml' || f.rel.indexOf('crates/') === 0) && line.indexOf('agsi-eval-rg') !== -1) {
      crateHits.push(f.rel + ':' + ln + ': agsi-eval-rg reference');
    }
    if (f.rel.indexOf('crates/') === 0 && line.indexOf('post_quantum_signatures') !== -1) {
      crateHits.push(f.rel + ':' + ln + ': post_quantum_signatures stub');
    }
    if (!isSecretsAllowlisted(f.rel)) {
      SECRET_PATTERNS.forEach(function (sp) {
        if (sp.re.test(line)) {
          secretHits.push(f.rel + ':' + ln + ': [' + sp.name + ']');
        }
      });
    }
  });
});

var failed = false;
if (sloganHits.length) {
  console.error('FAIL: slogan residue found:');
  sloganHits.forEach(function (h) { console.error('  ' + h); });
  failed = true;
}
if (claimHits.length) {
  console.error('FAIL: Prohibited claim found:');
  claimHits.forEach(function (h) { console.error('  ' + h); });
  failed = true;
}
if (crateHits.length) {
  console.error('FAIL: Prohibited crate reference found:');
  crateHits.forEach(function (h) { console.error('  ' + h); });
  failed = true;
}
if (secretHits.length) {
  console.error('FAIL: Secret pattern found outside allowlisted scanner fixtures:');
  secretHits.forEach(function (h) { console.error('  ' + h); });
  failed = true;
}

if (failed) process.exit(1);
console.log('PASS: Claim-discipline & secrets sweep clean (' + files.length + ' files scanned).');
