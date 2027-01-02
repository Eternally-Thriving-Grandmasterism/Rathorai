#!/usr/bin/env node
'use strict';
/*
 * Tests for scripts/claim-and-secrets-sweep.js:
 * - Clean repo passes
 * - Seeded positive claim on a "not" line FAILS (proves narrowed negation filter)
 * - Seeded secret pattern outside allowlisted scanner fixtures FAILS
 * - Secret marker inside allowlisted fixtures/mercy-security/ PASSES
 */
var fs = require('fs');
var os = require('os');
var path = require('path');
var cp = require('child_process');

var SWEEP = path.resolve(__dirname, '../scripts/claim-and-secrets-sweep.js');
var passed = 0;
var failed = 0;

function ok(cond, msg) {
  if (cond) { passed += 1; console.log('  PASS: ' + msg); }
  else { failed += 1; console.error('  FAIL: ' + msg); }
}

function runSweep(rootDir) {
  var args = rootDir ? [SWEEP, '--root', rootDir] : [SWEEP];
  return cp.spawnSync(process.execPath, args, { encoding: 'utf8' });
}

console.log('=== Claim-Discipline & Secrets Sweep Tests ===');

var rRepo = runSweep(null);
ok(rRepo.status === 0 && rRepo.stdout.indexOf('PASS:') !== -1, 'repository itself passes claim & secrets sweep');

var tmp = fs.mkdtempSync(path.join(os.tmpdir(), 'rathor-sweep-test-'));
try {
  /* Seeded positive claim on a line containing "not " must FAIL */
  var dir1 = path.join(tmp, 'seeded-claim');
  fs.mkdirSync(dir1, { recursive: true });
  fs.writeFileSync(path.join(dir1, 'README.md'), 'This is not a prototype; our engine achieves AGI today.\n');
  var r1 = runSweep(dir1);
  ok(r1.status === 1 && r1.stderr.indexOf('Prohibited claim') !== -1, 'catches seeded positive AGI claim on a "not" line');

  /* Seeded slogan must FAIL */
  var dir2 = path.join(tmp, 'seeded-slogan');
  fs.mkdirSync(dir2, { recursive: true });
  fs.writeFileSync(path.join(dir2, 'notes.md'), 'We are ONE Organism now.\n');
  var r2 = runSweep(dir2);
  ok(r2.status === 1 && r2.stderr.indexOf('slogan residue') !== -1, 'catches seeded slogan residue');

  /* Seeded private key header outside allowlist must FAIL */
  var dir3 = path.join(tmp, 'seeded-secret');
  fs.mkdirSync(dir3, { recursive: true });
  fs.writeFileSync(path.join(dir3, 'leaked.pem'), '-----BEGIN ' + 'RSA PRIVATE KEY-----\nfake\n');
  var r3 = runSweep(dir3);
  ok(r3.status === 1 && r3.stderr.indexOf('private-key-header') !== -1, 'catches private key header outside allowlist');

  /* Private key marker inside allowlisted fixtures/mercy-security/ must PASS */
  var dir4 = path.join(tmp, 'allowlisted-fixture');
  fs.mkdirSync(path.join(dir4, 'fixtures', 'mercy-security', 'blocked'), { recursive: true });
  fs.writeFileSync(path.join(dir4, 'fixtures', 'mercy-security', 'blocked', 'key.txt'), '-----BEGIN ' + 'PRIVATE KEY-----\nmarker\n');
  var r4 = runSweep(dir4);
  ok(r4.status === 0, 'allows scanner fixture markers under fixtures/mercy-security/');
  /* AGI-LOWER-I-1: exact lineage names with lowercase i, and the exact glossary sentence, PASS */
  var dir5 = path.join(tmp, 'lineage-names');
  fs.mkdirSync(dir5, { recursive: true });
  fs.writeFileSync(path.join(dir5, 'lineage.md'),
    'Earlier names: QSA-AGi and NEXi-AGi.\n' +
    'AGi (lowercase i) stands for Artificial Godly intelligence, the name of the earlier research lineage (QSA-AGi, NEXi-AGi). It is not a claim of AGI (artificial general intelligence).\n');
  var r5 = runSweep(dir5);
  ok(r5.status === 0, 'allows exact lineage names QSA-AGi / NEXi-AGi and the exact glossary sentence');

  /* AGI-LOWER-I-1: uppercase AGI claims still FAIL, even beside a lineage name or the definition */
  var dir6 = path.join(tmp, 'uppercase-agi');
  fs.mkdirSync(dir6, { recursive: true });
  fs.writeFileSync(path.join(dir6, 'claim.md'), 'NEXi-AGi achieved AGI.\n');
  var r6 = runSweep(dir6);
  ok(r6.status === 1 && r6.stderr.indexOf('Prohibited claim') !== -1, 'still catches uppercase "achieved AGI" beside a lineage name');
  fs.writeFileSync(path.join(dir6, 'claim.md'), 'Artificial Godly intelligence: Rathor.ai is AGI.\n');
  var r6b = runSweep(dir6);
  ok(r6b.status === 1 && r6b.stderr.indexOf('Prohibited claim') !== -1, 'still catches uppercase "is AGI" beside the definition');

  /* AGI-LOWER-I-1: a bare lowercase-i AGi with no lineage name and no definition still FAILS */
  var dir7 = path.join(tmp, 'bare-agi');
  fs.mkdirSync(dir7, { recursive: true });
  fs.writeFileSync(path.join(dir7, 'bare.md'), 'Our AGi runs everything.\n');
  var r7 = runSweep(dir7);
  ok(r7.status === 1 && r7.stderr.indexOf('Prohibited claim') !== -1, 'still catches a bare AGi with no definition');
  /* AGI-LOWER-I-1: naming the definition does not exempt the rest of the line */
  var dir8 = path.join(tmp, 'definition-remainder');
  fs.mkdirSync(dir8, { recursive: true });
  var remainderFails = [
    'NEXi-AGi is superintelligence.',
    'NEXi-AGi is superintelligence; claim discipline.',
    'Older generations like Quaternion Sentinel Architecture AGi.',
    'QSA-AGi: not a claim of AGI (artificial general intelligence)',
    'AGi (lowercase i) stands for Artificial Godly intelligence, the name of the earlier research lineage (QSA-AGi, NEXi-AGi). It is not a claim of AGI (artificial general intelligence). NEXi-AGi is superintelligence.',
    'Artificial Godly intelligence. Our AGi surpasses every model and is certified.',
    'Artificial Godly intelligence. Our AGi runs everything.',
    'AGi (lowercase i) stands for Artificial Godly intelligence. QSA-AGi surpasses every model.',
    'AGi (lowercase i) stands for Artificial Godly intelligence. NEXi-AGi is certified.',
    'QSA-AGi is certified.',
    'AGi (lowercase i) stands for Artificial Godly intelligence. Rathor.ai is the best in the world.',
    'AGi (lowercase i) stands for Artificial Godly intelligence. Rathor.ai is AGI.',
    'QSA-AGi is certified; claim discipline.',
    'The AGi, Artificial Godly intelligence, surpassed every benchmark.',
    'AGi (lowercase i) stands for Artificial Godly intelligence. It is not a claim of AGI (artificial general intelligence).',
    'AGi (lowercase i) stands for Artificial Godly intelligence, the name of the earlier research lineage (QSA-AGi, NEXi-AGi). It is not a claim of AGI (artificial general intelligence). Our AGi runs everything.',
    'AGi (lowercase i) stands for Artificial Godly intelligence, the name of the earlier research lineage (QSA-AGi, NEXi-AGi). It is not a claim of AGI (artificial general intelligence). It is the best in the world.',
    'AGi (lowercase i) stands for Artificial Godly intelligence, the name of the earlier research lineage (QSA-AGi, NEXi-AGi). It is not a claim of AGI (artificial general intelligence). NEXi-AGi is certified.',
    'XQSA-AGi is a lineage name.',
    'Other-QSA-AGi and QSA-AGi-based systems.',
    'NEXi-AGi is sentient.',
    'NEXi-AGi is conscious and self-aware.',
    'NEXi-AGi achieved general intelligence.',
    'NEXi-AGi is godlike intelligence.',
    'QSA-AGi is the leading system.',
    'AGi (lowercase i) stands for Artificial Godly intelligence, the name of the earlier research lineage (QSA-AGi, NEXi-AGi). It is not a claim of AGI (artificial general intelligence). Rathor.ai is conscious.',
  ];
  remainderFails.forEach(function (text) {
    fs.writeFileSync(path.join(dir8, 'claim.md'), text + '\n');
    var r8 = runSweep(dir8);
    ok(r8.status === 1 && r8.stderr.indexOf('Prohibited claim') !== -1, 'catches claims left after stripping: ' + text);
  });
  fs.writeFileSync(path.join(dir8, 'claim.md'), 'QSA-AGi is research software. Not certified.\n');
  var r8b = runSweep(dir8);
  ok(r8b.status === 0, 'allows an explicit denial of certification beside a lineage name');
} finally {
  fs.rmSync(tmp, { recursive: true, force: true });
}

console.log('\nClaim & secrets sweep tests: ' + passed + ' passed, ' + failed + ' failed');
if (failed > 0) process.exit(1);
