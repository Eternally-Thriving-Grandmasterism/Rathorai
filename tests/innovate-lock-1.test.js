'use strict';

// Wave B3 + B4 end-to-end tests for INNOVATE-LOCK-1 packet tool + FENCA seed audit + Recycler Ledger
const assert = require('assert');
const fs = require('fs');
const os = require('os');
const path = require('path');
const { spawnSync } = require('child_process');

const repoRoot = path.resolve(__dirname, '..');
const cliPath = path.join(repoRoot, 'tools/innovate-lock/cli.js');
const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'innovate-lock-test-'));
let passed = 0;

function runCli(args) {
  return spawnSync(process.execPath, [cliPath, ...args], {
    cwd: repoRoot,
    encoding: 'utf8',
  });
}

function test(name, fn) {
  fn();
  passed += 1;
  console.log('  PASS:', name);
}

try {
  console.log('=== INNOVATE-LOCK-1 + FENCA seed audit test suite ===');

  const goodIdeasPath = path.join(tmpDir, 'good-ideas.json');
  fs.writeFileSync(goodIdeasPath, JSON.stringify({
    base_ideas: [
      { text: 'Audit hash-chained governance receipts across offline engines', sources: ['docs/integrations/rt-receipt-v1.md'], evidence: 'Unit-tested SHA-256 chain' },
      { text: 'Verify council votes never override a Layer 0 admission block', sources: ['crates/council/tests/decides.rs'], evidence: 'Deterministic vote simulator' },
      { text: 'Screen candidate character names for clean character-ness', sources: ['crates/innovations-generator/src/name_screen.rs'], evidence: 'Heuristic name checks' },
      { text: 'Carry cut high-signal beats forward into next volume ledger', sources: ['crates/idea-recycling/src/lib.rs'], evidence: 'Cap-of-40 recycler' },
      { text: 'Keep local reference fixtures synthetic and reproducible offline', sources: ['docs/DEMO-RUNBOOK.md'], evidence: 'Offline replay verified' },
    ],
  }, null, 2));

  test('produces deterministic PASS packet and recycler ledger on anchored ideas + passing name', () => {
    const out1 = path.join(tmpDir, 'out1');
    const out2 = path.join(tmpDir, 'out2');
    const r1 = runCli(['--project', 'vol1-issue2', '--ideas', goodIdeasPath, '--out', out1, '--names', 'Hesper', '--cast', 'Rathor,Grok', '--json']);
    const r2 = runCli(['--project', 'vol1-issue2', '--ideas', goodIdeasPath, '--out', out2, '--names', 'Hesper', '--cast', 'Rathor,Grok', '--json']);
    assert.strictEqual(r1.status, 0, 'expected exit 0: ' + r1.stderr + r1.stdout);
    assert.strictEqual(r2.status, 0);
    const p1 = JSON.parse(r1.stdout);
    const p2 = JSON.parse(r2.stdout);
    assert.strictEqual(p1.passed, true);
    assert.strictEqual(p1.packet_sha256, p2.packet_sha256, 'packet must be byte-for-byte deterministic');
    assert.ok(p1.seeds.length >= 1 && p1.seeds.length <= 3);
    assert.strictEqual(p1.claim_tier_gate.passed, true);
    assert.strictEqual(p1.fenca_audit.passed, true);
    assert.strictEqual(p1.screen_name.passed, true);
    assert.strictEqual(p1.screen_name.exit_code, 0);
    assert.strictEqual(p1.kill_test_log.length, p1.seeds.length);
    assert.strictEqual(p1.mercy_check.required, true);
    assert.ok(fs.existsSync(path.join(out1, 'packet.json')));
    const recycled = JSON.parse(fs.readFileSync(path.join(out1, 'recycled-next-ideas.json'), 'utf8'));
    assert.strictEqual(recycled.schema, 'INNOVATE-RECYCLER-LEDGER-1');
    assert.ok(Array.isArray(recycled.base_ideas));
  });

  test('rejects unanchored idea-tier seeds with non-zero exit', () => {
    const unanchoredPath = path.join(tmpDir, 'unanchored.json');
    fs.writeFileSync(unanchoredPath, JSON.stringify(['Unanchored speculative concept without any source']));
    const r = runCli(['--project', 'bad-tier', '--ideas', unanchoredPath, '--json']);
    assert.strictEqual(r.status, 1);
    const p = JSON.parse(r.stdout);
    assert.strictEqual(p.passed, false);
    assert.strictEqual(p.claim_tier_gate.passed, false);
    assert.ok(p.failures.some((f) => f.includes('claim_tier')));
  });

  test('FENCA pre-check flags banned overclaim marker in seed before kill_test', () => {
    const overclaimPath = path.join(tmpDir, 'overclaim.json');
    fs.writeFileSync(overclaimPath, JSON.stringify({
      base_ideas: [
        { text: 'Claim perfect valence across every synthetic seed without review', sources: ['synthetic-test-source'] },
      ],
    }));
    const r = runCli(['--project', 'fenca-fail', '--ideas', overclaimPath, '--json']);
    assert.strictEqual(r.status, 1);
    const p = JSON.parse(r.stdout);
    assert.strictEqual(p.passed, false);
    assert.strictEqual(p.fenca_audit.passed, false);
    assert.ok(p.fenca_audit.seed_reports.some((sr) => !sr.passed && sr.reasons.length > 0));
  });

  test('fails packet when candidate name fails screen-name', () => {
    const r = runCli(['--project', 'bad-name', '--ideas', goodIdeasPath, '--names', 'Coil', '--json']);
    assert.strictEqual(r.status, 1);
    const p = JSON.parse(r.stdout);
    assert.strictEqual(p.passed, false);
    assert.strictEqual(p.screen_name.passed, false);
    assert.strictEqual(p.screen_name.exit_code, 1);
  });

  test('rejects >40 base ideas and missing input file with non-zero exit', () => {
    const tooManyPath = path.join(tmpDir, 'too-many.json');
    const items = Array.from({ length: 41 }, (_, i) => ({ text: 'Idea ' + i, sources: ['src-' + i] }));
    fs.writeFileSync(tooManyPath, JSON.stringify(items));
    const r1 = runCli(['--project', 'cap40', '--ideas', tooManyPath]);
    assert.strictEqual(r1.status, 1);
    const r2 = runCli(['--project', 'missing', '--ideas', path.join(tmpDir, 'does-not-exist.json')]);
    assert.strictEqual(r2.status, 1);
  });

  console.log('ALL ' + passed + ' INNOVATE-LOCK-1 + FENCA tests PASSED.');
} finally {
  fs.rmSync(tmpDir, { recursive: true, force: true });
}
