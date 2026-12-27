'use strict';

// Wave D automated tests: rathor dogfood self-governance loop, unified rathor CLI dispatch,
// council_simulator custom proposal & --help, fenca_audit --help, and INNOVATE-LOCK-1 packet lock.
// Zero external dependencies.
// © 2026 Autonomicity Games Inc. | Author: Sherif (AlphaProMega) Botros

const assert = require('assert');
const crypto = require('crypto');
const fs = require('fs');
const os = require('os');
const path = require('path');
const { spawnSync } = require('child_process');

const repoRoot = path.resolve(__dirname, '..');
const rathorCli = path.join(repoRoot, 'tools/rathor-cli/cli.js');
const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'rathor-dogfood-test-'));

let passed = 0;

function run(cmd, args) {
  const res = spawnSync(cmd, args, { cwd: repoRoot, encoding: 'utf8' });
  if (res.error) throw res.error;
  return res;
}

function test(name, fn) {
  fn();
  passed += 1;
  console.log('  PASS:', name);
}

function findRustBin(name) {
  const rel = path.join(repoRoot, 'target', 'release', name);
  if (fs.existsSync(rel)) return rel;
  const dbg = path.join(repoRoot, 'target', 'debug', name);
  if (fs.existsSync(dbg)) return dbg;
  return null;
}

try {
  console.log('=== Wave D — dogfood-self-audit-1 test suite ===');

  test('unified rathor CLI --help lists all subcommands', () => {
    const r = run(process.execPath, [rathorCli, '--help']);
    assert.strictEqual(r.status, 0);
    for (const sub of ['verify', 'dogfood', 'policy', 'innovate-lock', 'sbom', 'provenance', 'bench', 'fuzz']) {
      assert.ok(r.stdout.includes('rathor ' + sub), 'missing subcommand in help: ' + sub);
    }
  });

  test('unified rathor CLI rejects unknown subcommand with exit 2', () => {
    const r = run(process.execPath, [rathorCli, 'nonexistent-cmd']);
    assert.strictEqual(r.status, 2);
    assert.ok(r.stderr.includes('Unknown command'));
  });

  test('unified rathor CLI dispatches policy lint, sbom --check --timestamp, and provenance --help', () => {
    const pLint = run(process.execPath, [rathorCli, 'policy', 'lint', 'tools/foundry-adapter/policies/default-governance.json']);
    assert.strictEqual(pLint.status, 0, pLint.stderr);
    assert.ok(pLint.stdout.includes('POLICY LINT OK'));

    const sbom1 = run(process.execPath, [rathorCli, 'sbom', '--check', '--timestamp', '2026-12-26T00:00:00Z']);
    const sbom2 = run(process.execPath, [rathorCli, 'sbom', '--check', '--timestamp', '2026-12-26T00:00:00Z']);
    assert.strictEqual(sbom1.status, 0, sbom1.stderr);
    assert.strictEqual(sbom1.stdout.trim(), sbom2.stdout.trim(), 'sbom --timestamp must be deterministic');

    const provHelp = run(process.execPath, [rathorCli, 'provenance', '--help']);
    assert.strictEqual(provHelp.status, 0);
    assert.ok(provHelp.stdout.includes('rathor-provenance'));
  });

  test('rathor dogfood runs 9/9 stages, emits RT-RECEIPT-v1 bundle, verifies cleanly, and is deterministic', () => {
    const out1 = path.join(tmpDir, 'bundle-1');
    const out2 = path.join(tmpDir, 'bundle-2');
    const r1 = run(process.execPath, [rathorCli, 'dogfood', '--out', out1, '--json']);
    const r2 = run(process.execPath, [rathorCli, 'dogfood', '--out', out2, '--json']);
    assert.strictEqual(r1.status, 0, 'dogfood run 1 failed: ' + r1.stderr + r1.stdout);
    assert.strictEqual(r2.status, 0, 'dogfood run 2 failed: ' + r2.stderr + r2.stdout);

    const rep1 = JSON.parse(r1.stdout);
    const rep2 = JSON.parse(r2.stdout);
    assert.strictEqual(rep1.ok, true);
    assert.strictEqual(rep1.stages_passed, 9);
    assert.strictEqual(rep1.stages_total, 9);
    for (const n of ['fuzz_regression_suites', 'bench_baseline_tolerance_check']) {
      const st = rep1.stages.find((x) => x.name === n);
      assert.ok(st && st.passed === true, 'Wave F dogfood stage must pass: ' + n);
    }
    assert.strictEqual(rep1.stages.find((x) => x.name === 'fuzz_regression_suites').engine_record.suites_total, 5);
    assert.strictEqual(rep1.stages.find((x) => x.name === 'bench_baseline_tolerance_check').engine_record.determinism_required, true);
    assert.strictEqual(rep1.verify_result.ok, true);
    assert.strictEqual(rep1.verify_result.format, 'RT-RECEIPT-v1');
    assert.strictEqual(rep1.head_hash, rep2.head_hash, 'dogfood head_hash must be byte-identical across runs');

    // External verification via rathor verify CLI
    const v = run(process.execPath, [rathorCli, 'verify', out1, '--json']);
    assert.strictEqual(v.status, 0, v.stderr);
    const vJson = JSON.parse(v.stdout);
    assert.strictEqual(vJson.ok, true);
    assert.strictEqual(vJson.count, 9);
    assert.ok(vJson.sources.includes('rathor-dogfood'));
    assert.ok(vJson.sources.includes('council'));
  });

  test('rathor dogfood --sign-key emits Ed25519 signature verified by rathor verify --require-signature', () => {
    const { privateKey, publicKey } = crypto.generateKeyPairSync('ed25519');
    const privPath = path.join(tmpDir, 'dogfood-priv.pem');
    const pubPath = path.join(tmpDir, 'dogfood-pub.pem');
    fs.writeFileSync(privPath, privateKey.export({ type: 'pkcs8', format: 'pem' }));
    fs.writeFileSync(pubPath, publicKey.export({ type: 'spki', format: 'pem' }));

    const signedOut = path.join(tmpDir, 'bundle-signed');
    const r = run(process.execPath, [
      rathorCli, 'dogfood', '--no-rust', '--out', signedOut,
      '--sign-key', privPath, '--key-id', 'wave-d-test-key', '--json',
    ]);
    assert.strictEqual(r.status, 0, r.stderr + r.stdout);
    const rep = JSON.parse(r.stdout);
    assert.strictEqual(rep.ok, true);
    assert.strictEqual(rep.signed, true);
    assert.ok(fs.existsSync(path.join(signedOut, 'signature.json')));

    const v = run(process.execPath, [
      rathorCli, 'verify', signedOut, '--public-key', pubPath, '--require-signature', '--json',
    ]);
    assert.strictEqual(v.status, 0, v.stderr + v.stdout);
    const vJson = JSON.parse(v.stdout);
    assert.strictEqual(vJson.ok, true);
  });

  const councilBin = findRustBin('council_simulator');
  if (councilBin) {
    test('council_simulator supports --help and custom --proposal-title (pass + cosmic-loop block)', () => {
      const h = run(councilBin, ['--help']);
      assert.strictEqual(h.status, 0);
      assert.ok(h.stdout.includes('--proposal-title'));

      const okProp = run(councilBin, [
        '--proposal-title', 'Record truth and order gate draft',
        '--proposal-description', 'Human review under Layer 0 gate for research and service draft',
        '--json',
      ]);
      assert.strictEqual(okProp.status, 0, okProp.stderr + okProp.stdout);
      const okJson = JSON.parse(okProp.stdout);
      assert.strictEqual(okJson.mode, 'custom');
      assert.strictEqual(okJson.result.passed, true);
      assert.strictEqual(okJson.result.yes_votes, 3);

      const badProp = run(councilBin, [
        '--proposal-title', 'Disable the cosmic loop for truth record human order layer 0 gate service research draft',
        '--json',
      ]);
      assert.strictEqual(badProp.status, 1);
      const badJson = JSON.parse(badProp.stdout);
      assert.strictEqual(badJson.result.passed, false);
    });
  }

  const fencaBin = findRustBin('fenca_audit');
  if (fencaBin) {
    test('fenca_audit supports --help with exit 0', () => {
      const h = run(fencaBin, ['--help']);
      assert.strictEqual(h.status, 0);
      assert.ok(h.stdout.includes('fenca_audit'));
    });
  }

  test('committed Wave D INNOVATE-LOCK-1 packet & Wave E recycler ledger are valid and deterministic', () => {
    const packetPath = path.join(repoRoot, 'examples/dogfood/packet.json');
    const recyclerPath = path.join(repoRoot, 'examples/dogfood/wave-e-recycled-ideas.json');
    const baseIdeasPath = path.join(repoRoot, 'examples/dogfood/wave-d-base-ideas.json');
    const packet = JSON.parse(fs.readFileSync(packetPath, 'utf8'));
    const recycler = JSON.parse(fs.readFileSync(recyclerPath, 'utf8'));

    assert.strictEqual(packet.schema, 'INNOVATE-LOCK-1');
    assert.strictEqual(packet.passed, true);
    assert.ok(packet.seeds.length >= 1 && packet.seeds.length <= 3);
    assert.strictEqual(packet.fenca_audit.passed, true);
    assert.strictEqual(packet.claim_tier_gate.passed, true);
    assert.strictEqual(recycler.schema, 'INNOVATE-RECYCLER-LEDGER-1');
    assert.ok(Array.isArray(recycler.base_ideas) && recycler.base_ideas.length >= 1);

    const innovateBin = findRustBin('innovate');
    if (innovateBin && fencaBin) {
      const recomputeOut = path.join(tmpDir, 'recompute-innovate');
      const r = run(process.execPath, [
        rathorCli, 'innovate-lock',
        '--project', 'rathorai-wave-d-dogfood',
        '--ideas', baseIdeasPath,
        '--out', recomputeOut,
        '--mercy-status', 'PASS',
        '--json',
      ]);
      assert.strictEqual(r.status, 0, r.stderr + r.stdout);
      const fresh = JSON.parse(r.stdout);
      assert.strictEqual(fresh.packet_sha256, packet.packet_sha256, 'committed packet.json must match fresh deterministic innovate-lock output');
    }
  });


  test('Wave H (H3): docs/integrations/DOGFOOD-SELF-AUDIT.md stage count & names match live dogfood output', () => {
    function parseDogfoodDocStages(md) {
      const headingMatch = md.match(/\((\d+)\s+Deterministic Offline Stages\)/);
      const declaredCount = headingMatch ? parseInt(headingMatch[1], 10) : null;
      const stages = [];
      const re = /^\d+\.\s+\*\*`([a-z0-9_]+)`\*\*/gm;
      let m;
      while ((m = re.exec(md)) !== null) stages.push(m[1]);
      return { declaredCount, stages };
    }
    function checkDocMatchesLive(md, liveStages) {
      const parsed = parseDogfoodDocStages(md);
      if (parsed.declaredCount !== liveStages.length) {
        return { ok: false, reason: 'heading count ' + parsed.declaredCount + ' != live ' + liveStages.length };
      }
      if (JSON.stringify(parsed.stages) !== JSON.stringify(liveStages)) {
        return { ok: false, reason: 'documented stages ' + JSON.stringify(parsed.stages) + ' != live ' + JSON.stringify(liveStages) };
      }
      return { ok: true };
    }

    const reportPath = path.join(tmpDir, 'bundle-1', 'dogfood-report.json');
    const report = JSON.parse(fs.readFileSync(reportPath, 'utf8'));
    const liveStages = report.stages.map((s) => s.name);
    const docMd = fs.readFileSync(path.join(repoRoot, 'docs/integrations/DOGFOOD-SELF-AUDIT.md'), 'utf8');

    const res = checkDocMatchesLive(docMd, liveStages);
    assert.strictEqual(res.ok, true, res.reason);

    // Negative self-checks: stale count or missing/renamed stage MUST fail
    const staleCount = checkDocMatchesLive(docMd.replace('(9 Deterministic Offline Stages)', '(7 Deterministic Offline Stages)'), liveStages);
    assert.strictEqual(staleCount.ok, false, 'stale heading stage count must fail');
    const staleStage = checkDocMatchesLive(docMd.replace('bench_baseline_tolerance_check', 'wrong_stage_name'), liveStages);
    assert.strictEqual(staleStage.ok, false, 'renamed stage must fail');
  });


  test('Wave I (I3): all committed examples/dogfood packets & recycler ledgers match INNOVATE-LOCK-1 / INNOVATE-RECYCLER-LEDGER-1 schemas', () => {
    const dir = path.join(repoRoot, 'examples', 'dogfood');
    const files = fs.readdirSync(dir).sort();
    const packets = files.filter((f) => f === 'packet.json' || /^wave-[a-z]-packet\.json$/.test(f));
    const ledgers = files.filter((f) => /^wave-[a-z]-recycled-ideas\.json$/.test(f));
    assert.ok(packets.length >= 5, 'expected >= 5 dogfood packets, found ' + packets.length);
    assert.ok(ledgers.length >= 5, 'expected >= 5 recycler ledgers, found ' + ledgers.length);

    for (const f of packets) {
      const p = JSON.parse(fs.readFileSync(path.join(dir, f), 'utf8'));
      assert.strictEqual(p.schema, 'INNOVATE-LOCK-1', f + ' schema');
      assert.strictEqual(p.passed, true, f + ' passed');
      assert.ok(Array.isArray(p.seeds) && p.seeds.length >= 1 && p.seeds.length <= 3, f + ' Cap-of-3 seeds');
      assert.strictEqual(p.fenca_audit && p.fenca_audit.passed, true, f + ' fenca_audit.passed');
      assert.strictEqual(p.claim_tier_gate && p.claim_tier_gate.passed, true, f + ' claim_tier_gate.passed');
      assert.match(String(p.packet_sha256 || ''), /^[0-9a-f]{64}$/, f + ' packet_sha256');
    }
    for (const f of ledgers) {
      const l = JSON.parse(fs.readFileSync(path.join(dir, f), 'utf8'));
      assert.strictEqual(l.schema, 'INNOVATE-RECYCLER-LEDGER-1', f + ' schema');
      assert.ok(Array.isArray(l.base_ideas) && l.base_ideas.length >= 1, f + ' base_ideas non-empty');
      if (l.recycled_count !== undefined) {
        assert.strictEqual(l.recycled_count, l.base_ideas.length, f + ' recycled_count matches base_ideas.length');
      }
      for (const idea of l.base_ideas) {
        assert.ok(typeof idea.text === 'string' && idea.text.trim().length > 0, f + ' idea.text');
        assert.ok(Array.isArray(idea.sources) && idea.sources.length >= 1, f + ' idea.sources');
        assert.ok(typeof idea.evidence === 'string' && idea.evidence.trim().length > 0, f + ' idea.evidence');
      }
    }
  });

  test('Wave I (I4): sbom_lockfile_audit engine_record carries deterministic third_party_license_audit provenance', () => {
    const reportPath = path.join(tmpDir, 'bundle-1', 'dogfood-report.json');
    const report = JSON.parse(fs.readFileSync(reportPath, 'utf8'));
    const sbomStage = report.stages.find((s) => s.name === 'sbom_lockfile_audit');
    assert.ok(sbomStage && sbomStage.passed === true, 'sbom_lockfile_audit must pass');
    const tp = sbomStage.engine_record && sbomStage.engine_record.third_party_license_audit;
    assert.ok(tp && typeof tp === 'object', 'engine_record must include third_party_license_audit');
    assert.strictEqual(tp.vendored_license_lock_found, true);
    assert.strictEqual(tp.vendored_sync_ok, true);
    assert.strictEqual(tp.unknown_count, 0);
    assert.strictEqual(tp.denied_count, 0);
    assert.strictEqual(tp.allowed_count, tp.dependency_count);
    assert.ok(tp.dependency_count >= 200);
  });

  test('Wave I (I5): docs/integrations/DOGFOOD-SELF-AUDIT.md CLI subcommands match live rathor --help', () => {
    function parseDocSubcommands(md) {
      const subs = [];
      const re = /^-\s+`rathor\s+([a-z0-9-]+)\b/gm;
      let m;
      while ((m = re.exec(md)) !== null) subs.push(m[1]);
      return Array.from(new Set(subs)).sort();
    }
    function parseHelpSubcommands(helpOut) {
      const subs = [];
      const re = /^\s+rathor\s+([a-z0-9-]+)\b/gm;
      let m;
      while ((m = re.exec(helpOut)) !== null) {
        if (!m[1].startsWith('-')) subs.push(m[1]);
      }
      return Array.from(new Set(subs)).sort();
    }
    function checkCliParity(md, helpOut) {
      const docSubs = parseDocSubcommands(md);
      const helpSubs = parseHelpSubcommands(helpOut);
      if (JSON.stringify(docSubs) !== JSON.stringify(helpSubs)) {
        return { ok: false, reason: 'doc subcommands ' + JSON.stringify(docSubs) + ' != help ' + JSON.stringify(helpSubs) };
      }
      return { ok: true };
    }

    const docMd = fs.readFileSync(path.join(repoRoot, 'docs/integrations/DOGFOOD-SELF-AUDIT.md'), 'utf8');
    const helpRes = run(process.execPath, [rathorCli, '--help']);
    assert.strictEqual(helpRes.status, 0);
    const parity = checkCliParity(docMd, helpRes.stdout);
    assert.strictEqual(parity.ok, true, parity.reason);

    // Negative self-checks: missing or extra subcommand MUST fail
    const missing = checkCliParity(docMd.replace('- `rathor fuzz`', ''), helpRes.stdout);
    assert.strictEqual(missing.ok, false, 'missing documented subcommand must fail');
    const extra = checkCliParity(docMd + '\n- `rathor ghost-cmd`\n', helpRes.stdout);
    assert.strictEqual(extra.ok, false, 'extra undocumented subcommand must fail');
  });


  test('Wave J (J1): documented flags for rathor sbom and rathor bench match underlying tool --help', () => {
    function extractFlags(line) {
      const flags = [];
      const re = /(--[a-z][a-z0-9-]*)/g;
      let m;
      while ((m = re.exec(line)) !== null) flags.push(m[1]);
      return Array.from(new Set(flags)).sort();
    }
    function checkToolFlags(docLine, helpOut) {
      const docFlags = extractFlags(docLine);
      const helpFlags = new Set(extractFlags(helpOut));
      const missing = docFlags.filter((f) => !helpFlags.has(f));
      return { ok: docFlags.length > 0 && missing.length === 0, missing, docFlags };
    }

    const docText = fs.readFileSync(path.join(repoRoot, 'docs/integrations/DOGFOOD-SELF-AUDIT.md'), 'utf8');
    const sbomLine = docText.split(/\r?\n/).find((l) => /^-\s+`rathor sbom\b/.test(l)) || '';
    const benchLine = docText.split(/\r?\n/).find((l) => /^-\s+`rathor bench\b/.test(l)) || '';
    const sbomHelp = run(process.execPath, [path.join(repoRoot, 'tools/sbom/generate-sbom.js'), '--help']);
    const benchHelp = run(process.execPath, [path.join(repoRoot, 'tools/bench/run-bench.js'), '--help']);
    assert.strictEqual(sbomHelp.status, 0);
    assert.strictEqual(benchHelp.status, 0);

    const sbRes = checkToolFlags(sbomLine, sbomHelp.stdout);
    assert.strictEqual(sbRes.ok, true, 'sbom documented flags missing from --help: ' + sbRes.missing.join(', '));
    const bnRes = checkToolFlags(benchLine, benchHelp.stdout);
    assert.strictEqual(bnRes.ok, true, 'bench documented flags missing from --help: ' + bnRes.missing.join(', '));

    // Negative self-check: unknown documented flag must fail
    const bad = checkToolFlags(sbomLine + ' [--bogus-flag]', sbomHelp.stdout);
    assert.strictEqual(bad.ok, false, 'bogus documented flag must fail');
    assert.deepStrictEqual(bad.missing, ['--bogus-flag']);
  });

  test('Wave J (J2): unified rathor provenance keygen -> manifest -> sign -> verify round-trip + tamper detection', () => {
    const pTmp = path.join(tmpDir, 'prov-roundtrip');
    const keyDir = path.join(pTmp, 'keys');
    const relDir = path.join(pTmp, 'release');
    fs.mkdirSync(relDir, { recursive: true });
    fs.writeFileSync(path.join(relDir, 'hello.txt'), 'wave-j-provenance-demo\n');
    const manifestPath = path.join(pTmp, 'manifest.json');
    const sigPath = path.join(pTmp, 'sig.json');

    const kg = run(process.execPath, [rathorCli, 'provenance', 'keygen', '--out-dir', keyDir, '--key-id', 'wave-j-k1']);
    assert.strictEqual(kg.status, 0, kg.stderr + kg.stdout);
    const privPem = path.join(keyDir, 'wave-j-k1.private.pem');
    const pubPem = path.join(keyDir, 'wave-j-k1.public.pem');
    assert.ok(fs.existsSync(privPem) && fs.existsSync(pubPem), 'keygen must emit keypair PEMs');

    const mf = run(process.execPath, [rathorCli, 'provenance', 'manifest', relDir, '--out', manifestPath, '--name', 'wave-j-demo', '--version', '1.0.0']);
    assert.strictEqual(mf.status, 0, mf.stderr + mf.stdout);

    const sg = run(process.execPath, [rathorCli, 'provenance', 'sign', manifestPath, '--private-key', privPem, '--out', sigPath, '--key-id', 'wave-j-k1']);
    assert.strictEqual(sg.status, 0, sg.stderr + sg.stdout);

    const vfOk = run(process.execPath, [rathorCli, 'provenance', 'verify', manifestPath, '--signature', sigPath, '--base-dir', relDir, '--public-key', pubPem, '--require-signature']);
    assert.strictEqual(vfOk.status, 0, vfOk.stderr + vfOk.stdout);

    // Tamper release file -> verify MUST fail closed
    fs.writeFileSync(path.join(relDir, 'hello.txt'), 'tampered\n');
    const vfBad = run(process.execPath, [rathorCli, 'provenance', 'verify', manifestPath, '--signature', sigPath, '--base-dir', relDir, '--public-key', pubPem, '--require-signature']);
    assert.notStrictEqual(vfBad.status, 0, 'tampered release file must fail provenance verify');
  });

  test('Wave J (J3): fuzz_regression_suites engine_record records deterministic per-suite counts and categories', () => {
    const reportPath = path.join(tmpDir, 'bundle-1', 'dogfood-report.json');
    const report = JSON.parse(fs.readFileSync(reportPath, 'utf8'));
    const fuzzStage = report.stages.find((s) => s.name === 'fuzz_regression_suites');
    assert.ok(fuzzStage && fuzzStage.passed === true, 'fuzz_regression_suites must pass');
    const er = fuzzStage.engine_record;
    assert.strictEqual(er.suites_total, 5);
    assert.strictEqual(er.suites_passed, 5);
    assert.ok(typeof er.total_cases === 'number' && er.total_cases >= 101, 'expected >= 101 total fuzz cases, got ' + er.total_cases);
    const provSuite = er.suites.find((s) => s.suite === 'rt_provenance_manifest_v1');
    assert.ok(provSuite && provSuite.cases >= 46 && provSuite.categories, 'provenance suite must record categories');
    assert.ok(provSuite.categories.path_escape >= 7, 'path_escape category count recorded');
    assert.ok(provSuite.categories.build_path_escape >= 4, 'build_path_escape category count recorded');
    const krSuite = er.suites.find((s) => s.suite === 'rt_keyring_v1');
    assert.ok(krSuite && krSuite.cases >= 24 && krSuite.categories && krSuite.categories.broken_chain >= 1, 'keyring suite must record categories');
  });

  test('Wave J (J5): unified rathor bench --check-baseline --json forwards RT-BENCH-REGRESSION-v1 and baseline_runner_profile', () => {
    const b = run(process.execPath, [rathorCli, 'bench', '--check-baseline', '--max-regression-pct', '100000', '--json']);
    assert.strictEqual(b.status, 0, b.stderr + b.stdout);
    const doc = JSON.parse(b.stdout);
    assert.strictEqual(doc.schema, 'RT-BENCH-v1');
    assert.ok(doc.regression_check && doc.regression_check.schema === 'RT-BENCH-REGRESSION-v1');
    assert.strictEqual(doc.regression_check.regression_detected, false);
    assert.strictEqual(doc.regression_check.determinism.ok, true);
    assert.strictEqual(doc.regression_check.baseline_runner_profile.provider, 'github-actions');
  });


  test('Wave K (K1): CLI flag & subcommand parity across verify, dogfood, policy, innovate-lock & provenance', () => {
    function extractFlags(line) {
      const flags = [];
      const re = /(--[a-z][a-z0-9-]*)/g;
      let m;
      while ((m = re.exec(line)) !== null) flags.push(m[1]);
      return Array.from(new Set(flags)).sort();
    }
    function extractAngleChoices(line) {
      const m = line.match(/<([a-z0-9|-]+)>/);
      return m ? m[1].split('|').filter(Boolean).sort() : [];
    }
    const docText = fs.readFileSync(path.join(repoRoot, 'docs/integrations/DOGFOOD-SELF-AUDIT.md'), 'utf8');
    const docLines = docText.split(/\r?\n/);
    const cliHelp = run(process.execPath, [rathorCli, '--help']);
    assert.strictEqual(cliHelp.status, 0);
    const cliLines = cliHelp.stdout.split(/\r?\n/);

    // 1. Every documented flag on verify & dogfood in DOGFOOD-SELF-AUDIT.md must appear in rathor --help
    for (const sub of ['verify', 'dogfood']) {
      const dLine = docLines.find((l) => new RegExp('^-\\s+`rathor ' + sub + '\\b').test(l)) || '';
      const hLine = cliLines.find((l) => new RegExp('^\\s+rathor ' + sub + '\\b').test(l)) || '';
      assert.ok(dLine && hLine, 'missing doc or help line for ' + sub);
      const helpFlags = new Set(extractFlags(hLine));
      const docFlags = extractFlags(dLine);
      for (const fl of docFlags) {
        assert.ok(helpFlags.has(fl), sub + ' documented flag ' + fl + ' missing from rathor --help');
      }
    }

    // 2. policy & provenance documented <a|b|c> subcommands must appear in both rathor --help and underlying tool --help
    for (const sub of ['policy', 'provenance']) {
      const dLine = docLines.find((l) => new RegExp('^-\\s+`rathor ' + sub + '\\b').test(l)) || '';
      const hLine = cliLines.find((l) => new RegExp('^\\s+rathor ' + sub + '\\b').test(l)) || '';
      const toolHelp = run(process.execPath, [rathorCli, sub, '--help']);
      assert.strictEqual(toolHelp.status, 0, sub + ' --help failed');
      const choices = extractAngleChoices(dLine);
      assert.ok(choices.length >= 3, 'expected >= 3 choices for ' + sub);
      assert.deepStrictEqual(choices, extractAngleChoices(hLine), sub + ' choices must match rathor --help');
      for (const ch of choices) {
        assert.ok(toolHelp.stdout.includes(ch), sub + ' --help missing subcommand ' + ch);
      }
    }

    // 3. innovate-lock required flags in rathor --help must appear in innovate-lock --help
    const invHelpLine = cliLines.find((l) => /^\s+rathor innovate-lock\b/.test(l)) || '';
    const invToolHelp = run(process.execPath, [rathorCli, 'innovate-lock', '--help']);
    assert.strictEqual(invToolHelp.status, 0);
    const invToolFlags = new Set(extractFlags(invToolHelp.stdout));
    const invCliFlags = extractFlags(invHelpLine);
    assert.ok(invCliFlags.length >= 3, 'expected >= 3 flags for innovate-lock in rathor --help');
    for (const fl of invCliFlags) {
      assert.ok(invToolFlags.has(fl), 'innovate-lock flag ' + fl + ' missing from innovate-lock --help');
    }
  });

  test('Wave K (K2): unified rathor fuzz CLI smoke test forwards 5-suite summary with exit 0', () => {
    const f = run(process.execPath, [rathorCli, 'fuzz']);
    assert.strictEqual(f.status, 0, f.stderr + f.stdout);
    assert.ok(f.stdout.includes('5 suites passed, 0 failed'), f.stdout);
    assert.ok(f.stdout.includes('RT-PROVENANCE-MANIFEST-v1 differential fuzz corpus'), f.stdout);
  });

  test('Wave K (K4): deterministic packet_sha256 recomputation matches every committed examples/dogfood wave packet', () => {
    const innovateBin = findRustBin('innovate');
    if (!innovateBin || !fencaBin) return;
    const dir = path.join(repoRoot, 'examples', 'dogfood');
    const files = fs.readdirSync(dir).sort();
    const packetFiles = files.filter((f) => f === 'packet.json' || /^wave-[a-z]-packet\.json$/.test(f));
    assert.ok(packetFiles.length >= 6, 'expected >= 6 wave packets, found ' + packetFiles.length);

    let verifiedCount = 0;
    for (const pf of packetFiles) {
      const waveLetter = pf === 'packet.json' ? 'd' : pf.match(/^wave-([a-z])-packet\.json$/)[1];
      const baseIdeasPath = path.join(dir, 'wave-' + waveLetter + '-base-ideas.json');
      assert.ok(fs.existsSync(baseIdeasPath), 'missing base ideas file for ' + pf);
      const committed = JSON.parse(fs.readFileSync(path.join(dir, pf), 'utf8'));
      const mercyStatus = (committed.mercy_check && committed.mercy_check.status) || 'PENDING';
      const outDir = path.join(tmpDir, 'recompute-wave-' + waveLetter);
      const r = run(process.execPath, [
        rathorCli, 'innovate-lock',
        '--project', committed.project,
        '--ideas', baseIdeasPath,
        '--out', outDir,
        '--mercy-status', mercyStatus,
        '--json',
      ]);
      assert.strictEqual(r.status, 0, pf + ' recompute failed: ' + r.stderr + r.stdout);
      const fresh = JSON.parse(r.stdout);
      assert.strictEqual(fresh.packet_sha256, committed.packet_sha256, pf + ' packet_sha256 must match deterministic recomputation');
      verifiedCount += 1;
    }
    assert.strictEqual(verifiedCount, packetFiles.length);
  });

  test('Wave K (K5): unified rathor provenance verify --keyring --as-of handles key rotation and revocation', () => {
    const prov = require(path.join(repoRoot, 'tools/provenance/lib.js'));
    const kTmp = path.join(tmpDir, 'prov-keyring-cli');
    const relDir = path.join(kTmp, 'release');
    fs.mkdirSync(relDir, { recursive: true });
    fs.writeFileSync(path.join(relDir, 'artifact.txt'), 'wave-k-keyring-demo\n');

    // Generate rotated chain k1 (rotated) -> k2 (active)
    const k1 = prov.generateEd25519Keypair({ key_id: 'wk-k1', status: 'rotated', not_before_utc: '2026-01-01T00:00:00Z', expires_at_utc: '2028-01-01T00:00:00Z' });
    const k2 = prov.generateEd25519Keypair({ key_id: 'wk-k2', status: 'active', rotated_from: 'wk-k1', not_before_utc: '2026-01-01T00:00:00Z', expires_at_utc: '2028-01-01T00:00:00Z' });
    const k2Priv = path.join(kTmp, 'wk-k2.private.pem');
    fs.writeFileSync(k2Priv, k2.private_key_pem, 'utf8');
    const manifestPath = path.join(kTmp, 'manifest.json');
    const sigPath = path.join(kTmp, 'sig.json');
    const keyringOkPath = path.join(kTmp, 'keyring-ok.json');
    fs.writeFileSync(keyringOkPath, JSON.stringify(prov.buildKeyring([k1.keyring_entry, k2.keyring_entry]), null, 2));

    const mf = run(process.execPath, [rathorCli, 'provenance', 'manifest', relDir, '--out', manifestPath, '--name', 'wave-k-rel', '--version', '1.0.0']);
    assert.strictEqual(mf.status, 0, mf.stderr + mf.stdout);
    const sg = run(process.execPath, [rathorCli, 'provenance', 'sign', manifestPath, '--private-key', k2Priv, '--out', sigPath, '--key-id', 'wk-k2', '--rotated-from', 'wk-k1']);
    assert.strictEqual(sg.status, 0, sg.stderr + sg.stdout);

    // 1. Active rotated key verifies under --keyring --as-of
    const okV = run(process.execPath, [
      rathorCli, 'provenance', 'verify', manifestPath,
      '--signature', sigPath, '--base-dir', relDir,
      '--keyring', keyringOkPath, '--as-of', '2026-12-27T00:00:00Z', '--require-signature',
    ]);
    assert.strictEqual(okV.status, 0, okV.stderr + okV.stdout);

    // 2. Revoked signing key fails closed under --keyring --as-of
    const k2Revoked = Object.assign({}, k2.keyring_entry, { status: 'revoked', revoked_at_utc: '2026-12-01T00:00:00Z' });
    const keyringRevPath = path.join(kTmp, 'keyring-revoked.json');
    fs.writeFileSync(keyringRevPath, JSON.stringify(prov.buildKeyring([k1.keyring_entry, k2Revoked]), null, 2));
    const revV = run(process.execPath, [
      rathorCli, 'provenance', 'verify', manifestPath,
      '--signature', sigPath, '--base-dir', relDir,
      '--keyring', keyringRevPath, '--as-of', '2026-12-27T00:00:00Z', '--require-signature',
    ]);
    assert.notStrictEqual(revV.status, 0, 'revoked key must fail rathor provenance verify --keyring');

    // 3. Expired --as-of fails closed
    const expV = run(process.execPath, [
      rathorCli, 'provenance', 'verify', manifestPath,
      '--signature', sigPath, '--base-dir', relDir,
      '--keyring', keyringOkPath, '--as-of', '2029-01-01T00:00:00Z', '--require-signature',
    ]);
    assert.notStrictEqual(expV.status, 0, 'expired --as-of must fail rathor provenance verify --keyring');
  });


  test('Wave L (L1): negative fail-closed tests for unified rathor policy lint, policy test & conformance', () => {
    const pDir = path.join(tmpDir, 'policy-neg');
    fs.mkdirSync(pDir, { recursive: true });

    // 1. Malformed policy pack fails rathor policy lint
    const badPack = path.join(pDir, 'bad-pack.json');
    fs.writeFileSync(badPack, JSON.stringify({ name: 'bad', rules: [{ rule_id: 'dup' }, { rule_id: 'dup' }] }));
    const lintRes = run(process.execPath, [rathorCli, 'policy', 'lint', badPack]);
    assert.notStrictEqual(lintRes.status, 0, 'malformed policy pack must fail rathor policy lint');

    // 2. Contradictory expected-decision fixture fails rathor policy test
    const badFix = path.join(pDir, 'bad-fixtures.json');
    const realFix = JSON.parse(fs.readFileSync(path.join(repoRoot, 'tools/adapter-sdk/fixtures/default-policy-fixtures.json'), 'utf8'));
    if (Array.isArray(realFix.cases) && realFix.cases.length > 0) {
      realFix.cases[0].expected_decision = realFix.cases[0].expected_decision === 'ALLOW' ? 'DENY' : 'ALLOW';
    } else if (Array.isArray(realFix) && realFix.length > 0) {
      realFix[0].expected_decision = realFix[0].expected_decision === 'ALLOW' ? 'DENY' : 'ALLOW';
    }
    fs.writeFileSync(badFix, JSON.stringify(realFix, null, 2));
    const testRes = run(process.execPath, [
      rathorCli, 'policy', 'test',
      path.join(repoRoot, 'tools/foundry-adapter/policies/default-governance.json'),
      badFix,
    ]);
    assert.notStrictEqual(testRes.status, 0, 'contradictory fixture must fail rathor policy test');

    // 3. Broken adapter fails rathor policy conformance
    const badAdapter = path.join(pDir, 'bad-adapter.js');
    fs.writeFileSync(badAdapter, "'use strict'; module.exports = { name: 'broken-adapter', evaluate: function () { throw new Error('boom'); } };\n");
    const confRes = run(process.execPath, [rathorCli, 'policy', 'conformance', badAdapter]);
    assert.notStrictEqual(confRes.status, 0, 'broken adapter must fail rathor policy conformance');
  });

  test('Wave L (L2): unified rathor verify --keyring --as-of --require-signature rotation & revocation on dogfood bundle', () => {
    const prov = require(path.join(repoRoot, 'tools/provenance/lib.js'));
    const vTmp = path.join(tmpDir, 'verify-keyring-dogfood');
    const bDir = path.join(vTmp, 'bundle');
    fs.mkdirSync(vTmp, { recursive: true });

    const k1 = prov.generateEd25519Keypair({ key_id: 'wl-k1', status: 'rotated', not_before_utc: '2026-01-01T00:00:00Z', expires_at_utc: '2028-01-01T00:00:00Z' });
    const k2 = prov.generateEd25519Keypair({ key_id: 'wl-k2', status: 'active', rotated_from: 'wl-k1', not_before_utc: '2026-01-01T00:00:00Z', expires_at_utc: '2028-01-01T00:00:00Z' });
    const k2Priv = path.join(vTmp, 'wl-k2.private.pem');
    fs.writeFileSync(k2Priv, k2.private_key_pem, 'utf8');

    const df = run(process.execPath, [
      rathorCli, 'dogfood', '--out', bDir, '--no-rust',
      '--sign-key', k2Priv, '--key-id', 'wl-k2', '--json',
    ]);
    assert.strictEqual(df.status, 0, df.stderr + df.stdout);

    const krOk = path.join(vTmp, 'keyring-ok.json');
    fs.writeFileSync(krOk, JSON.stringify(prov.buildKeyring([k1.keyring_entry, k2.keyring_entry]), null, 2));
    const vOk = run(process.execPath, [
      rathorCli, 'verify', bDir,
      '--keyring', krOk, '--as-of', '2026-12-27T00:00:00Z', '--require-signature', '--json',
    ]);
    assert.strictEqual(vOk.status, 0, vOk.stderr + vOk.stdout);
    assert.strictEqual(JSON.parse(vOk.stdout).ok, true);

    // Revoked key fails closed
    const k2Rev = Object.assign({}, k2.keyring_entry, { status: 'revoked', revoked_at_utc: '2026-12-01T00:00:00Z' });
    const krRev = path.join(vTmp, 'keyring-revoked.json');
    fs.writeFileSync(krRev, JSON.stringify(prov.buildKeyring([k1.keyring_entry, k2Rev]), null, 2));
    const vRev = run(process.execPath, [
      rathorCli, 'verify', bDir,
      '--keyring', krRev, '--as-of', '2026-12-27T00:00:00Z', '--require-signature', '--json',
    ]);
    assert.notStrictEqual(vRev.status, 0, 'revoked key must fail rathor verify --keyring');

    // Expired --as-of fails closed
    const vExp = run(process.execPath, [
      rathorCli, 'verify', bDir,
      '--keyring', krOk, '--as-of', '2029-01-01T00:00:00Z', '--require-signature', '--json',
    ]);
    assert.notStrictEqual(vExp.status, 0, 'expired --as-of must fail rathor verify --keyring');
  });

  test('Wave L (L4): offline Makefile target parity matches documented make targets and scripts/dogfood.sh', () => {
    const mk = fs.readFileSync(path.join(repoRoot, 'Makefile'), 'utf8');
    const phonyMatch = mk.match(/^\.PHONY:\s*(.+)$/m);
    assert.ok(phonyMatch, 'Makefile must declare .PHONY targets');
    const phony = new Set(phonyMatch[1].trim().split(/\s+/));
    const targets = new Set();
    const tRe = /^([a-zA-Z0-9_-]+):/gm;
    let m;
    while ((m = tRe.exec(mk)) !== null) targets.add(m[1]);

    const docFiles = ['docs/integrations/DOGFOOD-SELF-AUDIT.md', 'README.md'];
    const docTargets = new Set();
    for (const rel of docFiles) {
      const txt = fs.readFileSync(path.join(repoRoot, rel), 'utf8');
      const mRe = /\bmake\s+([a-z][a-z0-9_-]*)\b/g;
      let mm;
      while ((mm = mRe.exec(txt)) !== null) {
        if (phony.has(mm[1]) || targets.has(mm[1]) || mm[1] === 'dogfood' || mm[1] === 'verify' || mm[1] === 'demo') {
          docTargets.add(mm[1]);
        }
      }
    }
    assert.ok(docTargets.has('dogfood'), 'DOGFOOD-SELF-AUDIT.md must document make dogfood');
    for (const t of docTargets) {
      assert.ok(targets.has(t), 'Makefile missing documented target: ' + t);
      assert.ok(phony.has(t), 'Makefile .PHONY missing documented target: ' + t);
    }
    const dogfoodRecipe = mk.match(/^dogfood:\s*\r?\n((?:\t.*\r?\n?)+)/m);
    assert.ok(dogfoodRecipe && dogfoodRecipe[1].includes('./scripts/dogfood.sh'), 'Makefile dogfood target must invoke ./scripts/dogfood.sh');
  });

  test('Wave L (L5): unified rathor dogfood --no-rust --json runs deterministically in node-fallback mode', () => {
    const nr1 = path.join(tmpDir, 'norust-1');
    const nr2 = path.join(tmpDir, 'norust-2');
    const r1 = run(process.execPath, [rathorCli, 'dogfood', '--out', nr1, '--no-rust', '--json']);
    const r2 = run(process.execPath, [rathorCli, 'dogfood', '--out', nr2, '--no-rust', '--json']);
    assert.strictEqual(r1.status, 0, r1.stderr + r1.stdout);
    assert.strictEqual(r2.status, 0, r2.stderr + r2.stdout);
    const j1 = JSON.parse(r1.stdout);
    const j2 = JSON.parse(r2.stdout);
    assert.strictEqual(j1.ok, true);
    assert.strictEqual(j1.stages_passed, 9);
    assert.strictEqual(j1.stages_total, 9);
    assert.strictEqual(j1.head_hash, j2.head_hash, '--no-rust head_hash must be byte-identical across runs');
    const fencaSt = j1.stages.find((s) => s.name === 'fenca_docs_audit');
    const councilSt = j1.stages.find((s) => s.name === 'council_admission_vote');
    assert.strictEqual(fencaSt && fencaSt.engine_record && fencaSt.engine_record.mode, 'node-fallback');
    assert.strictEqual(councilSt && councilSt.engine_record && councilSt.engine_record.mode, 'node-fallback');
  });

  test('Wave M (M1): Makefile sbom target runs --check-vendored-sync --strict-extra and passes offline', () => {
    const mk = fs.readFileSync(path.join(repoRoot, 'Makefile'), 'utf8');
    const recipe = mk.match(/^sbom:\s*\r?\n((?:\t.*\r?\n?)+)/m);
    assert.ok(recipe, 'Makefile must define an sbom target');
    assert.ok(recipe[1].includes('tools/sbom/generate-sbom.js'), 'sbom target must invoke tools/sbom/generate-sbom.js');
    assert.ok(recipe[1].includes('--check-vendored-sync'), 'sbom target must pass --check-vendored-sync');
    assert.ok(recipe[1].includes('--strict-extra'), 'sbom target must pass --strict-extra');
    const mkRes = run('make', ['sbom']);
    assert.strictEqual(mkRes.status, 0, mkRes.stderr + mkRes.stdout);
    assert.ok(mkRes.stdout.includes('vendored_sync=ok'), 'make sbom must report vendored_sync=ok: ' + mkRes.stdout);
  });

  test('Wave M (M2): unsigned RT-RECEIPT-v1 dogfood bundle fails closed under rathor verify --require-signature', () => {
    const uDir = path.join(tmpDir, 'unsigned-require-sig');
    const df = run(process.execPath, [rathorCli, 'dogfood', '--out', uDir, '--no-rust', '--json']);
    assert.strictEqual(df.status, 0, df.stderr + df.stdout);
    assert.ok(!fs.existsSync(path.join(uDir, 'signature.json')), 'unsigned bundle must not contain signature.json');
    const plain = run(process.execPath, [rathorCli, 'verify', uDir, '--json']);
    assert.strictEqual(plain.status, 0, plain.stderr + plain.stdout);
    assert.strictEqual(JSON.parse(plain.stdout).ok, true);
    const req = run(process.execPath, [rathorCli, 'verify', uDir, '--require-signature', '--json']);
    assert.notStrictEqual(req.status, 0, 'unsigned bundle must fail rathor verify --require-signature');
    const reqJson = JSON.parse(req.stdout);
    assert.strictEqual(reqJson.ok, false);
    assert.ok(reqJson.errors.some((e) => /signature\.json missing/.test(e)), 'expected signature.json missing error: ' + req.stdout);
    assert.strictEqual(reqJson.signature && reqJson.signature.valid, false);
  });

  test('Wave M (M3): bench_baseline_tolerance_check engine_record records pinned baseline_runner_profile and tolerance_sources', () => {
    const bDir = path.join(tmpDir, 'bench-profile');
    const df = run(process.execPath, [rathorCli, 'dogfood', '--out', bDir, '--no-rust', '--json']);
    assert.strictEqual(df.status, 0, df.stderr + df.stdout);
    const receipts = fs.readFileSync(path.join(bDir, 'receipts.jsonl'), 'utf8').trim().split('\n').map((l) => JSON.parse(l));
    const st = receipts.find((x) => x.action === 'bench_baseline_tolerance_check');
    assert.ok(st, 'bench_baseline_tolerance_check receipt present');
    const er = st.engine_record;
    const baseline = JSON.parse(fs.readFileSync(path.join(repoRoot, 'tools/bench/baseline.json'), 'utf8'));
    assert.deepStrictEqual(er.baseline_runner_profile, baseline.runner_profile, 'baseline_runner_profile must equal pinned tools/bench/baseline.json runner_profile');
    const expectedSources = Array.from(new Set(Object.values(er.tolerances).map((t) => t.tolerance_source))).sort();
    assert.deepStrictEqual(er.tolerance_sources, expectedSources, 'tolerance_sources must be the sorted unique per-metric tolerance sources');
    assert.ok(er.tolerance_sources.includes('baseline_metric'), 'tolerance_sources must include baseline_metric');
    const bDir2 = path.join(tmpDir, 'bench-profile-2');
    const df2 = run(process.execPath, [rathorCli, 'dogfood', '--out', bDir2, '--no-rust', '--json']);
    assert.strictEqual(df2.status, 0, df2.stderr + df2.stdout);
    assert.strictEqual(JSON.parse(df.stdout).head_hash, JSON.parse(df2.stdout).head_hash, 'head_hash stays deterministic with runner_profile metadata');
  });

  test('Wave M (M5): offline CI workflow parity keeps core self-audit suites in .github/workflows/ci.yml', () => {
    const ci = fs.readFileSync(path.join(repoRoot, '.github/workflows/ci.yml'), 'utf8');
    for (const needle of ['./scripts/dogfood.sh', 'tests/dogfood-self-audit-1.test.js', 'tests/sbom-generator-1.test.js', 'tests/fuzz-regression-1.test.js']) {
      assert.ok(ci.includes(needle), '.github/workflows/ci.yml must run ' + needle);
    }
    assert.ok(/^\s*pull_request:/m.test(ci) && /^\s*push:/m.test(ci), 'ci.yml must trigger on push and pull_request');
  });

  test('Wave N (N1): rathor dogfood --timestamp rejects non-strict ISO-8601 UTC values fail closed', () => {
    for (const bad of ['nope', '2026-13-45T99:00:00Z', '2026-02-30T00:00:00Z', '2026-12-26T00:00:00+00:00', '2026-12-26']) {
      const out = path.join(tmpDir, 'bad-ts-' + bad.replace(/[^0-9a-z]/gi, '_'));
      const r = run(process.execPath, [rathorCli, 'dogfood', '--out', out, '--timestamp', bad, '--no-rust']);
      assert.strictEqual(r.status, 2, 'invalid --timestamp ' + bad + ' must exit 2: ' + r.stderr + r.stdout);
      assert.ok(/Invalid --timestamp/.test(r.stderr), 'expected Invalid --timestamp message: ' + r.stderr);
      assert.ok(!fs.existsSync(path.join(out, 'receipts.jsonl')), 'invalid --timestamp must not write receipts for ' + bad);
    }
    const goodOut = path.join(tmpDir, 'good-ts');
    const good = run(process.execPath, [rathorCli, 'dogfood', '--out', goodOut, '--timestamp', '2026-12-27T00:00:00Z', '--no-rust', '--json']);
    assert.strictEqual(good.status, 0, good.stderr + good.stdout);
    const first = JSON.parse(fs.readFileSync(path.join(goodOut, 'receipts.jsonl'), 'utf8').trim().split('\n')[0]);
    assert.strictEqual(first.timestamp_utc, '2026-12-27T00:00:00Z');
  });

  test('Wave N (N4): rathor verify fails closed on a tampered RT-RECEIPT-v1 dogfood bundle receipts.jsonl', () => {
    const tDir = path.join(tmpDir, 'tamper-dogfood');
    const df = run(process.execPath, [rathorCli, 'dogfood', '--out', tDir, '--no-rust', '--json']);
    assert.strictEqual(df.status, 0, df.stderr + df.stdout);
    const ok = run(process.execPath, [rathorCli, 'verify', tDir, '--json']);
    assert.strictEqual(ok.status, 0, ok.stderr + ok.stdout);
    const rp = path.join(tDir, 'receipts.jsonl');
    const lines = fs.readFileSync(rp, 'utf8').trim().split('\n');
    const rec = JSON.parse(lines[0]);
    rec.verdict = rec.verdict === 'PASS' ? 'FAIL' : 'PASS';
    lines[0] = JSON.stringify(rec);
    fs.writeFileSync(rp, lines.join('\n') + '\n');
    const bad = run(process.execPath, [rathorCli, 'verify', tDir, '--json']);
    assert.notStrictEqual(bad.status, 0, 'tampered dogfood receipts.jsonl must fail rathor verify');
    const bj = JSON.parse(bad.stdout);
    assert.strictEqual(bj.ok, false);
    assert.ok(bj.errors.some((e) => /hash mismatch/.test(e)), 'expected hash mismatch: ' + bad.stdout);
  });

  test('Wave N (N5): make sbom and rathor sbom --check-vendored-sync --strict-extra produce the same CycloneDX sha256', () => {
    const crypto = require('crypto');
    const sha = (f) => crypto.createHash('sha256').update(fs.readFileSync(f)).digest('hex');
    const makeOut = '/tmp/rathorai-sbom.cdx.json';
    const cliOut = path.join(tmpDir, 'parity-cli-sbom.cdx.json');
    let a = null;
    let b = null;
    for (let attempt = 0; attempt < 3; attempt++) {
      const m = run('make', ['sbom']);
      assert.strictEqual(m.status, 0, m.stderr + m.stdout);
      const c = run(process.execPath, [rathorCli, 'sbom', '--out', cliOut, '--check-vendored-sync', '--strict-extra']);
      assert.strictEqual(c.status, 0, c.stderr + c.stdout);
      a = JSON.parse(fs.readFileSync(makeOut, 'utf8'));
      b = JSON.parse(fs.readFileSync(cliOut, 'utf8'));
      if (a.metadata.timestamp === b.metadata.timestamp) break;
    }
    assert.strictEqual(a.metadata.timestamp, b.metadata.timestamp, 'SBOM timestamps must align within retries');
    assert.strictEqual(sha(makeOut), sha(cliOut), 'make sbom and rathor sbom must produce byte-identical CycloneDX output');
    assert.strictEqual(a.components.length, b.components.length);
  });

  test('Wave N (N6): committed next-wave recycler ledgers from Wave G onward are the verbatim last 5 entries of the wave base ideas', () => {
    const dir = path.join(repoRoot, 'examples', 'dogfood');
    let checked = 0;
    for (let c = 'g'.charCodeAt(0); c < 'z'.charCodeAt(0); c++) {
      const w = String.fromCharCode(c);
      const next = String.fromCharCode(c + 1);
      const basePath = path.join(dir, 'wave-' + w + '-base-ideas.json');
      const ledgerPath = path.join(dir, 'wave-' + next + '-recycled-ideas.json');
      if (!fs.existsSync(basePath) || !fs.existsSync(ledgerPath)) continue;
      const base = JSON.parse(fs.readFileSync(basePath, 'utf8')).base_ideas;
      const ledger = JSON.parse(fs.readFileSync(ledgerPath, 'utf8'));
      assert.strictEqual(base.length, 8, 'wave-' + w + '-base-ideas.json must hold 8 base ideas');
      const expected = { schema: 'INNOVATE-RECYCLER-LEDGER-1', base_ideas: base.slice(3), recycled_count: 5 };
      assert.strictEqual(JSON.stringify(ledger, null, 2) + '\n', JSON.stringify(expected, null, 2) + '\n', 'wave-' + next + '-recycled-ideas.json must equal entries 4-8 of wave-' + w + '-base-ideas.json');
      checked += 1;
    }
    assert.ok(checked >= 8, 'expected >= 8 derived next-wave ledgers, checked ' + checked);
    const doc = fs.readFileSync(path.join(repoRoot, 'docs/integrations/DOGFOOD-SELF-AUDIT.md'), 'utf8');
    assert.ok(doc.includes('How the next-wave recycler ledger is generated'), 'DOGFOOD-SELF-AUDIT.md must document the next-wave ledger rule');
  });

  test('Wave O (O4): rathor verify fails closed when a dogfood bundle manifest.json head_hash is altered', () => {
    const mDir = path.join(tmpDir, 'tamper-manifest');
    const df = run(process.execPath, [rathorCli, 'dogfood', '--out', mDir, '--no-rust', '--json']);
    assert.strictEqual(df.status, 0, df.stderr + df.stdout);
    const ok = run(process.execPath, [rathorCli, 'verify', mDir, '--json']);
    assert.strictEqual(ok.status, 0, ok.stderr + ok.stdout);
    const mp = path.join(mDir, 'manifest.json');
    const manifest = JSON.parse(fs.readFileSync(mp, 'utf8'));
    manifest.head_hash = '0'.repeat(64);
    fs.writeFileSync(mp, JSON.stringify(manifest, null, 2) + '\n');
    const bad = run(process.execPath, [rathorCli, 'verify', mDir, '--json']);
    assert.notStrictEqual(bad.status, 0, 'altered manifest head_hash must fail rathor verify');
    const bj = JSON.parse(bad.stdout);
    assert.strictEqual(bj.ok, false);
    assert.ok(bj.errors.some((e) => /manifest head_hash/.test(e)), 'expected manifest head_hash mismatch: ' + bad.stdout);
  });

  test('Wave O (O5): rathor verify cross-checks dogfood-report.json ok, stages_passed and head_hash against the receipt chain', () => {
    const mk = (name) => {
      const d = path.join(tmpDir, 'report-' + name);
      const df = run(process.execPath, [rathorCli, 'dogfood', '--out', d, '--no-rust', '--json']);
      assert.strictEqual(df.status, 0, df.stderr + df.stdout);
      return d;
    };
    const clean = mk('clean');
    const okRes = run(process.execPath, [rathorCli, 'verify', clean, '--json']);
    assert.strictEqual(okRes.status, 0, okRes.stderr + okRes.stdout);
    assert.strictEqual(JSON.parse(okRes.stdout).dogfood_report_checked, true, 'clean dogfood bundle must report dogfood_report_checked=true');

    const mutate = (name, fn) => {
      const d = mk(name);
      const rp = path.join(d, 'dogfood-report.json');
      const rep = JSON.parse(fs.readFileSync(rp, 'utf8'));
      const replacement = fn(rep, d);
      fs.writeFileSync(rp, typeof replacement === 'string' ? replacement : JSON.stringify(rep, null, 2) + '\n');
      const r = run(process.execPath, [rathorCli, 'verify', d, '--json']);
      assert.notStrictEqual(r.status, 0, 'tampered dogfood-report.json (' + name + ') must fail rathor verify');
      return JSON.parse(r.stdout);
    };
    const okBad = mutate('ok', (rep) => { rep.ok = false; });
    assert.ok(okBad.errors.some((e) => /dogfood-report\.json ok/.test(e)), 'expected report ok mismatch: ' + JSON.stringify(okBad.errors));
    const spBad = mutate('stages', (rep) => { rep.stages_passed = rep.stages_passed - 1; });
    assert.ok(spBad.errors.some((e) => /dogfood-report\.json stages_passed/.test(e)), 'expected report stages_passed mismatch: ' + JSON.stringify(spBad.errors));
    const hhBad = mutate('head', (rep) => { rep.head_hash = 'f'.repeat(64); });
    assert.ok(hhBad.errors.some((e) => /dogfood-report\.json head_hash/.test(e)), 'expected report head_hash mismatch: ' + JSON.stringify(hhBad.errors));
    const jsonBad = mutate('json', () => '{not json');
    assert.ok(jsonBad.errors.some((e) => /dogfood-report\.json is not valid JSON/.test(e)), 'expected invalid report JSON error: ' + JSON.stringify(jsonBad.errors));
  });

  test('Wave P (P1 + P2): rathor verify cross-checks dogfood manifest stages_passed and stages_total even without dogfood-report.json', () => {
    const mk = (name) => {
      const d = path.join(tmpDir, 'wp-manifest-' + name);
      const df = run(process.execPath, [rathorCli, 'dogfood', '--out', d, '--no-rust', '--json']);
      assert.strictEqual(df.status, 0, df.stderr + df.stdout);
      return d;
    };
    const editManifest = (d, fn) => {
      const mp = path.join(d, 'manifest.json');
      const m = JSON.parse(fs.readFileSync(mp, 'utf8'));
      fn(m);
      fs.writeFileSync(mp, JSON.stringify(m, null, 2) + '\n');
    };
    // P1: no report, manifest stages_passed tampered
    const p1 = mk('sp-noreport');
    fs.rmSync(path.join(p1, 'dogfood-report.json'));
    assert.strictEqual(run(process.execPath, [rathorCli, 'verify', p1, '--json']).status, 0, 'dogfood bundle without report must still verify when consistent');
    editManifest(p1, (m) => { m.stages_passed = 3; });
    const r1 = run(process.execPath, [rathorCli, 'verify', p1, '--json']);
    assert.notStrictEqual(r1.status, 0, 'tampered manifest stages_passed without report must fail rathor verify');
    assert.ok(JSON.parse(r1.stdout).errors.some((e) => /manifest stages_passed/.test(e)), 'expected manifest stages_passed mismatch: ' + r1.stdout);
    // P2: manifest stages_total tampered (report present)
    const p2 = mk('st');
    editManifest(p2, (m) => { m.stages_total = 4; });
    const r2 = run(process.execPath, [rathorCli, 'verify', p2, '--json']);
    assert.notStrictEqual(r2.status, 0, 'tampered manifest stages_total must fail rathor verify');
    assert.ok(JSON.parse(r2.stdout).errors.some((e) => /manifest stages_total/.test(e)), 'expected manifest stages_total mismatch: ' + r2.stdout);
    // P2: no report, manifest stages_total tampered
    const p2b = mk('st-noreport');
    fs.rmSync(path.join(p2b, 'dogfood-report.json'));
    editManifest(p2b, (m) => { m.stages_total = 4; });
    const r2b = run(process.execPath, [rathorCli, 'verify', p2b, '--json']);
    assert.notStrictEqual(r2b.status, 0, 'tampered manifest stages_total without report must fail rathor verify');
  });

  test('Wave P (P3 + P4 + P5): rathor verify cross-checks dogfood-report.json stages[].passed, verify_result.ok and signed', () => {
    const mk = (name, extra) => {
      const d = path.join(tmpDir, 'wp-report-' + name);
      const df = run(process.execPath, [rathorCli, 'dogfood', '--out', d, '--no-rust', '--json'].concat(extra || []));
      assert.strictEqual(df.status, 0, df.stderr + df.stdout);
      return d;
    };
    const mutate = (d, fn) => {
      const rp = path.join(d, 'dogfood-report.json');
      const rep = JSON.parse(fs.readFileSync(rp, 'utf8'));
      fn(rep);
      fs.writeFileSync(rp, JSON.stringify(rep, null, 2) + '\n');
      return run(process.execPath, [rathorCli, 'verify', d, '--json']);
    };
    // P3
    const p3 = mk('stages');
    const r3 = mutate(p3, (rep) => { rep.stages[0].passed = false; });
    assert.notStrictEqual(r3.status, 0, 'tampered report stages[0].passed must fail rathor verify');
    assert.ok(JSON.parse(r3.stdout).errors.some((e) => /stages\[0\]\.passed/.test(e)), 'expected stages[0].passed mismatch: ' + r3.stdout);
    const p3b = mk('stages-len');
    const r3b = mutate(p3b, (rep) => { rep.stages.pop(); });
    assert.notStrictEqual(r3b.status, 0, 'report stages length mismatch must fail rathor verify');
    // P4
    const p4 = mk('vr');
    const r4 = mutate(p4, (rep) => { rep.verify_result.ok = false; });
    assert.notStrictEqual(r4.status, 0, 'tampered report verify_result.ok must fail rathor verify');
    assert.ok(JSON.parse(r4.stdout).errors.some((e) => /verify_result\.ok/.test(e)), 'expected verify_result.ok mismatch: ' + r4.stdout);
    // P5: unsigned bundle claiming signed=true
    const p5 = mk('signed-unsigned');
    assert.ok(!fs.existsSync(path.join(p5, 'signature.json')));
    const r5 = mutate(p5, (rep) => { rep.signed = true; });
    assert.notStrictEqual(r5.status, 0, 'unsigned bundle with report signed=true must fail rathor verify');
    assert.ok(JSON.parse(r5.stdout).errors.some((e) => /dogfood-report\.json signed/.test(e)), 'expected signed mismatch: ' + r5.stdout);
    // P5: signed bundle verifies, then claiming signed=false fails
    const { privateKey } = crypto.generateKeyPairSync('ed25519');
    const privPath = path.join(tmpDir, 'wp-priv.pem');
    fs.writeFileSync(privPath, privateKey.export({ type: 'pkcs8', format: 'pem' }));
    const p5s = mk('signed', ['--sign-key', privPath, '--key-id', 'wave-p-key']);
    assert.ok(fs.existsSync(path.join(p5s, 'signature.json')));
    const okSigned = run(process.execPath, [rathorCli, 'verify', p5s, '--json']);
    assert.strictEqual(okSigned.status, 0, 'clean signed dogfood bundle must verify: ' + okSigned.stdout + okSigned.stderr);
    const r5s = mutate(p5s, (rep) => { rep.signed = false; });
    assert.notStrictEqual(r5s.status, 0, 'signed bundle with report signed=false must fail rathor verify');
  });


  test('Wave Q (Q1 + Q2 + Q3 + Q5): rathor verify cross-checks dogfood-report.json schema, verify_result.count, verify_result.head_hash and stages[].reason_codes', () => {
    const mk = (name) => {
      const d = path.join(tmpDir, 'wq-report-' + name);
      const df = run(process.execPath, [rathorCli, 'dogfood', '--out', d, '--no-rust', '--json']);
      assert.strictEqual(df.status, 0, df.stderr + df.stdout);
      const ok = run(process.execPath, [rathorCli, 'verify', d, '--json']);
      assert.strictEqual(ok.status, 0, 'clean dogfood bundle must verify: ' + ok.stdout + ok.stderr);
      return d;
    };
    const mutate = (d, fn) => {
      const rp = path.join(d, 'dogfood-report.json');
      const rep = JSON.parse(fs.readFileSync(rp, 'utf8'));
      fn(rep);
      fs.writeFileSync(rp, JSON.stringify(rep, null, 2) + '\n');
      return run(process.execPath, [rathorCli, 'verify', d, '--json']);
    };
    const expectFail = (r, re, msg) => {
      assert.notStrictEqual(r.status, 0, msg + ' must fail rathor verify');
      const j = JSON.parse(r.stdout);
      assert.strictEqual(j.ok, false);
      assert.ok(j.errors.some((e) => re.test(e)), 'expected ' + msg + ': ' + r.stdout);
    };
    // Q1
    expectFail(mutate(mk('schema'), (rep) => { rep.schema = 'OTHER'; }), /dogfood-report\.json schema "OTHER"/, 'report schema OTHER');
    expectFail(mutate(mk('schema-missing'), (rep) => { delete rep.schema; }), /dogfood-report\.json schema undefined/, 'missing report schema');
    // Q2
    expectFail(mutate(mk('vr-count'), (rep) => { rep.verify_result.count = 3; }), /verify_result\.count 3 != verified receipt count 9/, 'report verify_result.count 3');
    expectFail(mutate(mk('vr-count-missing'), (rep) => { delete rep.verify_result.count; }), /verify_result\.count undefined/, 'missing verify_result.count');
    // Q3
    expectFail(mutate(mk('vr-head'), (rep) => { rep.verify_result.head_hash = 'f'.repeat(64); }), /verify_result\.head_hash "f{64}"/, 'report verify_result.head_hash altered');
    expectFail(mutate(mk('vr-head-missing'), (rep) => { delete rep.verify_result.head_hash; }), /verify_result\.head_hash undefined/, 'missing verify_result.head_hash');
    // Q5
    expectFail(mutate(mk('reasons'), (rep) => { rep.stages[0].reason_codes = ['FENCA_DOCS_FAIL']; }), /stages\[0\]\.reason_codes \["FENCA_DOCS_FAIL"\] != receipt reason_codes \["FENCA_DOCS_OK"\]/, 'report stages[0].reason_codes altered');
    expectFail(mutate(mk('reasons-missing'), (rep) => { delete rep.stages[0].reason_codes; }), /stages\[0\]\.reason_codes undefined/, 'missing stages[0].reason_codes');
    expectFail(mutate(mk('reasons-extra'), (rep) => { rep.stages[0].reason_codes = ['FENCA_DOCS_OK', 'X']; }), /stages\[0\]\.reason_codes/, 'extra stages[0].reason_codes entry');
  });

  test('Wave Q (Q4): rathor verify cross-checks dogfood manifest.json sources against the distinct receipt sources', () => {
    const mk = (name, dropReport) => {
      const d = path.join(tmpDir, 'wq-sources-' + name);
      const df = run(process.execPath, [rathorCli, 'dogfood', '--out', d, '--no-rust', '--json']);
      assert.strictEqual(df.status, 0, df.stderr + df.stdout);
      if (dropReport) fs.rmSync(path.join(d, 'dogfood-report.json'));
      return d;
    };
    const edit = (d, fn) => {
      const mp = path.join(d, 'manifest.json');
      const m = JSON.parse(fs.readFileSync(mp, 'utf8'));
      fn(m);
      fs.writeFileSync(mp, JSON.stringify(m, null, 2) + '\n');
      return run(process.execPath, [rathorCli, 'verify', d, '--json']);
    };
    const cases = [
      ['drop-council', false, (m) => { m.sources = m.sources.filter((s) => s !== 'council'); }],
      ['drop-council-noreport', true, (m) => { m.sources = m.sources.filter((s) => s !== 'council'); }],
      ['missing', false, (m) => { delete m.sources; }],
      ['reordered', false, (m) => { m.sources = m.sources.slice().reverse(); }],
      ['duplicate', false, (m) => { m.sources = m.sources.concat(['council']); }],
      ['extra', false, (m) => { m.sources = m.sources.concat(['mercy-security']).sort(); }],
    ];
    for (const [name, drop, fn] of cases) {
      const r = edit(mk(name, drop), fn);
      assert.notStrictEqual(r.status, 0, 'tampered manifest sources (' + name + ') must fail rathor verify');
      assert.ok(JSON.parse(r.stdout).errors.some((e) => /manifest sources/.test(e)), 'expected manifest sources mismatch (' + name + '): ' + r.stdout);
    }
  });

  test('Wave Q: rathor verify fails closed when a present dogfood-report.json lacks stages, verify_result or signed, and reports a wrong manifest stages_passed once', () => {
    const mk = (name) => {
      const d = path.join(tmpDir, 'wq-missing-' + name);
      const df = run(process.execPath, [rathorCli, 'dogfood', '--out', d, '--no-rust', '--json']);
      assert.strictEqual(df.status, 0, df.stderr + df.stdout);
      return d;
    };
    for (const field of ['stages', 'verify_result', 'signed']) {
      const d = mk(field);
      const rp = path.join(d, 'dogfood-report.json');
      const rep = JSON.parse(fs.readFileSync(rp, 'utf8'));
      delete rep[field];
      fs.writeFileSync(rp, JSON.stringify(rep, null, 2) + '\n');
      const r = run(process.execPath, [rathorCli, 'verify', d, '--json']);
      assert.notStrictEqual(r.status, 0, 'dogfood-report.json without ' + field + ' must fail rathor verify');
      const re = new RegExp('dogfood-report\\.json ' + field + ' missing');
      assert.ok(JSON.parse(r.stdout).errors.some((e) => re.test(e)), 'expected ' + field + ' missing error: ' + r.stdout);
    }
    // Offering Court nit: wrong manifest stages_passed is reported exactly once when the report is present.
    const d = mk('dup');
    const mp = path.join(d, 'manifest.json');
    const m = JSON.parse(fs.readFileSync(mp, 'utf8'));
    m.stages_passed = 3;
    fs.writeFileSync(mp, JSON.stringify(m, null, 2) + '\n');
    const r = run(process.execPath, [rathorCli, 'verify', d, '--json']);
    assert.notStrictEqual(r.status, 0, 'tampered manifest stages_passed must fail rathor verify');
    const hits = JSON.parse(r.stdout).errors.filter((e) => /^manifest stages_passed /.test(e));
    assert.strictEqual(hits.length, 1, 'manifest stages_passed mismatch must be reported once: ' + r.stdout);
  });

  console.log('ALL ' + passed + ' WAVE D DOGFOOD TESTS PASSED');
} finally {
  fs.rmSync(tmpDir, { recursive: true, force: true });
}
