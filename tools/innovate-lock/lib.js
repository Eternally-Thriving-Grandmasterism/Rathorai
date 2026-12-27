'use strict';

// RATHOR.AI™ INNOVATE-LOCK-1 Packet Generator + FENCA Seed Audit + Idea Recycler Ledger
// Zero external dependencies (invokes compiled Rust binaries innovate & fenca_audit).
// © 2026 Autonomicity Games Inc. | Author: Sherif (AlphaProMega) Botros

const crypto = require('crypto');
const fs = require('fs');
const os = require('os');
const path = require('path');
const { spawnSync } = require('child_process');

const MAX_BASE_IDEAS = 40;
const PACKET_SCHEMA = 'INNOVATE-LOCK-1';

function canonical(value) {
  if (value === null || typeof value !== 'object') return JSON.stringify(value);
  if (Array.isArray(value)) return '[' + value.map(canonical).join(',') + ']';
  const keys = Object.keys(value).sort();
  return '{' + keys.map((k) => JSON.stringify(k) + ':' + canonical(value[k])).join(',') + '}';
}

function sha256(text) {
  return crypto.createHash('sha256').update(text, 'utf8').digest('hex');
}

function resolveBinary(repoRoot, binName, crateName) {
  const candidates = [
    path.join(repoRoot, 'target', 'release', binName),
    path.join(repoRoot, 'target', 'debug', binName),
  ];
  for (const c of candidates) {
    if (fs.existsSync(c)) return { cmd: c, prefixArgs: [] };
  }
  return { cmd: 'cargo', prefixArgs: ['run', '-q', '-p', crateName, '--bin', binName, '--'] };
}

function runTool(repoRoot, binName, crateName, args, stdinText) {
  const { cmd, prefixArgs } = resolveBinary(repoRoot, binName, crateName);
  const res = spawnSync(cmd, prefixArgs.concat(args), {
    cwd: repoRoot,
    input: stdinText,
    encoding: 'utf8',
  });
  if (res.error) throw res.error;
  return {
    status: typeof res.status === 'number' ? res.status : 1,
    stdout: res.stdout || '',
    stderr: res.stderr || '',
  };
}

function parseBaseIdeas(ideasPath) {
  if (!ideasPath || !fs.existsSync(ideasPath)) {
    throw new Error('missing ideas input file: ' + String(ideasPath));
  }
  const raw = fs.readFileSync(ideasPath, 'utf8');
  let parsed;
  try {
    parsed = JSON.parse(raw);
  } catch (e) {
    throw new Error('ideas file is not valid JSON: ' + e.message);
  }
  const list = Array.isArray(parsed)
    ? parsed
    : (parsed && Array.isArray(parsed.base_ideas) ? parsed.base_ideas : null);
  if (!list) {
    throw new Error('ideas JSON must be an array or { "base_ideas": [...] }');
  }
  if (list.length === 0) {
    throw new Error('ideas input must contain at least 1 base idea');
  }
  if (list.length > MAX_BASE_IDEAS) {
    throw new Error('ideas input exceeds hard cap of ' + MAX_BASE_IDEAS + ' base ideas (got ' + list.length + ')');
  }
  return list.map((item, idx) => {
    if (typeof item === 'string') {
      return { text: item.trim(), sources: [], evidence: null, _idx: idx };
    }
    if (item && typeof item === 'object') {
      const text = String(item.text || item.summary || item.title || '').trim();
      const sources = Array.isArray(item.sources) ? item.sources.map(String).filter(Boolean) : [];
      const evidence = typeof item.evidence === 'string' && item.evidence.trim() ? item.evidence.trim() : null;
      return { text, sources, evidence, _idx: idx };
    }
    throw new Error('base idea at index ' + idx + ' must be a string or object');
  }).filter((i) => i.text.length > 0);
}

function runInnovateSeeds(repoRoot, ideasPath) {
  const res = runTool(repoRoot, 'innovate', 'innovations-generator', [ideasPath]);
  if (res.status !== 0) {
    throw new Error('innovate failed (exit ' + res.status + '): ' + res.stderr.trim());
  }
  const report = JSON.parse(res.stdout);
  if (!report || !Array.isArray(report.seeds)) {
    throw new Error('innovate returned unexpected JSON without seeds[]');
  }
  return report.seeds;
}

function checkClaimTierGate(seeds) {
  const failures = [];
  for (const seed of seeds) {
    const sources = Array.isArray(seed.sources) ? seed.sources.filter(Boolean) : [];
    if (seed.claim_tier === 'idea' && sources.length === 0) {
      failures.push('seed #' + seed.rank + ' ("' + seed.title + '") is idea-tier without a cited source/anchor');
    }
  }
  return {
    passed: failures.length === 0,
    failures,
  };
}

function runFencaAuditOnSeeds(repoRoot, seeds) {
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'fenca-seeds-'));
  try {
    const files = seeds.map((seed) => {
      const p = path.join(tmpDir, 'seed-' + seed.rank + '.txt');
      const lines = [
        seed.title || '',
        seed.summary || '',
        'Kill test: ' + (seed.kill_test || ''),
      ];
      if (Array.isArray(seed.sources) && seed.sources.length > 0) {
        lines.push('Sources: ' + seed.sources.join(', '));
      }
      fs.writeFileSync(p, lines.join('\n') + '\n', 'utf8');
      return { rank: seed.rank, path: p };
    });
    const res = runTool(repoRoot, 'fenca_audit', 'fenca', files.map((f) => f.path));
    if (res.status === 2) {
      throw new Error('fenca_audit I/O error: ' + res.stderr.trim());
    }
    const reports = JSON.parse(res.stdout);
    const seedReports = reports.map((r, i) => ({
      rank: files[i].rank,
      passed: Boolean(r.passed),
      audit_score: r.audit_score,
      checks_performed: r.checks_performed || [],
      reasons: r.reasons || [],
    }));
    const passed = res.status === 0 && seedReports.every((r) => r.passed);
    return {
      passed,
      exit_code: res.status,
      seed_reports: seedReports,
    };
  } finally {
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }
}

function runScreenName(repoRoot, names, cast) {
  if (!Array.isArray(names) || names.length === 0) {
    return {
      executed: false,
      passed: true,
      exit_code: 0,
      names: [],
      cast: cast || [],
      output: 'No new candidate names supplied.',
    };
  }
  const args = ['screen-name'];
  if (Array.isArray(cast) && cast.length > 0) {
    args.push('--cast', cast.join(','));
  }
  args.push(...names);
  const res = runTool(repoRoot, 'innovate', 'innovations-generator', args);
  return {
    executed: true,
    passed: res.status === 0,
    exit_code: res.status,
    names: names.slice(),
    cast: (cast || []).slice(),
    output: res.stdout.trim(),
  };
}

function buildRecyclerLedger(baseIdeas, seeds) {
  const seedCorpus = seeds
    .map((s) => ((s.title || '') + ' ' + (s.summary || '')).toLowerCase())
    .join('\n');
  const cutIdeas = [];
  for (const idea of baseIdeas) {
    const norm = idea.text.toLowerCase();
    if (!seedCorpus.includes(norm)) {
      const entry = { text: idea.text };
      if (idea.sources.length > 0) entry.sources = idea.sources;
      if (idea.evidence) entry.evidence = idea.evidence;
      cutIdeas.push(entry);
    }
  }
  return {
    schema: 'INNOVATE-RECYCLER-LEDGER-1',
    base_ideas: cutIdeas,
    recycled_count: cutIdeas.length,
  };
}

function buildInnovateLockPacket(options) {
  const repoRoot = options.repoRoot || path.resolve(__dirname, '../..');
  const project = String(options.project || '').trim();
  if (!project) {
    throw new Error('missing required --project <id>');
  }
  const baseIdeas = parseBaseIdeas(options.ideasPath);
  const seeds = runInnovateSeeds(repoRoot, options.ideasPath);
  const claimTierGate = checkClaimTierGate(seeds);
  const fencaAudit = runFencaAuditOnSeeds(repoRoot, seeds);
  const screenName = runScreenName(repoRoot, options.names || [], options.cast || []);
  const recycler = buildRecyclerLedger(baseIdeas, seeds);

  const killTestTemplate = seeds.map((s) => ({
    rank: s.rank,
    title: s.title,
    claim_tier: s.claim_tier,
    kill_test: s.kill_test,
    canon_ed4_check: 'PENDING',
    tolc8_check: 'PENDING',
    verdict: 'PENDING',
    notes: '',
  }));

  const mercyCheck = {
    required: true,
    status: options.mercyCheckStatus || 'PENDING',
    reviewer: options.mercyCheckReviewer || null,
    note: options.mercyCheckNote || 'Confirm zero cruelty, zero overclaim, and clean attribution before production.',
  };

  const gatesPassed = claimTierGate.passed && fencaAudit.passed && screenName.passed;
  const failures = [];
  if (!claimTierGate.passed) failures.push(...claimTierGate.failures.map((f) => 'claim_tier: ' + f));
  if (!fencaAudit.passed) {
    for (const r of fencaAudit.seed_reports) {
      if (!r.passed) {
        failures.push('fenca seed #' + r.rank + ': ' + (r.reasons.join('; ') || 'audit failed'));
      }
    }
  }
  if (!screenName.passed) {
    failures.push('screen-name exited with code ' + screenName.exit_code);
  }

  const packet = {
    schema: PACKET_SCHEMA,
    project,
    base_idea_count: baseIdeas.length,
    seeds,
    claim_tier_gate: claimTierGate,
    fenca_audit: fencaAudit,
    screen_name: screenName,
    kill_test_log: killTestTemplate,
    mercy_check: mercyCheck,
    recycler_summary: {
      carried_forward_count: recycler.recycled_count,
    },
    passed: gatesPassed,
    failures,
  };
  packet.packet_sha256 = sha256(canonical(packet));

  if (options.outDir) {
    fs.mkdirSync(options.outDir, { recursive: true });
    fs.writeFileSync(
      path.join(options.outDir, 'packet.json'),
      JSON.stringify(packet, null, 2) + '\n',
      'utf8'
    );
    const recyclerPath = options.recyclerOut || path.join(options.outDir, 'recycled-next-ideas.json');
    fs.writeFileSync(recyclerPath, JSON.stringify(recycler, null, 2) + '\n', 'utf8');
  } else if (options.recyclerOut) {
    fs.mkdirSync(path.dirname(options.recyclerOut), { recursive: true });
    fs.writeFileSync(options.recyclerOut, JSON.stringify(recycler, null, 2) + '\n', 'utf8');
  }

  return { packet, recycler };
}

module.exports = {
  MAX_BASE_IDEAS,
  PACKET_SCHEMA,
  parseBaseIdeas,
  checkClaimTierGate,
  buildRecyclerLedger,
  buildInnovateLockPacket,
};
