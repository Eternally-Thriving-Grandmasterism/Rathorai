#!/usr/bin/env node
'use strict';

// RATHOR.AI™ Self-Governance Dogfood CLI (`rathor dogfood`)
// Zero external dependencies.
// © 2026 Autonomicity Games Inc. | Author: Sherif (AlphaProMega) Botros

const { runDogfoodAudit } = require('./lib');

function printHelp() {
  console.log([
    'rathor dogfood — RATHOR.AI offline self-governance audit loop (RATHORAI-DOGFOOD-1)',
    '',
    'Runs FENCA doc audit, Adapter SDK conformance, standing Council admission vote,',
    'CycloneDX 1.5 SBOM check, N=10 bench determinism check, provenance manifest checksums,',
    'and claim/secrets sweep; emits a chained RT-RECEIPT-v1 bundle and verifies it.',
    '',
    'Usage:',
    '  rathor dogfood [--out <dir>] [--timestamp <ISO-UTC>] [--sign-key <PEM>] [--key-id <id>] [--no-rust] [--json]',
    '  rathor dogfood --help',
  ].join('\n'));
}

async function main(argv) {
  const args = argv.slice(2);
  if (args.includes('--help') || args.includes('-h')) {
    printHelp();
    process.exit(0);
  }
  const opts = {};
  let asJson = false;
  for (let i = 0; i < args.length; i++) {
    const a = args[i];
    if (a === '--out') opts.outDir = args[++i];
    else if (a === '--timestamp') opts.timestampUtc = args[++i];
    else if (a === '--sign-key') opts.signKeyPath = args[++i];
    else if (a === '--key-id') opts.keyId = args[++i];
    else if (a === '--no-rust') opts.noRust = true;
    else if (a === '--json') asJson = true;
    else {
      console.error('Unknown argument: ' + a);
      process.exit(2);
    }
  }

  const report = await runDogfoodAudit(opts);
  if (asJson) {
    console.log(JSON.stringify(report, null, 2));
  } else if (report.ok) {
    console.log(
      'DOGFOOD OK | stages=' + report.stages_passed + '/' + report.stages_total +
      ' verified=' + report.verify_result.ok +
      ' head_hash=' + report.head_hash +
      ' bundle=' + report.bundle_dir
    );
  } else {
    console.error('DOGFOOD FAIL | stages=' + report.stages_passed + '/' + report.stages_total + ' verified=' + report.verify_result.ok);
    for (const s of report.stages) {
      if (!s.passed) console.error('  - stage ' + s.name + ': ' + JSON.stringify(s.engine_record));
    }
    for (const err of (report.verify_result.errors || [])) {
      console.error('  - verify: ' + err);
    }
  }
  process.exit(report.ok ? 0 : 1);
}

if (require.main === module) {
  main(process.argv).catch((err) => { console.error('DOGFOOD ERROR: ' + err.message); process.exit(1); });
}
