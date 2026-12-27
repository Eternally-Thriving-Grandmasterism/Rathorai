#!/usr/bin/env node
'use strict';

// RATHOR.AI™ Unified Top-Level CLI (`rathor <subcommand>`)
// Zero external dependencies.
// © 2026 Autonomicity Games Inc. | Author: Sherif (AlphaProMega) Botros

const path = require('path');
const { spawnSync } = require('child_process');
const { verifyTarget } = require('./verify');

const SUBCOMMANDS = {
  dogfood: path.resolve(__dirname, '../dogfood/cli.js'),
  policy: path.resolve(__dirname, '../adapter-sdk/cli.js'),
  'innovate-lock': path.resolve(__dirname, '../innovate-lock/cli.js'),
  sbom: path.resolve(__dirname, '../sbom/generate-sbom.js'),
  provenance: path.resolve(__dirname, '../provenance/cli.js'),
  bench: path.resolve(__dirname, '../bench/run-bench.js'),
  fuzz: path.resolve(__dirname, '../fuzz/run-fuzz.js'),
};

function printHelp() {
  console.log([
    'rathor — RATHOR.AI unified offline governance, verification & self-audit CLI',
    '',
    'Usage:',
    '  rathor verify <bundle-dir-or-file> [--public-key <PEM>] [--keyring <keyring.json>] [--as-of <ISO-UTC>] [--require-signature] [--json]',
    '  rathor dogfood [--out <dir>] [--timestamp <ISO-UTC>] [--sign-key <PEM>] [--key-id <id>] [--no-rust] [--json]',
    '  rathor policy <lint|test|conformance> [...]',
    '  rathor innovate-lock --project <id> --ideas <ideas.json> --out <dir> [...]',
    '  rathor sbom [--out <file>] [--check] [--check-vendored-sync] [--strict-extra] [--refresh-vendored-lock [lock.json]]',
    '  rathor provenance <keygen|manifest|sign|verify> [...]',
    '  rathor bench [--with-rust] [--check-baseline [file]] [--max-regression-pct <N>] [--update-baseline [file] [--from-report <report.json>]] [--out <file>]',
    '  rathor fuzz',
    '  rathor --help',
    '',
    'Supported verify formats (auto-detected):',
    '  - RT-RECEIPT-v1 bundle directory (receipts.jsonl + manifest.json + optional signature.json)',
    '  - RT-RECEIPT-v1 JSONL file (mercy-demo-harness, council_simulator, dogfood, cross-engine bundles)',
    '  - foundry-adapter audit bundle directory (events.jsonl + manifest.json + optional signature.json)',
    '  - RT-EVIDENCE-v1 JSONL / JSON array (lattice-conductor-v14)',
  ].join('\n'));
}

function runVerify(args) {
  let target = null;
  let publicKeyPath = null;
  let keyringPath = null;
  let asOfUtc = null;
  let requireSignature = false;
  let asJson = false;
  for (let i = 1; i < args.length; i++) {
    const a = args[i];
    if (a === '--help' || a === '-h') {
      printHelp();
      process.exit(0);
    } else if (a === '--public-key') {
      publicKeyPath = args[++i];
    } else if (a === '--keyring') {
      keyringPath = args[++i];
    } else if (a === '--as-of') {
      asOfUtc = args[++i];
    } else if (a === '--require-signature') {
      requireSignature = true;
    } else if (a === '--json') {
      asJson = true;
    } else if (!target) {
      target = a;
    }
  }
  if (!target) {
    console.error('Usage: rathor verify <bundle-dir-or-file> [--public-key <PEM>] [--keyring <keyring.json>] [--as-of <ISO-UTC>] [--require-signature] [--json]');
    process.exit(2);
  }
  const res = verifyTarget(target, { publicKeyPath, keyringPath, asOfUtc, requireSignature });
  if (asJson) {
    console.log(JSON.stringify(res, null, 2));
  } else if (res.ok) {
    console.log(
      'VERIFY OK | format=' + res.format +
      ' count=' + res.count +
      ' sources=' + res.sources.join(',') +
      ' head_hash=' + res.head_hash
    );
  } else {
    console.error('VERIFY FAIL | format=' + res.format);
    for (const err of res.errors) console.error('  - ' + err);
  }
  process.exit(res.ok ? 0 : 1);
}

function delegateSubcommand(cmd, restArgs) {
  const scriptPath = SUBCOMMANDS[cmd];
  // `rathor policy <lint|test|conformance>` forwards `policy` prefix expected by adapter-sdk/cli.js except for `conformance`.
  const forwarded =
    cmd === 'policy' && restArgs.length > 0 && restArgs[0] !== 'conformance' && restArgs[0] !== '--help' && restArgs[0] !== '-h'
      ? ['policy'].concat(restArgs)
      : restArgs;
  const res = spawnSync(process.execPath, [scriptPath].concat(forwarded), {
    stdio: 'inherit',
  });
  if (res.error) {
    console.error('Failed to run rathor ' + cmd + ': ' + res.error.message);
    process.exit(1);
  }
  process.exit(typeof res.status === 'number' ? res.status : 1);
}

function main(argv) {
  const args = argv.slice(2);
  if (args.length === 0 || args[0] === '--help' || args[0] === '-h') {
    printHelp();
    process.exit(0);
  }
  const cmd = args[0];
  if (cmd === 'verify') {
    runVerify(args);
    return;
  }
  if (Object.prototype.hasOwnProperty.call(SUBCOMMANDS, cmd)) {
    delegateSubcommand(cmd, args.slice(1));
    return;
  }
  console.error(
    'Unknown command: ' + cmd +
    ' (expected: verify, dogfood, policy, innovate-lock, sbom, provenance, bench, fuzz)'
  );
  process.exit(2);
}

if (require.main === module) {
  main(process.argv);
}
