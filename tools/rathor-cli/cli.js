#!/usr/bin/env node
'use strict';

// RATHOR.AI™ Single Unified Verification CLI (`rathor verify <bundle>`)
// Zero external dependencies.
// © 2026 Autonomicity Games Inc. | Author: Sherif (AlphaProMega) Botros

const { verifyTarget } = require('./verify');

function printHelp() {
  console.log([
    'rathor — RATHOR.AI unified offline receipt & bundle verifier',
    '',
    'Usage:',
    '  rathor verify <bundle-dir-or-file> [--public-key <PEM>] [--keyring <keyring.json>] [--as-of <ISO-UTC>] [--require-signature] [--json]',
    '  rathor --help',
    '',
    'Supported formats (auto-detected):',
    '  - RT-RECEIPT-v1 bundle directory (receipts.jsonl + manifest.json + optional signature.json)',
    '  - RT-RECEIPT-v1 JSONL file (mercy-demo-harness, council_simulator, cross-engine bundles)',
    '  - foundry-adapter audit bundle directory (events.jsonl + manifest.json + optional signature.json)',
    '  - RT-EVIDENCE-v1 JSONL / JSON array (lattice-conductor-v14)',
  ].join('\n'));
}

function main(argv) {
  const args = argv.slice(2);
  if (args.length === 0 || args.includes('--help') || args.includes('-h')) {
    printHelp();
    process.exit(0);
  }
  const cmd = args[0];
  if (cmd !== 'verify') {
    console.error('Unknown command: ' + cmd + ' (expected: verify)');
    process.exit(2);
  }
  let target = null;
  let publicKeyPath = null;
  let keyringPath = null;
  let asOfUtc = null;
  let requireSignature = false;
  let asJson = false;
  for (let i = 1; i < args.length; i++) {
    const a = args[i];
    if (a === '--public-key') {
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
    console.error('Usage: rathor verify <bundle-dir-or-file> [--public-key <PEM>] [--require-signature] [--json]');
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

if (require.main === module) {
  main(process.argv);
}
