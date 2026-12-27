#!/usr/bin/env node
'use strict';

// RATHOR.AI™ INNOVATE-LOCK-1 Packet CLI
// © 2026 Autonomicity Games Inc. | Author: Sherif (AlphaProMega) Botros

const { buildInnovateLockPacket } = require('./lib');

function printHelp() {
  console.log([
    'innovate-lock — INNOVATE-LOCK-1 deterministic packet generator & FENCA seed gate',
    '',
    'Usage:',
    '  node tools/innovate-lock/cli.js --project <id> --ideas <ideas.json> --out <dir>',
    '    [--names <n1,n2,...>] [--cast <c1,c2,...>] [--recycler-out <next-ideas.json>]',
    '    [--mercy-status <PENDING|PASS>] [--json]',
    '',
    'Exit 0 when Cap-of-3 seeds, Claim-Tier Gate, FENCA content audit, and screen-name all PASS.',
    'Exit 1 when any gate fails or required input is missing.',
  ].join('\n'));
}

function main(argv) {
  const args = argv.slice(2);
  if (args.length === 0 || args.includes('--help') || args.includes('-h')) {
    printHelp();
    process.exit(0);
  }
  const opts = { names: [], cast: [] };
  let asJson = false;
  for (let i = 0; i < args.length; i++) {
    const a = args[i];
    if (a === '--project') opts.project = args[++i];
    else if (a === '--ideas') opts.ideasPath = args[++i];
    else if (a === '--out') opts.outDir = args[++i];
    else if (a === '--recycler-out') opts.recyclerOut = args[++i];
    else if (a === '--names') opts.names = String(args[++i] || '').split(',').map((s) => s.trim()).filter(Boolean);
    else if (a === '--cast') opts.cast = String(args[++i] || '').split(',').map((s) => s.trim()).filter(Boolean);
    else if (a === '--mercy-status') opts.mercyCheckStatus = args[++i];
    else if (a === '--json') asJson = true;
    else {
      console.error('Unknown argument: ' + a);
      process.exit(1);
    }
  }
  try {
    const { packet } = buildInnovateLockPacket(opts);
    if (asJson) {
      console.log(JSON.stringify(packet, null, 2));
    } else if (packet.passed) {
      console.log(
        'INNOVATE-LOCK-1 PASS | project=' + packet.project +
        ' seeds=' + packet.seeds.length +
        ' recycled=' + packet.recycler_summary.carried_forward_count +
        ' packet_sha256=' + packet.packet_sha256
      );
    } else {
      console.error('INNOVATE-LOCK-1 FAIL | project=' + packet.project);
      for (const f of packet.failures) console.error('  - ' + f);
    }
    process.exit(packet.passed ? 0 : 1);
  } catch (err) {
    console.error('INNOVATE-LOCK-1 ERROR: ' + err.message);
    process.exit(1);
  }
}

if (require.main === module) {
  main(process.argv);
}
