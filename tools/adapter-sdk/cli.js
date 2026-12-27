#!/usr/bin/env node
'use strict';

// RATHOR.AI™ Adapter & Policy-Pack SDK CLI
// Zero external dependencies. Offline.
// © 2026 Autonomicity Games Inc. | Author: Sherif (AlphaProMega) Botros

const sdk = require('./lib');

function printHelp() {
  console.log([
    'rathor-adapter-sdk — Policy pack linter, fixture tester & adapter conformance CLI',
    '',
    'Commands:',
    '  policy lint <pack.json>',
    '  policy test <pack.json> <fixtures.json>',
    '  conformance <adapter-module.js>',
  ].join('\n'));
}

async function main(argv) {
  const args = argv.slice(2);
  if (args.length === 0 || args.includes('--help') || args.includes('-h')) {
    printHelp();
    process.exit(0);
  }
  if (args[0] === 'policy' && args[1] === 'lint' && args[2]) {
    const res = sdk.lintPolicyPackFile(args[2]);
    if (!res.ok) {
      console.error('POLICY LINT FAIL:');
      for (const e of res.errors) console.error('  - ' + e);
      process.exit(1);
    }
    console.log('POLICY LINT OK | ' + args[2]);
    process.exit(0);
  }
  if (args[0] === 'policy' && args[1] === 'test' && args[2] && args[3]) {
    const res = sdk.testPolicyPack(args[2], args[3]);
    if (!res.ok) {
      console.error('POLICY TEST FAIL (' + res.passed + '/' + res.total + '):');
      for (const f of res.failures) console.error('  - ' + f);
      process.exit(1);
    }
    console.log('POLICY TEST OK | ' + res.passed + '/' + res.total + ' fixtures matched');
    process.exit(0);
  }
  if (args[0] === 'conformance' && args[1]) {
    const res = await sdk.runConformance(args[1]);
    if (!res.ok) {
      console.error('CONFORMANCE FAIL | adapter=' + res.adapter);
      for (const e of res.errors) console.error('  - ' + e);
      process.exit(1);
    }
    console.log('CONFORMANCE OK | adapter=' + res.adapter + ' checks=' + res.passed + '/' + res.total);
    process.exit(0);
  }
  printHelp();
  process.exit(2);
}

if (require.main === module) {
  main(process.argv).catch((e) => {
    console.error('ERROR: ' + e.message);
    process.exit(1);
  });
}
