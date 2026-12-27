#!/usr/bin/env node
'use strict';

// RATHOR.AI™ Offline Provenance CLI
// Zero external dependencies. Offline.
// © 2026 Autonomicity Games Inc. | Author: Sherif (AlphaProMega) Botros

const fs = require('fs');
const path = require('path');
const prov = require('./lib');

function printHelp() {
  console.log([
    'rathor-provenance — Offline Ed25519 release manifest & checksum provenance CLI',
    '',
    'Commands:',
    '  keygen   --out-dir <dir> --key-id <id> [--rotated-from <prev>] [--expires-at <ISO>]',
    '  manifest <target-dir> --out <manifest.json> [--name <name>] [--version <ver>]',
    '  sign     <manifest.json> --private-key <PEM> --out <sig.json> [--key-id <id>] [--rotated-from <prev>] [--expires-at <ISO>]',
    '  verify   <manifest.json> [--signature <sig.json>] [--base-dir <dir>] [--public-key <PEM>] [--keyring <keyring.json>] [--as-of <ISO>] [--require-signature]',
  ].join('\n'));
}

function getFlag(args, name) {
  const idx = args.indexOf(name);
  return idx !== -1 && idx + 1 < args.length ? args[idx + 1] : null;
}

function main(argv) {
  const args = argv.slice(2);
  if (args.length === 0 || args.includes('--help') || args.includes('-h')) {
    printHelp();
    process.exit(0);
  }
  const cmd = args[0];
  try {
    if (cmd === 'keygen') {
      const outDir = getFlag(args, '--out-dir');
      const keyId = getFlag(args, '--key-id') || 'rathor-key-1';
      if (!outDir) throw new Error('--out-dir is required');
      const kp = prov.generateEd25519Keypair({
        key_id: keyId,
        rotated_from: getFlag(args, '--rotated-from') || undefined,
        expires_at_utc: getFlag(args, '--expires-at') || undefined,
      });
      fs.mkdirSync(outDir, { recursive: true });
      fs.writeFileSync(path.join(outDir, keyId + '.private.pem'), kp.private_key_pem, { mode: 0o600 });
      fs.writeFileSync(path.join(outDir, keyId + '.public.pem'), kp.public_key_pem, 'utf8');
      fs.writeFileSync(path.join(outDir, keyId + '.keyring-entry.json'), JSON.stringify(kp.keyring_entry, null, 2) + '\n', 'utf8');
      console.log('KEYGEN OK | key_id=' + kp.key_id + ' sha256=' + kp.public_key_sha256);
    } else if (cmd === 'manifest') {
      const targetDir = args[1];
      const outPath = getFlag(args, '--out');
      if (!targetDir || !outPath) throw new Error('Usage: manifest <target-dir> --out <manifest.json>');
      const manifest = prov.buildReleaseManifest(targetDir, {
        name: getFlag(args, '--name') || undefined,
        version: getFlag(args, '--version') || undefined,
      });
      fs.mkdirSync(path.dirname(path.resolve(outPath)), { recursive: true });
      fs.writeFileSync(outPath, JSON.stringify(manifest, null, 2) + '\n', 'utf8');
      console.log('MANIFEST OK | files=' + manifest.file_count + ' root_sha256=' + manifest.root_sha256);
    } else if (cmd === 'sign') {
      const manifestPath = args[1];
      const privPath = getFlag(args, '--private-key');
      const outPath = getFlag(args, '--out');
      if (!manifestPath || !privPath || !outPath) throw new Error('Usage: sign <manifest.json> --private-key <PEM> --out <sig.json>');
      const manifest = JSON.parse(fs.readFileSync(manifestPath, 'utf8'));
      const privPem = fs.readFileSync(privPath, 'utf8');
      const sig = prov.signReleaseManifest(manifest, privPem, {
        key_id: getFlag(args, '--key-id') || undefined,
        rotated_from: getFlag(args, '--rotated-from') || undefined,
        expires_at_utc: getFlag(args, '--expires-at') || undefined,
      });
      fs.writeFileSync(outPath, JSON.stringify(sig, null, 2) + '\n', 'utf8');
      console.log('SIGN OK | key_id=' + (sig.key_id || 'unpinned') + ' root_sha256=' + sig.manifest_root_sha256);
    } else if (cmd === 'verify') {
      const manifestPath = args[1];
      if (!manifestPath) throw new Error('Usage: verify <manifest.json> ...');
      const manifest = JSON.parse(fs.readFileSync(manifestPath, 'utf8'));
      const sigPath = getFlag(args, '--signature');
      const sigDoc = sigPath ? JSON.parse(fs.readFileSync(sigPath, 'utf8')) : null;
      const res = prov.verifyReleaseManifest(manifest, sigDoc, {
        baseDir: getFlag(args, '--base-dir') || undefined,
        publicKeyPath: getFlag(args, '--public-key') || undefined,
        keyringPath: getFlag(args, '--keyring') || undefined,
        asOfUtc: getFlag(args, '--as-of') || undefined,
        requireSignature: args.includes('--require-signature'),
      });
      if (!res.ok) {
        console.error('PROVENANCE VERIFY FAIL:');
        for (const e of res.errors) console.error('  - ' + e);
        process.exit(1);
      }
      console.log('PROVENANCE VERIFY OK | files=' + res.file_count + ' root_sha256=' + res.root_sha256);
    } else {
      throw new Error('Unknown command: ' + cmd);
    }
  } catch (e) {
    console.error('ERROR: ' + e.message);
    process.exit(1);
  }
}

if (require.main === module) main(process.argv);
