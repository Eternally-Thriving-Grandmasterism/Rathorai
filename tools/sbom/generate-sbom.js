#!/usr/bin/env node
'use strict';

// RATHOR.AI™ Offline CycloneDX 1.5 SBOM Generator & Lockfile Auditor
// Zero external dependencies (Node built-ins only). Offline.
// © 2026 Autonomicity Games Inc. | Author: Sherif (AlphaProMega) Botros

const crypto = require('crypto');
const fs = require('fs');
const path = require('path');

const ALLOWED_CARGO_REGISTRIES = new Set([
  'registry+https://github.com/rust-lang/crates.io-index',
]);
const HEX64 = /^[0-9a-f]{64}$/;

function sha256(buf) {
  return crypto.createHash('sha256').update(buf).digest('hex');
}

/**
 * Minimal, deterministic Cargo.lock v3/v4 parser.
 */
function parseCargoLock(text) {
  const packages = [];
  let current = null;
  const lines = text.split(/\r?\n/);
  for (let i = 0; i < lines.length; i++) {
    const line = lines[i].trim();
    if (line === '[[package]]') {
      if (current) packages.push(current);
      current = { name: '', version: '', source: null, checksum: null };
      continue;
    }
    if (!current) continue;
    const m = line.match(/^(name|version|source|checksum)\s*=\s*"([^"]*)"$/);
    if (m) {
      current[m[1]] = m[2];
    }
  }
  if (current) packages.push(current);
  return packages;
}

/**
 * Parse npm package-lock.json v2/v3 packages.
 */
function parseNpmLock(jsonText, lockRelPath) {
  const doc = JSON.parse(jsonText);
  const pkgs = [];
  const entries = doc.packages && typeof doc.packages === 'object' ? Object.entries(doc.packages) : [];
  for (const [pkgPath, meta] of entries) {
    if (!pkgPath || !meta || typeof meta !== 'object') continue;
    const name = meta.name || pkgPath.replace(/^.*node_modules\//, '');
    if (!name || !meta.version) continue;
    pkgs.push({
      name,
      version: String(meta.version),
      resolved: typeof meta.resolved === 'string' ? meta.resolved : null,
      integrity: typeof meta.integrity === 'string' ? meta.integrity : null,
      dev: Boolean(meta.dev),
      lockfile: lockRelPath,
    });
  }
  return pkgs;
}


/**
 * Minimal zero-dependency reader for the [licenses] table of deny.toml.
 * Supports `allow = [...]`, `deny = [...]` (single- or multi-line string arrays)
 * and inline-table entries such as `{ crate = "x", allow = ["MIT"] }`.
 */
function parseDenyTomlLicenses(text) {
  const out = { allow: [], deny: [], exceptions: [] };
  const lines = String(text).split(/\r?\n/);
  let section = null;
  let collecting = null; // { key, buf }
  const stripComment = (line) => {
    let inStr = false;
    for (let i = 0; i < line.length; i++) {
      const ch = line[i];
      if (ch === '"') inStr = !inStr;
      else if (ch === '#' && !inStr) return line.slice(0, i);
    }
    return line;
  };
  const strings = (buf) => {
    const vals = [];
    const re = /"((?:[^"\\]|\\.)*)"/g;
    let m;
    while ((m = re.exec(buf))) vals.push(m[1]);
    return vals;
  };
  for (const rawLine of lines) {
    const line = stripComment(rawLine).trim();
    if (!line) continue;
    if (collecting) {
      collecting.buf += ' ' + line;
      if (line.includes(']')) {
        out[collecting.key].push(...strings(collecting.buf));
        collecting = null;
      }
      continue;
    }
    const sec = line.match(/^\[\[?([A-Za-z0-9_.-]+)\]?\]$/);
    if (sec) {
      section = sec[1];
      continue;
    }
    if (section !== 'licenses') continue;
    const kv = line.match(/^(allow|deny)\s*=\s*\[(.*)$/);
    if (kv) {
      const key = kv[1];
      const rest = kv[2];
      if (rest.includes(']')) out[key].push(...strings(rest.slice(0, rest.lastIndexOf(']'))));
      else collecting = { key, buf: rest };
      continue;
    }
    const ex = line.match(/^\[\[licenses\.exceptions\]\]/);
    if (ex) continue;
  }
  // [[licenses.exceptions]] tables: capture crate + allow lists
  let inException = false;
  let current = null;
  for (const rawLine of lines) {
    const line = stripComment(rawLine).trim();
    if (line === '[[licenses.exceptions]]') {
      if (current) out.exceptions.push(current);
      current = { crate: null, allow: [] };
      inException = true;
      continue;
    }
    if (/^\[/.test(line)) {
      if (current) out.exceptions.push(current);
      current = null;
      inException = false;
      continue;
    }
    if (!inException || !current) continue;
    const c = line.match(/^crate\s*=\s*"([^"]+)"/);
    if (c) current.crate = c[1];
    const a = line.match(/^allow\s*=\s*\[(.*)\]/);
    if (a) current.allow.push(...strings(a[1]));
  }
  if (current) out.exceptions.push(current);
  out.allow = Array.from(new Set(out.allow)).sort();
  out.deny = Array.from(new Set(out.deny)).sort();
  return out;
}

function parseWorkspaceMembers(cargoTomlText) {
  const m = String(cargoTomlText).match(/\[workspace\][\s\S]*?members\s*=\s*\[([\s\S]*?)\]/);
  if (!m) return [];
  const vals = [];
  const re = /"([^"]+)"/g;
  let x;
  while ((x = re.exec(m[1]))) vals.push(x[1]);
  return vals;
}

function readCrateLicense(tomlText) {
  const lines = String(tomlText).split(/\r?\n/);
  let section = null;
  for (const raw of lines) {
    const line = raw.replace(/#.*$/, '').trim();
    const sec = line.match(/^\[([^\]]+)\]$/);
    if (sec) { section = sec[1]; continue; }
    if (section !== 'package') continue;
    const lic = line.match(/^license\s*=\s*"([^"]*)"/);
    if (lic) return { license: lic[1], license_file: null };
    if (/^license\.workspace\s*=\s*true/.test(line)) return { license: null, workspace_inherited: true };
    const lf = line.match(/^license-file\s*=\s*"([^"]*)"/);
    if (lf) return { license: null, license_file: lf[1] };
  }
  return { license: null, license_file: null };
}

const FIRST_PARTY_LICENSE_PREFIX = 'AG-SML';

function splitSpdx(expr) {
  return String(expr)
    .replace(/[()]/g, ' ')
    .split(/\s+(?:OR|AND)\s+|\//)
    .map((s) => s.trim())
    .filter(Boolean);
}

/**
 * Cross-check local workspace crate Cargo.toml license fields against deny.toml.
 * - missing license            -> FAIL (flagged)
 * - license listed in deny     -> FAIL (flagged)
 * - first-party AG-SML license -> PASS (project's own source-available license)
 * - every SPDX term in allow   -> PASS
 * - otherwise                  -> FAIL (disallowed / not in deny.toml allow list)
 */
function auditWorkspaceLicenses(repoRoot) {
  const errors = [];
  const warnings = [];
  const denyPath = path.join(repoRoot, 'deny.toml');
  const rootCargo = path.join(repoRoot, 'Cargo.toml');
  if (!fs.existsSync(denyPath)) {
    warnings.push('deny.toml not found; workspace license cross-check skipped');
    return { checked: false, ok: true, errors, warnings, crates: [], allowed_licenses: [], denied_licenses: [] };
  }
  const policy = parseDenyTomlLicenses(fs.readFileSync(denyPath, 'utf8'));
  const members = fs.existsSync(rootCargo) ? parseWorkspaceMembers(fs.readFileSync(rootCargo, 'utf8')) : [];
  const allow = new Set(policy.allow);
  const deny = new Set(policy.deny);
  const crates = [];
  for (const rel of members.slice().sort()) {
    const manifest = path.join(repoRoot, rel, 'Cargo.toml');
    if (!fs.existsSync(manifest)) {
      errors.push('workspace member manifest missing: ' + rel + '/Cargo.toml');
      crates.push({ member: rel, license: null, status: 'manifest_missing' });
      continue;
    }
    const text = fs.readFileSync(manifest, 'utf8');
    const nameMatch = text.match(/^\s*name\s*=\s*"([^"]+)"/m);
    const name = nameMatch ? nameMatch[1] : rel;
    const info = readCrateLicense(text);
    let license = info.license;
    if (!license && info.license_file) {
      license = 'LicenseRef-file:' + info.license_file;
    }
    if (!license || !license.trim()) {
      errors.push('missing workspace license: ' + name + ' (' + rel + '/Cargo.toml has no [package] license)');
      crates.push({ member: rel, name, license: null, status: 'missing' });
      continue;
    }
    const terms = splitSpdx(license);
    const exception = policy.exceptions.find((e) => e.crate && (e.crate === name || e.crate.split('@')[0] === name));
    let status;
    if (terms.some((t) => deny.has(t))) {
      status = 'denied';
      errors.push('denied workspace license: ' + name + ' declares "' + license + '" which is in deny.toml [licenses] deny');
    } else if (license.startsWith(FIRST_PARTY_LICENSE_PREFIX)) {
      status = 'first_party_source_available';
    } else if (exception && terms.every((t) => exception.allow.includes(t))) {
      status = 'allowed_by_exception';
    } else if (terms.length > 0 && terms.every((t) => allow.has(t))) {
      status = 'allowed';
    } else {
      status = 'disallowed';
      errors.push('disallowed workspace license: ' + name + ' declares "' + license + '" which is not in deny.toml [licenses] allow');
    }
    crates.push({ member: rel, name, license, status });
  }
  const count = (st) => crates.filter((c) => c.status === st).length;
  return {
    checked: true,
    ok: errors.length === 0,
    errors,
    warnings,
    allowed_licenses: policy.allow,
    denied_licenses: policy.deny,
    crates,
    crate_count: crates.length,
    allowed_count: count('allowed') + count('allowed_by_exception'),
    first_party_count: count('first_party_source_available'),
    disallowed_count: count('disallowed') + count('denied'),
    missing_count: count('missing') + count('manifest_missing'),
  };
}

function auditAndBuildSbom(repoRoot, options) {
  const opts = options || {};
  const errors = [];
  const warnings = [];
  const components = [];

  const cargoLockPath = path.join(repoRoot, 'Cargo.lock');
  if (!fs.existsSync(cargoLockPath)) {
    errors.push('Cargo.lock not found at ' + cargoLockPath);
  } else {
    const cargoText = fs.readFileSync(cargoLockPath, 'utf8');
    const cargoPkgs = parseCargoLock(cargoText);
    if (cargoPkgs.length === 0) {
      errors.push('Cargo.lock parsed 0 packages');
    }
    for (const p of cargoPkgs) {
      if (!p.name || !p.version) {
        errors.push('Cargo.lock entry missing name or version');
        continue;
      }
      const isWorkspaceMember = !p.source;
      if (!isWorkspaceMember) {
        if (!ALLOWED_CARGO_REGISTRIES.has(p.source)) {
          errors.push('disallowed Cargo.lock source for ' + p.name + '@' + p.version + ': ' + p.source);
        }
        if (!p.checksum || !HEX64.test(p.checksum)) {
          errors.push('missing or invalid SHA-256 checksum for ' + p.name + '@' + p.version);
        }
      }
      const comp = {
        type: 'library',
        'bom-ref': 'pkg:cargo/' + p.name + '@' + p.version,
        name: p.name,
        version: p.version,
        purl: 'pkg:cargo/' + p.name + '@' + p.version,
        scope: isWorkspaceMember ? 'required' : 'required',
        properties: [
          { name: 'rathor:ecosystem', value: 'cargo' },
          { name: 'rathor:workspace_member', value: String(isWorkspaceMember) },
        ],
      };
      if (p.checksum) {
        comp.hashes = [{ alg: 'SHA-256', content: p.checksum }];
      }
      components.push(comp);
    }
  }

  // Optional npm lockfiles (root or workers/api)
  const npmLockCandidates = ['package-lock.json', path.join('workers', 'api', 'package-lock.json')];
  let npmLockCount = 0;
  for (const rel of npmLockCandidates) {
    const abs = path.join(repoRoot, rel);
    if (!fs.existsSync(abs)) continue;
    npmLockCount += 1;
    let npmPkgs;
    try {
      npmPkgs = parseNpmLock(fs.readFileSync(abs, 'utf8'), rel);
    } catch (e) {
      errors.push('failed to parse ' + rel + ': ' + e.message);
      continue;
    }
    for (const p of npmPkgs) {
      if (p.resolved && !p.resolved.startsWith('https://registry.npmjs.org/')) {
        errors.push('disallowed npm registry in ' + rel + ' for ' + p.name + '@' + p.version + ': ' + p.resolved);
      }
      if (p.resolved && (!p.integrity || !/^sha(256|384|512)-[A-Za-z0-9+/=]+$/.test(p.integrity))) {
        errors.push('missing or invalid SRI integrity in ' + rel + ' for ' + p.name + '@' + p.version);
      }
      const comp = {
        type: 'library',
        'bom-ref': 'pkg:npm/' + p.name + '@' + p.version + '#' + rel,
        name: p.name,
        version: p.version,
        purl: 'pkg:npm/' + encodeURIComponent(p.name) + '@' + p.version,
        scope: p.dev ? 'optional' : 'required',
        properties: [
          { name: 'rathor:ecosystem', value: 'npm' },
          { name: 'rathor:lockfile', value: rel },
        ],
      };
      if (p.integrity) {
        const [alg, val] = p.integrity.split('-');
        comp.hashes = [{ alg: alg.toUpperCase().replace('SHA', 'SHA-'), content: Buffer.from(val, 'base64').toString('hex') }];
      }
      components.push(comp);
    }
  }

  components.sort((a, b) => a['bom-ref'].localeCompare(b['bom-ref']));

  // Wave E (E4): cross-check workspace crate licenses against deny.toml.
  const licenseAudit = auditWorkspaceLicenses(repoRoot);
  errors.push(...licenseAudit.errors);
  warnings.push(...licenseAudit.warnings);
  if (licenseAudit.checked) {
    const byName = new Map(licenseAudit.crates.filter((c) => c.name).map((c) => [c.name, c]));
    for (const comp of components) {
      const c = byName.get(comp.name);
      if (c && comp.properties.some((p) => p.name === 'rathor:workspace_member' && p.value === 'true')) {
        if (c.license) comp.licenses = [{ license: { name: c.license } }];
        comp.properties.push({ name: 'rathor:license_status', value: c.status });
      }
    }
  }

  const sbom = {
    bomFormat: 'CycloneDX',
    specVersion: '1.5',
    version: 1,
    metadata: {
      timestamp: opts.timestampUtc || '1970-01-01T00:00:00Z',
      tools: [
        {
          vendor: 'Autonomicity Games Inc.',
          name: 'rathor-offline-sbom',
          version: '1.0.0',
        },
      ],
      component: {
        type: 'application',
        name: 'rathorai',
        version: '1.0.0',
        licenses: [
          {
            license: {
              name: 'AG-SML v1.2 — Autonomicity Games Sovereign Mercy License (source-available)',
            },
          },
        ],
      },
    },
    components,
  };

  const sbomJson = JSON.stringify(sbom, null, 2) + '\n';
  return {
    ok: errors.length === 0,
    errors,
    warnings,
    sbom,
    sbom_sha256: sha256(Buffer.from(sbomJson, 'utf8')),
    component_count: components.length,
    cargo_count: components.filter((c) => c.purl.startsWith('pkg:cargo/')).length,
    npm_count: components.filter((c) => c.purl.startsWith('pkg:npm/')).length,
    npm_lockfiles_scanned: npmLockCount,
    license_audit: licenseAudit,
    sbomJson,
  };
}

function main(argv) {
  const args = argv.slice(2);
  let outPath = null;
  let repoRoot = path.resolve(__dirname, '..', '..');
  let checkOnly = false;
  let timestampUtc = null;
  for (let i = 0; i < args.length; i++) {
    if (args[i] === '--out' || args[i] === '-o') outPath = args[++i];
    else if (args[i] === '--repo') repoRoot = path.resolve(args[++i]);
    else if (args[i] === '--check') checkOnly = true;
    else if (args[i] === '--timestamp' && args[i + 1]) timestampUtc = args[++i];
    else if (args[i] === '--help' || args[i] === '-h') {
      console.log('Usage: node tools/sbom/generate-sbom.js [--out <sbom.cdx.json>] [--repo <dir>] [--check]');
      process.exit(0);
    }
  }
  const res = auditAndBuildSbom(repoRoot, { timestampUtc: timestampUtc || new Date().toISOString().replace(/\.\d{3}Z$/, 'Z') });
  if (!res.ok) {
    console.error('SBOM AUDIT FAIL:');
    for (const e of res.errors) console.error('  - ' + e);
    process.exit(1);
  }
  if (outPath && !checkOnly) {
    fs.mkdirSync(path.dirname(path.resolve(outPath)), { recursive: true });
    fs.writeFileSync(outPath, res.sbomJson, 'utf8');
  }
  console.log(
    'SBOM OK | format=CycloneDX-1.5 components=' + res.component_count +
    ' cargo=' + res.cargo_count +
    ' npm=' + res.npm_count +
    ' sha256=' + res.sbom_sha256 +
    (outPath && !checkOnly ? ' out=' + outPath : '')
  );
  const la = res.license_audit;
  if (la && la.checked) {
    console.log(
      'LICENSE AUDIT OK | deny.toml allow=' + la.allowed_licenses.length +
      ' deny=' + la.denied_licenses.length +
      ' workspace_crates=' + la.crate_count +
      ' allowed=' + la.allowed_count +
      ' first_party_source_available=' + la.first_party_count +
      ' disallowed=' + la.disallowed_count +
      ' missing=' + la.missing_count
    );
  }
  for (const w of res.warnings) console.log('SBOM WARNING: ' + w);
}

if (require.main === module) {
  main(process.argv);
}

module.exports = { parseCargoLock, parseNpmLock, parseDenyTomlLicenses, parseWorkspaceMembers, auditWorkspaceLicenses, auditAndBuildSbom };
