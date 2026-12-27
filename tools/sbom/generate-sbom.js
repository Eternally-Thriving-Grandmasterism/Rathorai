#!/usr/bin/env node
'use strict';

// Wave N: strict ISO-8601 UTC timestamp check for --timestamp (YYYY-MM-DDTHH:MM:SS[.fff]Z, real calendar date).
function isStrictIso8601Utc(value) {
  if (typeof value !== 'string') return false;
  const m = /^(\d{4})-(\d{2})-(\d{2})T(\d{2}):(\d{2}):(\d{2})(\.\d{1,3})?Z$/.exec(value);
  if (!m) return false;
  const y = Number(m[1]), mo = Number(m[2]), d = Number(m[3]);
  const h = Number(m[4]), mi = Number(m[5]), s = Number(m[6]);
  if (mo < 1 || mo > 12 || h > 23 || mi > 59 || s > 59) return false;
  const leap = (y % 4 === 0 && y % 100 !== 0) || y % 400 === 0;
  const dim = [31, leap ? 29 : 28, 31, 30, 31, 30, 31, 31, 30, 31, 30, 31][mo - 1];
  return d >= 1 && d <= dim;
}

// RATHOR.AI™ Offline CycloneDX 1.5 SBOM Generator & Lockfile Auditor
// Zero external dependencies (Node built-ins only). Offline.
// © 2026 Autonomicity Games Inc. | Author: Sherif (AlphaProMega) Botros

const crypto = require('crypto');
const fs = require('fs');
const path = require('path');
const cp = require('child_process');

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
      license: normalizeNpmLicense(meta.license),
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


const os = require('os');

/** npm package-lock "license" may be a string, an object {type}, or an array of those. */
function normalizeNpmLicense(lic) {
  if (typeof lic === 'string') return lic.trim() || null;
  if (Array.isArray(lic)) {
    const parts = lic.map(normalizeNpmLicense).filter(Boolean);
    return parts.length ? parts.join(' OR ') : null;
  }
  if (lic && typeof lic === 'object' && typeof lic.type === 'string') return lic.type.trim() || null;
  return null;
}

/** Local Cargo registry source roots: $CARGO_HOME/registry/src/<index-hash>/ (default ~/.cargo). */
function cargoRegistrySrcRoots(cargoHome) {
  const home = cargoHome || process.env.CARGO_HOME || path.join(os.homedir(), '.cargo');
  const src = path.join(home, 'registry', 'src');
  if (!fs.existsSync(src)) return [];
  try {
    return fs.readdirSync(src).sort().map((d) => path.join(src, d)).filter((d) => {
      try { return fs.statSync(d).isDirectory(); } catch (e) { return false; }
    });
  } catch (e) {
    return [];
  }
}

function readCachedCrateLicense(roots, name, version) {
  for (const root of roots) {
    const manifest = path.join(root, name + '-' + version, 'Cargo.toml');
    if (!fs.existsSync(manifest)) continue;
    let text;
    try { text = fs.readFileSync(manifest, 'utf8'); } catch (e) { continue; }
    const info = readCrateLicense(text);
    if (info.license && info.license.trim()) return { license: info.license.trim(), source: 'cargo-registry-cache' };
    if (info.license_file) return { license: null, source: 'cargo-registry-cache', license_file: info.license_file };
    return { license: null, source: 'cargo-registry-cache' };
  }
  return null;
}

const VENDORED_CARGO_LICENSES_SCHEMA = 'RT-CARGO-LICENSES-v1';

/**
 * Wave G (G1): Load vendored offline Cargo license metadata pinned to Cargo.lock checksums.
 * Looks at <repoRoot>/tools/sbom/cargo-licenses.lock.json unless opts.vendoredLicensesPath is given.
 */
function loadVendoredCargoLicenses(repoRoot, customPath) {
  const lockPath = customPath || path.join(repoRoot, 'tools', 'sbom', 'cargo-licenses.lock.json');
  if (!fs.existsSync(lockPath)) return { found: false, crates: {} };
  try {
    const doc = JSON.parse(fs.readFileSync(lockPath, 'utf8'));
    if (!doc || doc.schema !== VENDORED_CARGO_LICENSES_SCHEMA || !doc.crates || typeof doc.crates !== 'object') {
      return { found: false, crates: {} };
    }
    return { found: true, path: lockPath, crates: doc.crates };
  } catch (e) {
    return { found: false, crates: {} };
  }
}

/**
 * Wave G (G1): Extract name@version -> license map from cargo metadata JSON (injected or offline CLI).
 * Never hits the network; returns {} if cargo metadata --offline fails or is unavailable.
 */
function loadCargoMetadataLicenses(repoRoot, options) {
  const opts = options || {};
  let doc = null;
  if (opts.cargoMetadata && typeof opts.cargoMetadata === 'object') {
    doc = opts.cargoMetadata;
  } else if (opts.useCargoMetadata) {
    const r = cp.spawnSync('cargo', ['metadata', '--offline', '--locked', '--format-version', '1'], {
      cwd: repoRoot,
      encoding: 'utf8',
      maxBuffer: 32 * 1024 * 1024,
    });
    if (r.status === 0 && r.stdout) {
      try { doc = JSON.parse(r.stdout); } catch (e) { doc = null; }
    }
  }
  const map = {};
  if (doc && Array.isArray(doc.packages)) {
    for (const pkg of doc.packages) {
      if (pkg && typeof pkg.name === 'string' && typeof pkg.version === 'string' && typeof pkg.license === 'string' && pkg.license.trim()) {
        map[pkg.name + '@' + pkg.version] = pkg.license.trim();
      }
    }
  }
  return map;
}


/**
 * Evaluate an SPDX license expression against deny.toml allow/deny lists.
 * OR: satisfied when any alternative is allowed; AND: satisfied when every operand is allowed.
 * Denied: an AND operand that is denied, or an OR group whose alternatives are all denied.
 */
function evaluateSpdx(expr, allow, deny) {
  const tokens = String(expr).replace(/\(/g, ' ( ').replace(/\)/g, ' ) ').replace(/\//g, ' OR ').trim().split(/\s+/).filter(Boolean);
  let i = 0;
  function parseOr() {
    let node = parseAnd();
    while (i < tokens.length && /^OR$/i.test(tokens[i])) { i++; const r = parseAnd(); node = { op: 'OR', l: node, r }; }
    return node;
  }
  function parseAnd() {
    let node = parseAtom();
    while (i < tokens.length && /^AND$/i.test(tokens[i])) { i++; const r = parseAtom(); node = { op: 'AND', l: node, r }; }
    return node;
  }
  function parseAtom() {
    if (tokens[i] === '(') {
      i++;
      const n = parseOr();
      if (tokens[i] === ')') i++;
      return n;
    }
    let t = tokens[i++] || '';
    // "Apache-2.0 WITH LLVM-exception" is a single license id in deny.toml.
    if (i + 2 < tokens.length + 1 && i < tokens.length && /^WITH$/i.test(tokens[i]) && i + 1 < tokens.length) {
      t = t + ' WITH ' + tokens[i + 1];
      i += 2;
    }
    return { id: t };
  }
  const tree = parseOr();
  const norm = (x) => String(x).toLowerCase();
  const allowN = new Set(Array.from(allow).map(norm));
  const denyN = new Set(Array.from(deny).map(norm));
  function allowed(n) {
    if (n.id !== undefined) return allowN.has(norm(n.id)) || n.id.startsWith(FIRST_PARTY_LICENSE_PREFIX);
    if (n.op === 'OR') return allowed(n.l) || allowed(n.r);
    return allowed(n.l) && allowed(n.r);
  }
  function denied(n) {
    if (n.id !== undefined) return denyN.has(norm(n.id));
    if (n.op === 'OR') return denied(n.l) && denied(n.r);
    return denied(n.l) || denied(n.r);
  }
  return { allowed: allowed(tree), denied: denied(tree) };
}

/**
 * Wave F (F2): third-party dependency license coverage.
 * Cargo deps: license read from cached registry manifests when present locally, else "unknown".
 * npm deps: license read from package-lock.json "license" fields when present, else "unknown".
 * Unknown never fails (cold/offline CI may have no registry cache); explicitly denied licenses fail.
 */
function auditThirdPartyLicenses(components, repoRoot, options) {
  const opts = options || {};
  const denyPath = path.join(repoRoot, 'deny.toml');
  const policy = fs.existsSync(denyPath) ? parseDenyTomlLicenses(fs.readFileSync(denyPath, 'utf8')) : { allow: [], deny: [], exceptions: [] };
  const allow = new Set(policy.allow);
  const deny = new Set(policy.deny);
  const roots = cargoRegistrySrcRoots(opts.cargoHome);
  const vendored = opts.disableVendoredLicenses ? { found: false, crates: {} } : loadVendoredCargoLicenses(repoRoot, opts.vendoredLicensesPath);
  const cargoMetaMap = loadCargoMetadataLicenses(repoRoot, opts);
  const errors = [];
  const deps = [];
  for (const comp of components) {
    const eco = (comp.properties.find((p) => p.name === 'rathor:ecosystem') || {}).value;
    const isWs = comp.properties.some((p) => p.name === 'rathor:workspace_member' && p.value === 'true');
    if (eco === 'cargo' && isWs) continue;
    let license = null;
    let source = 'unknown';
    if (eco === 'cargo') {
      const cached = readCachedCrateLicense(roots, comp.name, comp.version);
      const key = comp.name + '@' + comp.version;
      const compSha = (Array.isArray(comp.hashes) && comp.hashes.find((h) => h && h.alg === 'SHA-256') || {}).content || null;
      if (cached && cached.license) {
        source = cached.source;
        license = cached.license;
      } else if (cargoMetaMap[key]) {
        source = 'cargo-metadata-offline';
        license = cargoMetaMap[key];
      } else if (vendored.found && vendored.crates[key]) {
        const vent = vendored.crates[key];
        if (compSha && vent.checksum && vent.checksum !== compSha) {
          source = 'vendored_checksum_mismatch';
          license = null;
        } else if (typeof vent.license === 'string' && vent.license.trim()) {
          source = 'vendored-license-lock';
          license = vent.license.trim();
        } else {
          source = 'not_in_local_cache';
        }
      } else if (cached) {
        source = cached.license_file ? 'license_file_only' : 'no_license_field';
        license = null;
      } else {
        source = 'not_in_local_cache';
      }
    } else if (eco === 'npm') {
      license = comp._npm_license || null;
      source = license ? 'package-lock' : 'no_license_field';
    }
    let status;
    if (!license) {
      status = 'unknown';
    } else {
      const ev = evaluateSpdx(license, allow, deny);
      const exception = policy.exceptions.find((e) => e.crate && (e.crate === comp.name || e.crate.split('@')[0] === comp.name));
      if (ev.denied) {
        status = 'denied';
        errors.push('denied third-party license: ' + eco + ' ' + comp.name + '@' + comp.version + ' declares "' + license + '" which is in deny.toml [licenses] deny');
      } else if (ev.allowed) {
        status = 'allowed';
      } else if (exception && splitSpdx(license).every((t) => exception.allow.includes(t))) {
        status = 'allowed_by_exception';
      } else {
        status = 'not_in_allow_list';
      }
    }
    if (license) comp.licenses = /\s(OR|AND)\s|\//i.test(license) ? [{ expression: license }] : [{ license: { id: license } }];
    comp.properties.push({ name: 'rathor:license_status', value: status });
    comp.properties.push({ name: 'rathor:license_source', value: source });
    deps.push({ ecosystem: eco, name: comp.name, version: comp.version, license, license_source: source, status });
  }
  // Wave H (H1): strict vendored license lock drift check against Cargo.lock checksums.
  const vendoredSync = {
    checked: Boolean(opts.checkVendoredSync),
    strict_extra: Boolean(opts.strictExtra),
    ok: true,
    missing_entries: [],
    checksum_mismatches: [],
    extra_entries: [],
  };
  if (opts.checkVendoredSync) {
    if (!vendored.found) {
      vendoredSync.ok = false;
      errors.push('vendored license lock missing (expected tools/sbom/cargo-licenses.lock.json under --check-vendored-sync)');
    } else {
      const seenCargoKeys = new Set();
      for (const comp of components) {
        const eco = (comp.properties.find((p) => p.name === 'rathor:ecosystem') || {}).value;
        const isWs = comp.properties.some((p) => p.name === 'rathor:workspace_member' && p.value === 'true');
        if (eco !== 'cargo' || isWs) continue;
        const key = comp.name + '@' + comp.version;
        seenCargoKeys.add(key);
        const compSha = (Array.isArray(comp.hashes) && comp.hashes.find((h) => h && h.alg === 'SHA-256') || {}).content || null;
        const vent = vendored.crates[key];
        if (!vent || typeof vent.license !== 'string' || !vent.license.trim()) {
          vendoredSync.missing_entries.push(key);
        } else if (compSha && vent.checksum !== compSha) {
          vendoredSync.checksum_mismatches.push(key);
        }
      }
      for (const vKey of Object.keys(vendored.crates).sort()) {
        if (!seenCargoKeys.has(vKey)) vendoredSync.extra_entries.push(vKey);
      }
      vendoredSync.missing_entries.sort();
      vendoredSync.checksum_mismatches.sort();
      if (vendoredSync.missing_entries.length > 0) {
        vendoredSync.ok = false;
        errors.push('vendored license lock drift: ' + vendoredSync.missing_entries.length + ' Cargo.lock crate(s) missing from cargo-licenses.lock.json: ' + vendoredSync.missing_entries.slice(0, 5).join(', '));
      }
      if (vendoredSync.checksum_mismatches.length > 0) {
        vendoredSync.ok = false;
        errors.push('vendored license lock drift: ' + vendoredSync.checksum_mismatches.length + ' crate checksum mismatch(es) in cargo-licenses.lock.json: ' + vendoredSync.checksum_mismatches.slice(0, 5).join(', '));
      }
      if (opts.strictExtra && vendoredSync.extra_entries.length > 0) {
        vendoredSync.ok = false;
        errors.push('vendored license lock drift (--strict-extra): ' + vendoredSync.extra_entries.length + ' orphaned crate(s) in cargo-licenses.lock.json not present in Cargo.lock: ' + vendoredSync.extra_entries.slice(0, 5).join(', '));
      }
    }
  }

  const count = (st) => deps.filter((d) => d.status === st).length;
  const rawSources = deps.reduce((acc, d) => { acc[d.license_source] = (acc[d.license_source] || 0) + 1; return acc; }, {});
  const sortedSources = {};
  for (const k of Object.keys(rawSources).sort()) sortedSources[k] = rawSources[k];
  return {
    checked: true,
    ok: errors.length === 0,
    errors,
    cargo_registry_cache_found: roots.length > 0,
    vendored_license_lock_found: vendored.found,
    vendored_sync: vendoredSync,
    license_sources: sortedSources,
    dependencies: deps,
    dependency_count: deps.length,
    allowed_count: count('allowed') + count('allowed_by_exception'),
    denied_count: count('denied'),
    not_in_allow_list_count: count('not_in_allow_list'),
    unknown_count: count('unknown'),
  };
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
      if (p.license) comp._npm_license = p.license;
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

  // Wave F (F2): third-party dependency license metadata + deny.toml cross-check.
  const thirdPartyAudit = auditThirdPartyLicenses(components, repoRoot, { cargoHome: opts.cargoHome, vendoredLicensesPath: opts.vendoredLicensesPath, disableVendoredLicenses: opts.disableVendoredLicenses, cargoMetadata: opts.cargoMetadata, useCargoMetadata: opts.useCargoMetadata, checkVendoredSync: Boolean(opts.checkVendoredSync), strictExtra: Boolean(opts.strictExtra) });
  errors.push(...thirdPartyAudit.errors);
  for (const comp of components) delete comp._npm_license;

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
    third_party_license_audit: thirdPartyAudit,
    sbomJson,
  };
}


/**
 * Wave I (I1): Deterministically refresh tools/sbom/cargo-licenses.lock.json offline.
 * Resolves Cargo.lock third-party crates from local Cargo registry cache, optional
 * offline cargo metadata, or existing checksum-verified vendored entries.
 * Drops stale entries no longer in Cargo.lock. Fails closed if any crate is unresolved
 * (unless options.allowPartial is true) without overwriting the target file.
 */
function refreshVendoredCargoLicenses(repoRoot, options) {
  const opts = options || {};
  const cargoLockPath = path.join(repoRoot, 'Cargo.lock');
  if (!fs.existsSync(cargoLockPath)) {
    return { ok: false, errors: ['Cargo.lock not found in ' + repoRoot], unresolved: [], total: 0 };
  }
  const lockPath = opts.outPath || opts.vendoredLicensesPath || path.join(repoRoot, 'tools', 'sbom', 'cargo-licenses.lock.json');
  const existing = loadVendoredCargoLicenses(repoRoot, opts.vendoredLicensesPath || (fs.existsSync(lockPath) ? lockPath : undefined));
  const roots = cargoRegistrySrcRoots(opts.cargoHome);
  const cargoMetaMap = loadCargoMetadataLicenses(repoRoot, opts);
  const pkgs = parseCargoLock(fs.readFileSync(cargoLockPath, 'utf8'))
    .filter((p) => p.source && p.checksum)
    .sort((a, b) => (a.name + '@' + a.version).localeCompare(b.name + '@' + b.version));

  const crates = {};
  const seen = new Set();
  const unresolved = [];
  let fromCache = 0;
  let fromMetadata = 0;
  let preserved = 0;

  for (const p of pkgs) {
    const key = p.name + '@' + p.version;
    seen.add(key);
    const cached = readCachedCrateLicense(roots, p.name, p.version);
    const prev = existing.found ? existing.crates[key] : null;
    let license = null;
    if (cached && cached.license) {
      license = cached.license;
      fromCache += 1;
    } else if (cargoMetaMap[key]) {
      license = cargoMetaMap[key];
      fromMetadata += 1;
    } else if (prev && prev.checksum === p.checksum && typeof prev.license === 'string' && prev.license.trim()) {
      license = prev.license.trim();
      preserved += 1;
    } else {
      unresolved.push(key);
      continue;
    }
    crates[key] = {
      name: p.name,
      version: p.version,
      checksum: p.checksum,
      license,
    };
  }

  let droppedCount = 0;
  if (existing.found) {
    for (const k of Object.keys(existing.crates)) {
      if (!seen.has(k)) droppedCount += 1;
    }
  }

  const errors = [];
  if (unresolved.length > 0 && !opts.allowPartial) {
    errors.push('unresolved third-party cargo licenses (' + unresolved.length + '): ' + unresolved.slice(0, 5).join(', '));
  }
  const ok = errors.length === 0;
  const lockDoc = {
    schema: VENDORED_CARGO_LICENSES_SCHEMA,
    note: 'DRAFT Wave G (G1): Offline third-party Cargo SPDX license metadata pinned to Cargo.lock SHA-256 checksums. Entries whose checksum no longer matches Cargo.lock are ignored fail-closed.',
    crate_count: Object.keys(crates).length,
    crates,
  };
  const lockJson = JSON.stringify(lockDoc, null, 2) + '\n';
  if (ok && opts.write !== false) {
    fs.mkdirSync(path.dirname(path.resolve(lockPath)), { recursive: true });
    fs.writeFileSync(lockPath, lockJson, 'utf8');
  }
  return {
    ok,
    errors,
    path: lockPath,
    total: pkgs.length,
    resolved_count: Object.keys(crates).length,
    from_cache: fromCache,
    from_metadata: fromMetadata,
    preserved,
    dropped_count: droppedCount,
    unresolved,
    lockDoc,
    lockJson,
  };
}

function main(argv) {
  const args = argv.slice(2);
  let outPath = null;
  let repoRoot = path.resolve(__dirname, '..', '..');
  let checkOnly = false;
  let checkVendoredSync = false;
  let strictExtra = false;
  let refreshVendoredPath = null;
  let refreshVendored = false;
  let timestampUtc = null;
  for (let i = 0; i < args.length; i++) {
    if (args[i] === '--out' || args[i] === '-o') outPath = args[++i];
    else if (args[i] === '--repo') repoRoot = path.resolve(args[++i]);
    else if (args[i] === '--check') checkOnly = true;
    else if (args[i] === '--check-vendored-sync') checkVendoredSync = true;
    else if (args[i] === '--strict-extra') strictExtra = true;
    else if (args[i] === '--refresh-vendored-lock') { refreshVendored = true; if (args[i + 1] && !args[i + 1].startsWith('--')) refreshVendoredPath = path.resolve(args[++i]); }
    else if (args[i] === '--timestamp' && (!args[i + 1] || args[i + 1].startsWith('--'))) {
      // Wave O (O3): --timestamp without a value fails closed instead of silently using the current time.
      console.error('SBOM MISSING TIMESTAMP: --timestamp requires a strict ISO-8601 UTC value (e.g. 2026-12-26T00:00:00Z)');
      process.exit(2);
    }
    else if (args[i] === '--timestamp' && args[i + 1]) {
      timestampUtc = args[++i];
      if (!isStrictIso8601Utc(timestampUtc)) {
        console.error('SBOM INVALID TIMESTAMP: --timestamp ' + String(timestampUtc) + ' (expected strict ISO-8601 UTC, e.g. 2026-12-26T00:00:00Z)');
        process.exit(2);
      }
    }
    else if (args[i] === '--help' || args[i] === '-h') {
      console.log('Usage: node tools/sbom/generate-sbom.js [--out <sbom.cdx.json>] [--repo <dir>] [--check] [--check-vendored-sync] [--strict-extra] [--refresh-vendored-lock [lock.json]]');
      process.exit(0);
    }
  }
  if (refreshVendored) {
    const ref = refreshVendoredCargoLicenses(repoRoot, { outPath: refreshVendoredPath || undefined });
    if (!ref.ok) {
      console.error('SBOM REFRESH VENDORED LOCK FAIL:');
      for (const e of ref.errors) console.error('  - ' + e);
      process.exit(1);
    }
    console.log(
      'SBOM VENDORED LOCK REFRESHED | crates=' + ref.resolved_count + '/' + ref.total +
      ' cache=' + ref.from_cache +
      ' metadata=' + ref.from_metadata +
      ' preserved=' + ref.preserved +
      ' dropped=' + ref.dropped_count +
      ' out=' + ref.path
    );
    return;
  }
  const res = auditAndBuildSbom(repoRoot, { timestampUtc: timestampUtc || new Date().toISOString().replace(/\.\d{3}Z$/, 'Z'), checkVendoredSync, strictExtra });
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
  const tp = res.third_party_license_audit;
  if (tp && tp.checked) {
    console.log(
      'THIRD-PARTY LICENSE AUDIT ' + (tp.ok ? 'OK' : 'FAIL') +
      ' | dependencies=' + tp.dependency_count +
      ' allowed=' + tp.allowed_count +
      ' denied=' + tp.denied_count +
      ' not_in_allow_list=' + tp.not_in_allow_list_count +
      ' unknown=' + tp.unknown_count +
      ' cargo_registry_cache=' + (tp.cargo_registry_cache_found ? 'present' : 'absent') + ' vendored_lock=' + (tp.vendored_license_lock_found ? 'present' : 'absent') + (tp.vendored_sync && tp.vendored_sync.checked ? ' vendored_sync=' + (tp.vendored_sync.ok ? 'ok' : 'drift') : '')
    );
  }
  for (const w of res.warnings) console.log('SBOM WARNING: ' + w);
}

if (require.main === module) {
  main(process.argv);
}

module.exports = { parseCargoLock, parseNpmLock, parseDenyTomlLicenses, parseWorkspaceMembers, auditWorkspaceLicenses, auditThirdPartyLicenses, evaluateSpdx, cargoRegistrySrcRoots, loadVendoredCargoLicenses, loadCargoMetadataLicenses, refreshVendoredCargoLicenses, auditAndBuildSbom };
