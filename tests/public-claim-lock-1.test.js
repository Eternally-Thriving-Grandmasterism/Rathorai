/* PUBLIC-CLAIM-LOCK-1: locks the wording of Rathorai's PUBLIC_CLAIM.lock.md and checks public copy.
 * Contact: info@Rathor.ai
 * Ported from the Ra-Thor lineage archive (tests/public-claim-lock-1.test.js) and rewritten against
 * Rathorai's own lock file and public docs. Read-only: it never edits any file, and it does not read
 * LICENSE or docs/compliance/.
 * If you change the lock file on purpose, update the pinned lines in this test in the same PR. */
'use strict';
var fs = require('fs');
var path = require('path');
var cp = require('child_process');
var root = path.join(__dirname, '..');
var n = 0;
function assert(cond, msg) { if (!cond) throw new Error(msg); n++; }
function read(rel) { return fs.readFileSync(path.join(root, rel), 'utf8'); }

var lock = read('PUBLIC_CLAIM.lock.md');
function has(text, line, where) { assert(text.indexOf(line) !== -1, where + ' must keep: ' + line); }
function lacks(text, needle, why, where) { assert(text.toLowerCase().indexOf(needle.toLowerCase()) === -1, where + ' must not contain "' + needle + '" (' + why + ')'); }

/* 1. Lock-file header and licence line */
has(lock, '# PUBLIC_CLAIM.lock.md \u2014 RATHOR.AI\u2122 Flagship Monorepo (v1)', 'PUBLIC_CLAIM.lock.md');
has(lock, '**License:** AG-SML v1.2 (source-available research software \u2014 see ' + String.fromCharCode(96) + 'LICENSE' + String.fromCharCode(96), 'PUBLIC_CLAIM.lock.md');
has(lock, '**Contact:** info@Rathor.ai', 'PUBLIC_CLAIM.lock.md');
has(lock, '**Owner:** Autonomicity Games Inc.', 'PUBLIC_CLAIM.lock.md');

/* 2. Branding rules */
has(lock, '- Use **Rathor.ai** in prose, **RATHOR.AI** in logos and titles, **RATHORAI** where URLs or dots are disallowed, and ' + String.fromCharCode(96) + 'rathor.ai' + String.fromCharCode(96) + ' for web addresses.', 'PUBLIC_CLAIM.lock.md');
has(lock, '- **RATHOR.AI\u2122** is a trademark of Autonomicity Games Inc. Use ' + String.fromCharCode(96) + '\u2122' + String.fromCharCode(96) + ' only for ' + String.fromCharCode(96) + 'RATHOR.AI' + String.fromCharCode(96) + ' (never ' + String.fromCharCode(96) + '\u00ae' + String.fromCharCode(96) + ').', 'PUBLIC_CLAIM.lock.md');
has(lock, '- Product description: **Rathor.ai is an AI system** (specifically, source-available AI governance, admission-gate, and audit-bundle research software).', 'PUBLIC_CLAIM.lock.md');

/* 3. Every prohibited-claim line stays */
['- **No AGI / ASI / AGSi / "ONE Organism" / "surpassing" slogans.**',
 '- **No Esacheck / Lean-verified claims.** Do not claim Esacheck runs or is Lean-verified.',
 '- **No conformity or certification claims.** Do not claim SOC 2, ISO/IEC 42001, ISO 27001, or EU AI Act certification or conformity.',
 '- **No live Foundry / AIP integration.**',
 '- **No deployed production API.** ' + String.fromCharCode(96) + 'workers/api/' + String.fromCharCode(96) + ' is undeployed sandbox code; do not claim ' + String.fromCharCode(96) + 'api.rathor.ai' + String.fromCharCode(96) + ' is live.',
 '- **No third-party endorsement.** Palantir, Foundry, AIP, Ethicrithm, and xAI are third-party names/marks. Never state or imply partnership, sponsorship, or endorsement.'
].forEach(function (line) { has(lock, line, 'PUBLIC_CLAIM.lock.md'); });

/* 4. Licence grant stays AG-SML v1.2 in the lock file */
var vers = lock.match(/AG-SML v\d+(?:\.\d+)*/g) || [];
assert(vers.length > 0, 'PUBLIC_CLAIM.lock.md names the AG-SML grant');
vers.forEach(function (v) { assert(v === 'AG-SML v1.2', 'PUBLIC_CLAIM.lock.md unexpected licence version: ' + v); });
lacks(lock, 'inspectable research software', 'positioning is source-available', 'PUBLIC_CLAIM.lock.md');

/* 5. README public copy */
var readme = read('README.md');
has(readme, '# RATHOR.AI\u2122 \u2014 Governance & Audit Core (' + String.fromCharCode(96) + 'Rathorai' + String.fromCharCode(96) + ')', 'README.md');
has(readme, '**Rathor.ai** (formerly Ra-Thor) is an AI system', 'README.md');
has(readme, '- **Trademark:** RATHOR.AI\u2122 is a trademark of Autonomicity Games Inc.', 'README.md');
has(readme, '- **License:** Source-available research software under **AG-SML v1.2**', 'README.md');
has(readme, '(AG-SML v1.2 \u2014 source-available; not an OSI open-source license)', 'README.md');
has(readme, 'This repository does not state or imply any partnership, certification, or endorsement.', 'README.md');

/* 6. Public copy scan: tracked text files outside LICENSE and docs/compliance/. */
var TEXT = /\.(md|mdc|txt|js|mjs|json|ya?ml|toml|rs|sh|html)$/i;
var files;
try {
  files = cp.execFileSync('git', ['ls-files', '-z'], { cwd: root, encoding: 'utf8' }).split('\0').filter(Boolean);
} catch (e) {
  files = [];
  (function walk(dir, rel) {
    fs.readdirSync(dir, { withFileTypes: true }).forEach(function (d) {
      if (['.git', 'node_modules', 'target'].indexOf(d.name) !== -1) return;
      var r = rel ? rel + '/' + d.name : d.name;
      if (d.isDirectory()) walk(path.join(dir, d.name), r); else if (d.isFile()) files.push(r);
    });
  })(root, '');
}
files = files.filter(function (f) {
  return TEXT.test(f) && f !== 'LICENSE' && f !== 'tests/public-claim-lock-1.test.js' && f.indexOf('docs/compliance/') !== 0 && fs.existsSync(path.join(root, f));
});
assert(files.indexOf('PUBLIC_CLAIM.lock.md') !== -1 && files.indexOf('README.md') !== -1, 'public copy scan covers the lock file and README');

var REGISTERED_SIGN_ON_RATHOR = /RATHOR\.AI\s*(\u00ae|&reg;)/i;
var TM_ON_REGISTERED = /(AlphaProMega|Powrush|Autonomicity Games Inc\.?)\s*(\u2122|&trade;)/;
var XAI_INDEPENDENCE = /\b(independent of|not affiliated with|unaffiliated with|not associated with)\s+xAI\b/i;
var AT_HANDLE = new RegExp('@' + 'Ra-Thor\\b', 'i');
/* Lines that name a forbidden form only to forbid or test it. */
var NEGATED = /\b(never|no|not|without|has no)\b|deny-list/i;

var hits = [];
files.forEach(function (f) {
  var text;
  try { text = fs.readFileSync(path.join(root, f), 'utf8'); } catch (e) { return; }
  if (text.indexOf('\0') !== -1) return;
  text.split(/\r?\n/).forEach(function (line, i) {
    var where = f + ':' + (i + 1);
    if (REGISTERED_SIGN_ON_RATHOR.test(line) && !NEGATED.test(line)) hits.push(where + ': registered sign on RATHOR.AI (use \u2122)');
    if (TM_ON_REGISTERED.test(line)) hits.push(where + ': \u2122 on a registered mark (AlphaProMega, Powrush, Autonomicity Games Inc.)');
    if (XAI_INDEPENDENCE.test(line)) hits.push(where + ': xAI independence/affiliation disclaimer line');
    if (AT_HANDLE.test(line)) hits.push(where + ': @-handle form of the lineage name');
  });
});
assert(hits.length === 0, 'public copy wording violations:\n  ' + hits.join('\n  '));

/* 7. Self-check: the scan rules catch bad samples and allow negated mentions. */
assert(REGISTERED_SIGN_ON_RATHOR.test('RATHOR.AI\u00ae') && REGISTERED_SIGN_ON_RATHOR.test('RATHOR.AI &reg;'), 'registered-sign rule self-check');
assert(TM_ON_REGISTERED.test('Powrush\u2122') && !TM_ON_REGISTERED.test('Powrush\u00ae, AlphaProMega\u00ae, Autonomicity Games Inc.\u00ae'), 'registered-mark rule self-check');
assert(XAI_INDEPENDENCE.test(['Independent', 'of', 'xAI.'].join(' ')) && XAI_INDEPENDENCE.test(['not', 'affiliated', 'with', 'xAI'].join(' ')), 'xAI line rule self-check');
assert(!XAI_INDEPENDENCE.test('xAI is a third-party name'), 'xAI line rule does not flag plain mentions');
assert(NEGATED.test('kits/README.md has no RATHOR.AI\u00ae'), 'negated mention allowed');

console.log('public-claim-lock-1: ' + n + ' checks passed (lock-file header, licence, branding, prohibited-claim and README lines pinned; ' + files.length + ' public text files scanned for marks, xAI independence lines and @-handles)');
