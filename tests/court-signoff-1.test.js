/* COURT-SIGNOFF-1: unit tests for scripts/court-signoff-check.js (offline, no network). Contact: info@Rathor.ai
 * Ported from the Ra-Thor lineage archive (tests/court-signoff-1.test.js) and adapted for Rathorai:
 * required seats are Steward, Bot 5 and Bot 4; Legal is advisory. */
'use strict';
var assert = require('assert');
var fs = require('fs');
var os = require('os');
var path = require('path');
var cp = require('child_process');
var c = require('../scripts/court-signoff-check.js');
var SCRIPT = path.join(__dirname, '..', 'scripts', 'court-signoff-check.js');
var H = 'aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa', OLD = 'bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb';
var n = 0;
function ok(cond, msg) { assert.ok(cond, msg); n++; }
function cm(id, t, body, assoc) { return { id: id, created_at: '2026-12-15T10:0' + t + ':00Z', body: body, author_association: assoc || 'OWNER' }; }
function go(seat, sha, v) { return 'COURT: ' + seat + ' | PR#7 | ' + sha + ' | ' + (v || 'GO'); }
function seat(r, name) { return r.seats.filter(function (s) { return s.seat === name; })[0]; }

ok(JSON.stringify(c.REQUIRED_SEATS) === JSON.stringify(['Steward', 'Bot 5', 'Bot 4']), 'required seats');
ok(JSON.stringify(c.ADVISORY_SEATS) === JSON.stringify(['Legal']), 'advisory seats');

/* three required GO -> pass, even with no Legal line */
var all = ['Steward', 'Bot 5', 'Bot 4'].map(function (s, i) { return cm(i + 1, i, go(s, H)); });
var r = c.evaluate(all, 7, H);
ok(r.pass === true, 'three required GO lines pass');
ok(seat(r, 'Legal').state === 'MISSING' && seat(r, 'Legal').ok === true, 'missing advisory Legal does not block');
/* uppercase SHA in the line still matches */
ok(c.evaluate(all.slice(0, 2).concat([cm(3, 3, go('Bot 4', H.toUpperCase()))]), 7, H).pass === true, 'uppercase SHA matches');
/* several lines in one comment, with other text around */
ok(c.evaluate([cm(1, 1, 'checked.\n' + all.map(function (x) { return x.body; }).join('\n') + '\nthanks')], 7, H).pass === true, 'lines inside one comment');
/* missing required seat */
['Steward', 'Bot 5', 'Bot 4'].forEach(function (missing) {
  r = c.evaluate(all.filter(function (x) { return x.body.indexOf('COURT: ' + missing + ' |') !== 0; }), 7, H);
  ok(r.pass === false && seat(r, missing).state === 'MISSING', 'missing ' + missing + ' fails');
});
/* HOLD is not GO, and the latest line wins in both directions */
r = c.evaluate(all.concat([cm(9, 9, go('Bot 4', H, 'HOLD'))]), 7, H);
ok(r.pass === false && seat(r, 'Bot 4').state === 'HOLD', 'later HOLD replaces GO');
r = c.evaluate([cm(1, 1, go('Bot 4', H, 'HOLD')), cm(2, 2, go('Bot 4', H))].concat(all.slice(0, 2)), 7, H);
ok(r.pass === true, 'a later GO replaces an earlier HOLD');
/* advisory Legal HOLD on the current head blocks; a later Legal GO clears it */
r = c.evaluate(all.concat([cm(9, 9, go('Legal', H, 'HOLD'))]), 7, H);
ok(r.pass === false && seat(r, 'Legal').state === 'HOLD', 'Legal HOLD on current head blocks');
r = c.evaluate(all.concat([cm(9, 8, go('Legal', H, 'HOLD')), cm(10, 9, go('Legal', H))]), 7, H);
ok(r.pass === true, 'later Legal GO clears Legal HOLD');
/* stale SHA */
r = c.evaluate(all.slice(0, 2).concat([cm(8, 8, go('Bot 4', OLD))]), 7, H);
ok(seat(r, 'Bot 4').state === 'STALE' && r.pass === false, 'stale required GO fails');
r = c.evaluate(all.concat([cm(8, 8, go('Legal', OLD, 'HOLD'))]), 7, H);
ok(seat(r, 'Legal').state === 'STALE' && r.pass === true, 'stale Legal HOLD does not block');
/* a push after GO makes every earlier GO stale */
r = c.evaluate(all, 7, OLD);
ok(r.pass === false && r.seats.slice(0, 3).every(function (s) { return s.state === 'STALE'; }), 'new head voids earlier GOs');
/* wrong PR number is ignored */
r = c.evaluate(all.slice(0, 2).concat([cm(8, 8, 'COURT: Bot 4 | PR#8 | ' + H + ' | GO')]), 7, H);
ok(seat(r, 'Bot 4').state === 'MISSING' && r.pass === false, 'wrong PR number ignored');
/* malformed lines do not count: short SHA, wrong seat, lowercase verdict, extra text, quoted line */
['COURT: Bot 4 | PR#7 | ' + H.slice(0, 12) + ' | GO', 'COURT: Counsel | PR#7 | ' + H + ' | GO', 'COURT: Bot 4 | PR#7 | ' + H + ' | go',
 'COURT: Bot 4 | PR#7 | ' + H + ' | GO please', '> COURT: Bot 4 | PR#7 | ' + H + ' | GO', '- COURT: Bot 4 | PR#7 | ' + H + ' | GO'].forEach(function (b) {
  ok(c.evaluate(all.slice(0, 2).concat([cm(8, 8, b)]), 7, H).seats[2].state === 'MISSING', b);
});
/* comments from outsiders do not count */
['NONE', 'CONTRIBUTOR', 'FIRST_TIME_CONTRIBUTOR', undefined].forEach(function (assoc) {
  var outsider = cm(8, 8, go('Bot 4', H)); outsider.author_association = assoc === undefined ? null : assoc;
  ok(c.evaluate(all.slice(0, 2).concat([outsider]), 7, H).seats[2].state === 'MISSING', 'outsider ' + assoc);
});
['MEMBER', 'COLLABORATOR'].forEach(function (assoc) {
  ok(c.evaluate(all.slice(0, 2).concat([cm(8, 8, go('Bot 4', H), assoc)]), 7, H).pass === true, 'trusted ' + assoc);
});
/* ordering by time, not by array order */
r = c.evaluate([cm(2, 5, go('Bot 4', H)), cm(1, 1, go('Bot 4', H, 'HOLD'))].concat(all.slice(0, 2)), 7, H);
ok(r.pass === true, 'ordered by comment time');
ok(/RESULT: PASS/.test(c.render(c.evaluate(all, 7, H), 7, H)), 'render pass');
ok(/NOT READY/.test(c.render(c.evaluate([], 7, H), 7, H)), 'render not ready');

/* CLI offline mode: exit codes, report-only default, strict opt-in */
var tmp = fs.mkdtempSync(path.join(os.tmpdir(), 'court-signoff-test-'));
try {
  var passFile = path.join(tmp, 'pass.json'), failFile = path.join(tmp, 'fail.json');
  fs.writeFileSync(passFile, JSON.stringify(all));
  fs.writeFileSync(failFile, JSON.stringify(all.slice(0, 2)));
  function run(args) { return cp.spawnSync(process.execPath, [SCRIPT].concat(args), { encoding: 'utf8', env: Object.assign({}, process.env, { GITHUB_TOKEN: '', GITHUB_REPOSITORY: '', PR_NUMBER: '' }) }); }
  var p = run(['--comments', passFile, '--pr', '7', '--head', H, '--strict']);
  ok(p.status === 0 && /RESULT: PASS/.test(p.stdout), 'offline strict pass exits 0');
  p = run(['--comments', failFile, '--pr', '7', '--head', H]);
  ok(p.status === 0 && /NOT READY/.test(p.stdout), 'offline report-only exits 0 when not ready');
  p = run(['--comments', failFile, '--pr', '7', '--head', H, '--strict']);
  ok(p.status === 1 && /NOT READY/.test(p.stdout), 'offline strict exits 1 when not ready');
  p = run(['--comments', failFile, '--pr', '7', '--head', H.slice(0, 10), '--strict']);
  ok(p.status === 1 && /required/.test(p.stderr), 'short head SHA rejected in strict mode');
  p = run(['--comments', path.join(tmp, 'missing.json'), '--pr', '7', '--head', H]);
  ok(p.status === 0, 'unreadable comments file stays report-only without --strict');
  p = run([]);
  ok(p.status === 0 && /required/.test(p.stderr), 'missing online env stays report-only without --strict');
  p = run(['--strict']);
  ok(p.status === 1, 'missing online env fails closed with --strict');
} finally {
  fs.rmSync(tmp, { recursive: true, force: true });
}
console.log('court-signoff-1: ' + n + ' checks passed (required Steward/Bot 5/Bot 4, advisory Legal, GO/HOLD, latest line wins, stale SHA, wrong PR, malformed lines, trusted authors, ordering, offline CLI exit codes)');
