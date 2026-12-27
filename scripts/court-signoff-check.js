#!/usr/bin/env node
/* RATHOR.AI™ court sign-off check (report-only). Contact: info@Rathor.ai
 * Ported from the Ra-Thor lineage archive (scripts/court-signoff-check.js) and adapted for Rathorai.
 *
 * Required seats for a Rathorai merge: Steward (Council Steward), Bot 5 (Offering Court), Bot 4 (Merge Court).
 * Legal is advisory: it is reported, and a Legal HOLD on the current head blocks the result, but a missing
 * Legal line does not.
 *
 * A seat counts only through a sign-off line on the PR in the exact format
 *   COURT: <seat> | PR#<n> | <40-char head SHA> | GO
 * whose PR number and SHA match the PR's current head. HOLD counts as not GO.
 * The latest line per seat wins (by comment time, then position in the comment).
 * Only comments by the owner, a member or a collaborator count.
 *
 * Online:  GITHUB_TOKEN=... GITHUB_REPOSITORY=owner/repo PR_NUMBER=n node scripts/court-signoff-check.js [--strict]
 * Offline: node scripts/court-signoff-check.js --comments <file.json> --pr <n> --head <sha> [--strict]
 *          <file.json> is a JSON array of issue comments ({id, created_at, body, author_association}).
 * Without --strict the exit code is always 0 (report only). With --strict it is 1 when the result is not PASS. */
'use strict';

var REQUIRED_SEATS = ['Steward', 'Bot 5', 'Bot 4'];
var ADVISORY_SEATS = ['Legal'];
var SEATS = REQUIRED_SEATS.concat(ADVISORY_SEATS);
var LINE = /^COURT:\s*(Steward|Bot 5|Bot 4|Legal)\s*\|\s*PR#(\d+)\s*\|\s*([0-9a-fA-F]{40})\s*\|\s*(GO|HOLD)\s*$/;
var TRUSTED = { OWNER: 1, MEMBER: 1, COLLABORATOR: 1 };
var SHA40 = /^[0-9a-fA-F]{40}$/;

/* comments: [{id, created_at, body, author_association}] ; returns {pass, seats:[{seat, required, ok, state, detail}]} */
function evaluate(comments, prNumber, headSha) {
  var head = String(headSha || '').toLowerCase();
  var latest = {};
  var ordered = (Array.isArray(comments) ? comments : []).slice().sort(function (a, b) {
    var ta = Date.parse(a.created_at) || 0, tb = Date.parse(b.created_at) || 0;
    return ta !== tb ? ta - tb : (a.id || 0) - (b.id || 0);
  });
  ordered.forEach(function (c) {
    if (!c || !TRUSTED[c.author_association]) return;
    String(c.body || '').split(/\r?\n/).forEach(function (raw) {
      var m = LINE.exec(raw.trim());
      if (!m || parseInt(m[2], 10) !== prNumber) return;
      latest[m[1]] = { sha: m[3].toLowerCase(), verdict: m[4], commentId: c.id };
    });
  });
  var seats = SEATS.map(function (seat) {
    var required = REQUIRED_SEATS.indexOf(seat) !== -1;
    var l = latest[seat];
    var row;
    if (!l) row = { ok: false, state: 'MISSING', detail: 'no sign-off line yet' };
    else if (l.sha !== head) row = { ok: false, state: 'STALE', detail: l.verdict + ' on ' + l.sha.slice(0, 10) + ', not the current head ' + head.slice(0, 10) };
    else if (l.verdict !== 'GO') row = { ok: false, state: 'HOLD', detail: 'HOLD on the current head' };
    else row = { ok: true, state: 'GO', detail: 'GO on the current head' };
    row.seat = seat;
    row.required = required;
    if (!required && (row.state === 'MISSING' || row.state === 'STALE')) {
      row.ok = true;
      row.detail += ' (advisory seat; does not block)';
    }
    return row;
  });
  return { pass: seats.every(function (s) { return s.ok; }), seats: seats };
}

function render(result, prNumber, headSha) {
  var out = ['### Court sign-off check (report-only)', '', 'PR #' + prNumber + ' head ' + headSha, '',
    '| Seat | Role | State | Detail |', '| --- | --- | --- | --- |'];
  result.seats.forEach(function (s) { out.push('| ' + s.seat + ' | ' + (s.required ? 'required' : 'advisory') + ' | ' + s.state + ' | ' + s.detail + ' |'); });
  out.push('', result.pass ? '**RESULT: PASS** (Steward, Bot 5 and Bot 4 GO on the current head; no Legal HOLD on it)' : '**RESULT: NOT READY** (report only; this does not block merging)');
  out.push('', 'Line format: `COURT: <seat> | PR#<n> | <40-char head SHA> | GO` (required seats: ' + REQUIRED_SEATS.join(', ') + '; advisory: ' + ADVISORY_SEATS.join(', ') + '). This check never merges and never replaces the owner\'s merge decision.');
  return out.join('\n');
}

async function api(url, token) {
  var res = await fetch(url, { headers: { Authorization: 'Bearer ' + token, Accept: 'application/vnd.github+json', 'X-GitHub-Api-Version': '2022-11-28', 'User-Agent': 'rathorai-court-signoff-check' } });
  if (!res.ok) throw new Error('GitHub API ' + res.status + ' for ' + url);
  return res.json();
}

function argValue(name) {
  var i = process.argv.indexOf(name);
  return i !== -1 ? process.argv[i + 1] : undefined;
}

async function main() {
  var strict = process.argv.indexOf('--strict') !== -1;
  var pr, head, comments;
  var commentsFile = argValue('--comments');
  if (commentsFile !== undefined) {
    pr = parseInt(argValue('--pr'), 10);
    head = String(argValue('--head') || '');
    if (!commentsFile || !pr || !SHA40.test(head)) throw new Error('--comments <file.json>, --pr <n> and --head <40-char sha> are required for offline mode');
    comments = JSON.parse(require('fs').readFileSync(commentsFile, 'utf8'));
    if (!Array.isArray(comments)) throw new Error('--comments file must contain a JSON array of comments');
  } else {
    var token = process.env.GITHUB_TOKEN, repo = process.env.GITHUB_REPOSITORY;
    pr = parseInt(process.env.PR_NUMBER, 10);
    if (!token || !repo || !pr) throw new Error('GITHUB_TOKEN, GITHUB_REPOSITORY and PR_NUMBER are required (or use --comments/--pr/--head offline)');
    var base = (process.env.GITHUB_API_URL || 'https://api.github.com') + '/repos/' + repo;
    var prData = await api(base + '/pulls/' + pr, token);
    head = prData.head.sha;
    comments = [];
    var page = 1, batch;
    do {
      batch = await api(base + '/issues/' + pr + '/comments?per_page=100&page=' + page, token);
      comments = comments.concat(batch);
      page++;
    } while (batch.length === 100 && page <= 20);
  }
  var result = evaluate(comments, pr, head);
  var text = render(result, pr, head);
  console.log(text);
  if (process.env.GITHUB_STEP_SUMMARY) require('fs').appendFileSync(process.env.GITHUB_STEP_SUMMARY, text + '\n');
  if (strict && !result.pass) process.exit(1);
}

module.exports = { evaluate: evaluate, render: render, SEATS: SEATS, REQUIRED_SEATS: REQUIRED_SEATS, ADVISORY_SEATS: ADVISORY_SEATS, LINE: LINE };

if (require.main === module) {
  main().catch(function (e) { console.error(e.message); process.exit(process.argv.indexOf('--strict') !== -1 ? 1 : 0); });
}
