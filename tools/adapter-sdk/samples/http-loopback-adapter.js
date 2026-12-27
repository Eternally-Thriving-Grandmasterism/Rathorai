'use strict';

// Sample Adapter (b): Offline Loopback HTTP/Webhook Adapter (127.0.0.1 ephemeral port)
const http = require('http');
const adapterLib = require('../../foundry-adapter/lib');
const rathorVerify = require('../../rathor-cli/verify');

function startLoopbackServer(policyPackName) {
  const policy = adapterLib.loadPolicyPack(policyPackName || 'default-governance');
  const server = http.createServer((req, res) => {
    if (req.method !== 'POST' || req.url !== '/evaluate') {
      res.writeHead(404);
      res.end('not found');
      return;
    }
    const chunks = [];
    req.on('data', (c) => chunks.push(c));
    req.on('end', () => {
      try {
        const body = JSON.parse(Buffer.concat(chunks).toString('utf8'));
        const rec = adapterLib.evaluate(body, policy);
        res.writeHead(200, { 'Content-Type': 'application/json' });
        res.end(JSON.stringify(rec));
      } catch (e) {
        res.writeHead(400, { 'Content-Type': 'application/json' });
        res.end(JSON.stringify({ error: e.message }));
      }
    });
  });
  return new Promise((resolve, reject) => {
    server.on('error', reject);
    server.listen(0, '127.0.0.1', () => {
      resolve({ server, port: server.address().port });
    });
  });
}

function postJson(port, payload) {
  return new Promise((resolve, reject) => {
    const data = Buffer.from(JSON.stringify(payload), 'utf8');
    const req = http.request(
      {
        hostname: '127.0.0.1',
        port,
        path: '/evaluate',
        method: 'POST',
        headers: { 'Content-Type': 'application/json', 'Content-Length': data.length },
      },
      (res) => {
        const chunks = [];
        res.on('data', (c) => chunks.push(c));
        res.on('end', () => {
          try {
            resolve(JSON.parse(Buffer.concat(chunks).toString('utf8')));
          } catch (e) {
            reject(e);
          }
        });
      }
    );
    req.on('error', reject);
    req.write(data);
    req.end();
  });
}

async function evaluate(request, policyPackName) {
  const { server, port } = await startLoopbackServer(policyPackName);
  try {
    return await postJson(port, request);
  } finally {
    await new Promise((r) => server.close(r));
  }
}

async function emitBundle(requests, policyPackName, outDir) {
  const { server, port } = await startLoopbackServer(policyPackName);
  try {
    const entries = [];
    for (let i = 0; i < requests.length; i++) {
      const rec = await postJson(port, requests[i]);
      entries.push({
        source: 'foundry-adapter',
        receipt_id: rec.request_id || ('http-' + (i + 1)),
        actor: requests[i].actor || 'webhook-caller',
        action: requests[i].action || 'evaluate',
        verdict: rec.decision,
        policy_version: rec.policy_version,
        reason_codes: (rec.trace || []).filter((t) => t.result !== 'PASS').map((t) => t.rule),
        payload_sha256: rec.input_sha256,
        engine_record: { adapter: 'http-loopback-adapter', decision_sha256: rec.decision_sha256 },
      });
    }
    return rathorVerify.buildRtReceiptBundle(entries, outDir);
  } finally {
    await new Promise((r) => server.close(r));
  }
}

module.exports = { name: 'http-loopback-adapter', evaluate, emitBundle };
