// The fire drill: pretend a whole family of algorithms just fell, swap it out
// of a live service, and prove nothing was lost. Runs on a throwaway copy of
// the service, never on real state.
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import https from 'node:https';
import { start } from './service.js';
import { auditHost } from './tls.js';
import { TLS_GROUPS, keyFamily } from './algos.js';

function call(svc, method, url, { token, body } = {}) {
  return new Promise((resolve, reject) => {
    const req = https.request(
      // The client has to speak the service's current key exchange too.
      { host: '127.0.0.1', port: svc.port, servername: 'localhost', ca: svc.cert, ecdhCurve: svc.suite().kex.join(':'),
        method, path: url, agent: false, maxHeaderSize: 64 * 1024,
        headers: { 'content-type': 'application/json', ...(token && { authorization: `Bearer ${token}` }) } },
      (res) => {
        let text = '';
        res.on('data', (c) => (text += c));
        res.on('end', () => resolve({ status: res.statusCode, body: JSON.parse(text) }));
      },
    );
    req.on('error', reject);
    req.end(body && JSON.stringify(body));
  });
}

export async function drill(family, noteCount = 50) {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'hedge-drill-'));
  const svc = await start(dir, 0);
  const audit = () => auditHost(`localhost:${svc.port}`, { ca: svc.cert });
  try {
    // A working service with real data in it.
    const oldToken = (await call(svc, 'POST', '/token', { body: { name: 'alice' } })).body.token;
    const texts = Array.from({ length: noteCount }, (_, i) => `note ${i + 1}: meet at the usual place`);
    for (const text of texts) await call(svc, 'POST', '/notes', { token: oldToken, body: { text } });
    const auditBefore = await audit();

    // The one-line change an operator would make.
    fs.writeFileSync(path.join(dir, 'policy.json'), JSON.stringify({ broken: [family] }));
    const report = svc.apply();

    // Prove the swap is complete and nothing was lost.
    const newToken = (await call(svc, 'POST', '/token', { body: { name: 'alice' } })).body.token;
    const oldTokenResult = await call(svc, 'GET', '/notes', { token: oldToken });
    const notesAfter = await call(svc, 'GET', '/notes', { token: newToken });
    const auditAfter = await audit();
    const stored = JSON.parse(fs.readFileSync(path.join(dir, 'notes.json'), 'utf8'));
    const state = JSON.parse(fs.readFileSync(path.join(dir, 'state.json'), 'utf8'));

    const checks = {
      'every note still decrypts to its original text':
        notesAfter.status === 200 && JSON.stringify(notesAfter.body.map((n) => n.text)) === JSON.stringify(texts),
      'no stored record is wrapped with the broken family': stored.every((r) => !r.suite.some((a) => keyFamily(a) === family)),
      'no wrapping or signing key of the broken family remains on disk': !Object.keys(state.keys).some((a) => keyFamily(a) === family),
      'tokens signed with a broken algorithm are rejected':
        oldTokenResult.status === 401 || !report.before.sign.some((a) => keyFamily(a) === family),
      'the server refuses key exchange using the broken family':
        !auditAfter.error && !auditAfter.accepted.some((g) => TLS_GROUPS[g].families.includes(family)),
    };
    return {
      family,
      notes: noteCount,
      ms: report.ms,
      before: report.before,
      after: report.after,
      changed: JSON.stringify(report.before) !== JSON.stringify(report.after),
      warnings: report.warnings,
      tokenBytes: { before: oldToken.length, after: newToken.length },
      grade: { before: auditBefore.grade, after: auditAfter.grade },
      checks,
      passed: Object.values(checks).every(Boolean),
    };
  } finally {
    await svc.close();
    fs.rmSync(dir, { recursive: true, force: true });
  }
}
