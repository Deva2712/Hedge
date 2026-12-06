// Reference service: a tiny notes API where every cryptographic choice comes
// from one policy file. Unaudited demonstration code. Do not protect real
// secrets with it.
import fs from 'node:fs';
import path from 'node:path';
import https from 'node:https';
import crypto from 'node:crypto';
import { execFileSync } from 'node:child_process';
import { derive, posture } from './algos.js';

const b64u = (x) => Buffer.from(x).toString('base64url');
const lp = (buf) => {
  const len = Buffer.alloc(4);
  len.writeUInt32BE(buf.length);
  return Buffer.concat([len, buf]); // length-prefixed, so concatenations are unambiguous
};
const readJSON = (file, fallback) => (fs.existsSync(file) ? JSON.parse(fs.readFileSync(file, 'utf8')) : fallback);
function writeJSON(file, value) {
  // Write-then-rename, so a crash never leaves a half-written file behind.
  fs.writeFileSync(`${file}.tmp`, JSON.stringify(value, null, 2), { mode: 0o600 });
  fs.renameSync(`${file}.tmp`, file);
}

const files = (dir) => ({
  policy: path.join(dir, 'policy.json'),
  state: path.join(dir, 'state.json'),
  notes: path.join(dir, 'notes.json'),
  key: path.join(dir, 'tls-key.pem'),
  cert: path.join(dir, 'tls-cert.pem'),
});

// ---- keys ----------------------------------------------------------------
export function ensureKeys(state, suite) {
  for (const alg of [...suite.wrap, ...suite.sign]) {
    if (state.keys[alg]) continue;
    const pair = crypto.generateKeyPairSync(alg);
    state.keys[alg] = {
      publicKey: pair.publicKey.export({ type: 'spki', format: 'pem' }),
      privateKey: pair.privateKey.export({ type: 'pkcs8', format: 'pem' }),
    };
  }
}
const pub = (state, alg) => crypto.createPublicKey(state.keys[alg].publicKey);
const priv = (state, alg) => crypto.createPrivateKey(state.keys[alg].privateKey);

// ---- data at rest: hybrid key wrap -----------------------------------------
// Each algorithm contributes a shared secret; the record key is derived from
// all of them, bound to every ciphertext and public key. An attacker has to
// break every algorithm in the list to recover it.
function combine(parts) {
  const transcript = crypto.createHash('sha512');
  for (const p of parts) transcript.update(lp(Buffer.from(p.alg))).update(lp(p.ciphertext)).update(lp(p.publicKey));
  const info = Buffer.concat([Buffer.from('hedge/wrap/v1'), transcript.digest()]);
  return Buffer.from(crypto.hkdfSync('sha512', Buffer.concat(parts.map((p) => lp(p.secret))), Buffer.alloc(0), info, 32));
}
const aad = (rec) => Buffer.from(`${rec.id}\n${rec.owner}\n${rec.suite.join('+')}`);

export function seal(state, wrap, id, owner, text) {
  const rec = { id, owner, suite: wrap, kem: {} };
  const parts = wrap.map((alg) => {
    const publicKey = pub(state, alg);
    const { sharedKey, ciphertext } = crypto.encapsulate(publicKey);
    rec.kem[alg] = ciphertext.toString('base64');
    return { alg, secret: sharedKey, ciphertext, publicKey: publicKey.export({ type: 'spki', format: 'der' }) };
  });
  const iv = crypto.randomBytes(12);
  const cipher = crypto.createCipheriv('aes-256-gcm', combine(parts), iv).setAAD(aad(rec));
  const body = Buffer.concat([cipher.update(text, 'utf8'), cipher.final()]);
  return { ...rec, iv: iv.toString('base64'), body: body.toString('base64'), tag: cipher.getAuthTag().toString('base64') };
}

export function unseal(state, rec) {
  const parts = rec.suite.map((alg) => {
    const ciphertext = Buffer.from(rec.kem[alg], 'base64');
    return {
      alg,
      secret: crypto.decapsulate(priv(state, alg), ciphertext),
      ciphertext,
      publicKey: pub(state, alg).export({ type: 'spki', format: 'der' }),
    };
  });
  const decipher = crypto.createDecipheriv('aes-256-gcm', combine(parts), Buffer.from(rec.iv, 'base64'));
  decipher.setAAD(aad(rec)).setAuthTag(Buffer.from(rec.tag, 'base64'));
  return Buffer.concat([decipher.update(Buffer.from(rec.body, 'base64')), decipher.final()]).toString('utf8');
}

// ---- tokens: every algorithm in the suite signs, every one must verify -------
const tokenMessage = (sign, payload) => Buffer.from(`hedge/token/v1\n${sign.join('+')}\n${payload}`);

export function issueToken(state, sign, sub) {
  const payload = b64u(JSON.stringify({ sub, exp: Date.now() + 3600_000 }));
  const sigs = Object.fromEntries(sign.map((alg) => [alg, b64u(crypto.sign(null, tokenMessage(sign, payload), priv(state, alg)))]));
  return `${payload}.${b64u(JSON.stringify(sigs))}`;
}

export function verifyToken(state, sign, token) {
  try {
    const [payload, sigPart] = String(token).split('.');
    const sigs = JSON.parse(Buffer.from(sigPart, 'base64url'));
    const valid = sign.every(
      (alg) => typeof sigs[alg] === 'string' && crypto.verify(null, tokenMessage(sign, payload), pub(state, alg), Buffer.from(sigs[alg], 'base64url')),
    );
    const claims = JSON.parse(Buffer.from(payload, 'base64url'));
    return valid && claims.exp > Date.now() && typeof claims.sub === 'string' ? claims : null;
  } catch {
    return null; // malformed token
  }
}

// ---- rotation ----------------------------------------------------------------
// Bring stored state in line with policy.json. Returns a report, or null if
// nothing changed. Safe to re-run after a crash: new keys are saved before any
// record is rewritten, and old keys are only dropped once every record is.
export function rotate(dir) {
  const f = files(dir);
  const { broken } = readJSON(f.policy, { broken: [] });
  const state = readJSON(f.state, { applied: null, keys: {} });
  if (state.applied && JSON.stringify(state.applied) === JSON.stringify(broken)) return null;

  const started = performance.now();
  const after = derive(broken);
  const before = state.applied ? derive(state.applied) : null;
  ensureKeys(state, after);
  writeJSON(f.state, state);

  const notes = readJSON(f.notes, []);
  const rewrapped = notes.map((rec) => seal(state, after.wrap, rec.id, rec.owner, unseal(state, rec)));
  writeJSON(f.notes, rewrapped);

  const keep = new Set([...after.wrap, ...after.sign]);
  const dropped = Object.keys(state.keys).filter((alg) => !keep.has(alg));
  for (const alg of dropped) delete state.keys[alg];
  state.applied = broken;
  writeJSON(f.state, state);

  return { broken, before, after, rewrapped: rewrapped.length, droppedKeys: dropped, ms: performance.now() - started, ...posture(after, broken) };
}

// ---- the HTTPS service ---------------------------------------------------------
function ensureCert(f) {
  if (fs.existsSync(f.cert)) return;
  try {
    execFileSync('openssl', [
      'req', '-x509', '-newkey', 'ec', '-pkeyopt', 'ec_paramgen_curve:P-256', '-nodes',
      '-keyout', f.key, '-out', f.cert, '-days', '365', '-subj', '/CN=localhost',
      '-addext', 'subjectAltName=DNS:localhost,IP:127.0.0.1',
    ], { stdio: 'pipe' });
  } catch (err) {
    throw new Error(`could not create a TLS certificate with the openssl command: ${err.message}`);
  }
}

function readBody(req) {
  return new Promise((resolve, reject) => {
    let size = 0;
    const chunks = [];
    req.on('data', (c) => {
      size += c.length;
      if (size > 64 * 1024) reject(Object.assign(new Error('body too large'), { status: 413 }));
      else chunks.push(c);
    });
    req.on('end', () => {
      try {
        resolve(JSON.parse(Buffer.concat(chunks).toString('utf8') || '{}'));
      } catch {
        reject(Object.assign(new Error('body must be JSON'), { status: 400 }));
      }
    });
    req.on('error', reject);
  });
}

export async function start(dir, port = 8443, log = () => {}) {
  fs.mkdirSync(dir, { recursive: true });
  const f = files(dir);
  if (!fs.existsSync(f.policy)) writeJSON(f.policy, { broken: [] });
  ensureCert(f);
  rotate(dir);
  let state = readJSON(f.state);
  let suite = derive(state.applied);
  const tlsOptions = () => ({ key: fs.readFileSync(f.key), cert: fs.readFileSync(f.cert), ecdhCurve: suite.kex.join(':'), minVersion: 'TLSv1.3' });

  const routes = {
    'GET /posture': () => ({ broken: state.applied, suite, ...posture(suite, state.applied) }),
    'POST /token': async (req) => {
      const { name } = await readBody(req);
      if (typeof name !== 'string' || !/^[a-z0-9_-]{1,32}$/i.test(name)) throw Object.assign(new Error('name must be 1-32 letters, digits, - or _'), { status: 400 });
      return { token: issueToken(state, suite.sign, name) }; // demo: no password
    },
    'POST /notes': async (req, user) => {
      const { text } = await readBody(req);
      if (typeof text !== 'string' || !text || text.length > 10_000) throw Object.assign(new Error('text must be 1-10000 characters'), { status: 400 });
      const id = crypto.randomUUID();
      // ponytail: whole-file JSON store, rewritten on every note. Fine for a
      // demo; use a database once there is more than one process or real load.
      writeJSON(f.notes, [...readJSON(f.notes, []), seal(state, suite.wrap, id, user, text)]);
      return { id };
    },
    'GET /notes': (req, user) => readJSON(f.notes, []).filter((r) => r.owner === user).map((r) => ({ id: r.id, text: unseal(state, r) })),
  };

  const server = https.createServer({ ...tlsOptions(), maxHeaderSize: 64 * 1024 }, async (req, res) => {
    const send = (status, body) => res.writeHead(status, { 'content-type': 'application/json' }).end(JSON.stringify(body));
    try {
      const key = `${req.method} ${req.url.split('?')[0]}`;
      const route = routes[key];
      if (!route) return send(404, { error: 'not found' });
      let user;
      if (key.endsWith('/notes')) {
        user = verifyToken(state, suite.sign, (req.headers.authorization ?? '').replace(/^Bearer /, ''))?.sub;
        if (!user) return send(401, { error: 'missing, expired or outdated token' });
      }
      send(200, await route(req, user));
    } catch (err) {
      send(err.status ?? 500, { error: err.status ? err.message : 'internal error' });
      if (!err.status) log(`error: ${err.message}`);
    }
  });

  // Re-read the policy and swap everything over. Runs in this process, so no
  // request can interleave with the rewrite of stored records.
  function apply() {
    const report = rotate(dir);
    if (!report) return null;
    state = readJSON(f.state);
    suite = report.after;
    server.setSecureContext(tlsOptions());
    server.closeAllConnections(); // force clients to re-handshake under the new suite
    return report;
  }
  fs.watchFile(f.policy, { interval: 500 }, () => {
    try {
      const report = apply();
      if (report) log(`policy changed: rotated in ${report.ms.toFixed(0)} ms`, report);
    } catch (err) {
      log(`policy rejected, keeping the current suite: ${err.message}`);
    }
  });

  await new Promise((resolve, reject) => server.once('error', reject).listen(port, '127.0.0.1', resolve));
  return {
    port: server.address().port,
    cert: fs.readFileSync(f.cert),
    suite: () => suite,
    apply,
    close: () => {
      fs.unwatchFile(f.policy);
      server.closeAllConnections();
      return new Promise((resolve) => server.close(resolve));
    },
  };
}
