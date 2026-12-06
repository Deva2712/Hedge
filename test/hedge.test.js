import test from 'node:test';
import assert from 'node:assert/strict';
import crypto from 'node:crypto';
import { classify, gradeKex, derive, posture } from '../src/algos.js';
import { scanText } from '../src/scan.js';
import { ensureKeys, seal, unseal, issueToken, verifyToken } from '../src/service.js';
import { drill } from '../src/drill.js';

test('classification and grading', () => {
  assert.equal(classify(['rsa']), 'classical');
  assert.equal(classify(['lattice']), 'pq-single');
  assert.equal(classify(['ecc', 'lattice']), 'hybrid');
  assert.equal(gradeKex(['X25519']).grade, 'D');
  assert.equal(gradeKex(['MLKEM1024', 'X25519']).grade, 'C');
  assert.equal(gradeKex(['X25519MLKEM768', 'X25519']).grade, 'B');
  assert.equal(gradeKex(['SecP384r1MLKEM1024', 'X25519MLKEM768']).grade, 'A');
});

test('suite derivation', () => {
  assert.deepEqual(derive([]).wrap, ['x25519', 'ml-kem-1024']);
  const noLattice = derive(['lattice']);
  assert.deepEqual(noLattice.kex, ['X25519']);
  assert.deepEqual(noLattice.sign, ['ed25519', 'slh-dsa-sha2-256s']); // hash-based spare steps in
  assert.equal(posture(noLattice, ['lattice']).layers.kex.kind, 'classical');
  assert.deepEqual(derive(['ecc']).kex, ['MLKEM1024']);
  assert.throws(() => derive(['nonsense']), /must list families/);
  assert.throws(() => derive('lattice'), /must list families/);
  assert.throws(() => derive(['ecc', 'lattice']), /no algorithm left/);
});

test('scanner identifies keys and algorithm names', () => {
  const rsa = crypto.generateKeyPairSync('rsa', { modulusLength: 2048 }).privateKey.export({ type: 'pkcs8', format: 'pem' });
  const mlkem = crypto.generateKeyPairSync('ml-kem-768').publicKey.export({ type: 'spki', format: 'pem' });
  const found = scanText(`${rsa}\n${mlkem}\nssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIabc user@host\n`);
  assert.deepEqual(found.keys.map((k) => [k.what, k.family]), [['private key', 'rsa'], ['public key', 'lattice'], ['ssh public key', 'ecc']]);
  assert.equal(found.keys[0].bits, 2048);

  const code = scanText("groups = 'X25519MLKEM768'\nalg: 'RS256'\nconst k = ECDH('prime256v1')\n// plain text\n").code;
  assert.deepEqual(code, [{ family: 'hybrid', line: 1 }, { family: 'rsa', line: 2 }, { family: 'ecc', line: 3 }]);
});

test('sealed records and tokens resist tampering', () => {
  const suite = derive([]);
  const state = { keys: {} };
  ensureKeys(state, suite);

  const rec = seal(state, suite.wrap, 'id-1', 'alice', 'secret text');
  assert.equal(unseal(state, rec), 'secret text');
  assert.throws(() => unseal(state, { ...rec, owner: 'mallory' })); // record is bound to its owner
  assert.throws(() => unseal(state, { ...rec, suite: ['x25519'] })); // and cannot be downgraded to one algorithm

  const token = issueToken(state, suite.sign, 'alice');
  assert.equal(verifyToken(state, suite.sign, token).sub, 'alice');
  const [payload, sigs] = token.split('.');
  const forged = Buffer.from(JSON.stringify({ sub: 'admin', exp: Date.now() + 1e6 })).toString('base64url');
  assert.equal(verifyToken(state, suite.sign, `${forged}.${sigs}`), null);
  const oneSig = JSON.parse(Buffer.from(sigs, 'base64url'));
  delete oneSig['ml-dsa-87']; // a token carrying only the classical signature must not pass
  assert.equal(verifyToken(state, suite.sign, `${payload}.${Buffer.from(JSON.stringify(oneSig)).toString('base64url')}`), null);
  assert.equal(verifyToken(state, suite.sign, 'garbage'), null);
});

test('drill: lattice falls, the live service swaps and loses nothing', async () => {
  const report = await drill('lattice', 5);
  assert.deepEqual(report.checks, Object.fromEntries(Object.keys(report.checks).map((k) => [k, true])));
  assert.equal(report.grade.before, 'A');
  assert.equal(report.grade.after, 'D');
});

test('drill: elliptic curves fall', async () => {
  assert.equal((await drill('ecc', 5)).passed, true);
});
