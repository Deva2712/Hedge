import fs from 'node:fs';
import path from 'node:path';
import crypto from 'node:crypto';
import { keyFamily, classify } from './algos.js';

const SKIP_DIRS = new Set(['node_modules', '.git', 'dist', 'build', '.next', 'vendor', '.venv', '__pycache__', '.hedge']);
const MAX_BYTES = 1024 * 1024;

const PEM = /-----BEGIN ([A-Z0-9 ]+)-----[\s\S]+?-----END \1-----/g;
const SSH_PUB = /\b(ssh-rsa|ssh-dss|ssh-ed25519|ecdsa-sha2-nistp\d+|sk-ssh-ed25519@openssh\.com|sk-ecdsa-sha2-nistp256@openssh\.com) AAAA[A-Za-z0-9+/]+/g;
const SSH_FAMILY = (t) => (t === 'ssh-rsa' ? 'rsa' : t === 'ssh-dss' ? 'dh' : 'ecc');

// Key material is identified exactly, by parsing it. Only the type and size
// are reported; the key itself is never printed or stored.
function inspectPem(label, pem) {
  try {
    if (label === 'CERTIFICATE') {
      const cert = new crypto.X509Certificate(pem);
      const key = cert.publicKey;
      return { what: 'certificate', keyType: key.asymmetricKeyType, bits: key.asymmetricKeyDetails?.modulusLength, expires: cert.validTo };
    }
    if (label === 'OPENSSH PRIVATE KEY') {
      // The key type is stored in clear even when the key is passphrase-protected.
      const body = Buffer.from(pem.replace(/-----[^-]+-----/g, ''), 'base64').toString('latin1');
      const type = body.match(/ssh-rsa|ssh-dss|ssh-ed25519|ecdsa-sha2-nistp\d+/)?.[0];
      return type && { what: 'ssh private key', keyType: type, family: SSH_FAMILY(type) };
    }
    if (label.endsWith('PRIVATE KEY') || label.endsWith('PUBLIC KEY')) {
      const what = label.endsWith('PRIVATE KEY') ? 'private key' : 'public key';
      if (label.includes('ENCRYPTED')) return { what, keyType: 'encrypted', family: 'unknown' };
      const key = crypto.createPublicKey(pem);
      return { what, keyType: key.asymmetricKeyType, bits: key.asymmetricKeyDetails?.modulusLength };
    }
  } catch {
    // Unparseable (truncated example, passphrase-protected): fall back to the label.
    if (label.includes('RSA')) return { what: 'key', keyType: 'rsa' };
    if (label.startsWith('EC ')) return { what: 'key', keyType: 'ec' };
  }
  return null;
}

// ponytail: regex over source text, so a mention in a comment or a doc counts
// the same as real use. These are indicators to review, not proof. Upgrade to
// per-language AST matching if the false positives start costing time.
const CODE_EXT = /\.(js|mjs|cjs|ts|tsx|jsx|py|go|rs|java|kt|rb|php|cs|c|h|cpp|swift|sh|ya?ml|json|toml|conf|cfg|ini|tf|env)$/i;
const HYBRID = /X25519MLKEM768|SecP(256|384)r1MLKEM(768|1024)|X-?Wing|X25519Kyber768/gi;
const INDICATORS = [
  ['rsa', /\bRSA\b|\brsa[-_]?(1024|2048|3072|4096)\b|\b[RP]S(256|384|512)\b|PKCS1|['"]rsa['"]/],
  ['ecc', /\bECDSA\b|\bECDHE?\b|secp(256|384|521)[kr]1|prime256v1|\bP-(256|384|521)\b|\bES(256|384|512)\b|\bEd25519\b|\bX25519\b|curve25519/i],
  ['dh', /\bDiffieHellman\b|\bffdhe\d+\b|\bDHE-/],
  ['lattice', /\bML-?KEM|\bKyber|\bML-?DSA|\bDilithium|\bFN-?DSA|\bFalcon-?(512|1024)/i],
  ['hash', /\bSLH-?DSA|\bSPHINCS|\bXMSS\b|\bLMS\b/i],
  ['code', /\bHQC\b|McEliece/i],
];

export function scanText(text) {
  const keys = [];
  for (const [pem, label] of [...text.matchAll(PEM)].map((m) => [m[0], m[1]])) {
    const found = inspectPem(label, pem);
    if (found) keys.push({ ...found, family: found.family ?? keyFamily(found.keyType) });
  }
  for (const [, type] of text.matchAll(SSH_PUB)) keys.push({ what: 'ssh public key', keyType: type, family: SSH_FAMILY(type) });

  const code = [];
  text.replace(PEM, '').split('\n').forEach((raw, i) => {
    if (raw.length > 2000) return; // minified or data, not code someone maintains
    let line = raw;
    const hits = [];
    if (HYBRID.test(line)) hits.push('hybrid');
    HYBRID.lastIndex = 0;
    line = line.replace(HYBRID, '');
    for (const [family, re] of INDICATORS) if (re.test(line)) hits.push(family);
    for (const family of hits) code.push({ family, line: i + 1 });
  });
  return { keys, code };
}

function* walk(dir) {
  for (const entry of fs.readdirSync(dir, { withFileTypes: true })) {
    const full = path.join(dir, entry.name);
    if (entry.isSymbolicLink()) continue;
    if (entry.isDirectory()) {
      if (!SKIP_DIRS.has(entry.name)) yield* walk(full);
    } else if (entry.isFile()) yield full;
  }
}

export function scanDir(root) {
  const keys = [];
  const code = [];
  let files = 0;
  for (const file of walk(root)) {
    let text;
    try {
      if (fs.statSync(file).size > MAX_BYTES) continue;
      text = fs.readFileSync(file, 'utf8');
    } catch {
      continue; // unreadable file: nothing to report about it
    }
    if (text.includes('\u0000')) continue; // binary
    files++;
    const rel = path.relative(root, file) || path.basename(file);
    const found = scanText(text);
    for (const k of found.keys) keys.push({ file: rel, ...k });
    if (CODE_EXT.test(file)) {
      const byFamily = Object.groupBy(found.code, (c) => c.family);
      for (const [family, hits] of Object.entries(byFamily)) {
        code.push({ file: rel, family, count: hits.length, lines: hits.slice(0, 5).map((h) => h.line) });
      }
    }
  }
  const tally = (rows, weight = () => 1) => {
    const out = { classical: 0, 'pq-single': 0, hybrid: 0 };
    for (const r of rows) {
      const kind = r.family === 'hybrid' ? 'hybrid' : r.family === 'unknown' ? null : classify([r.family]);
      if (kind) out[kind] += weight(r);
    }
    return out;
  };
  return {
    root,
    files,
    keys,
    code,
    summary: {
      keys: tally(keys),
      codeFiles: tally(code),
      // How many files someone must edit to move off classical algorithms:
      // the lower this is, the easier the swap.
      filesNamingClassical: new Set(code.filter((c) => classify([c.family]) === 'classical').map((c) => c.file)).size,
    },
  };
}
