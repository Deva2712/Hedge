// What each algorithm rests on. An algorithm is only as safe as its family:
// if the maths behind a family falls, everything in it falls together.
export const FAMILIES = {
  rsa: { label: 'RSA (factoring)', pq: false },
  ecc: { label: 'elliptic curve', pq: false },
  dh: { label: 'finite-field Diffie-Hellman', pq: false },
  lattice: { label: 'structured lattice', pq: true },
  hash: { label: 'hash-based', pq: true },
  code: { label: 'code-based', pq: true },
};

// TLS 1.3 key-exchange groups: which families they combine, and the NIST
// security category (1, 3 or 5) of the post-quantum part.
export const TLS_GROUPS = {
  SecP384r1MLKEM1024: { families: ['ecc', 'lattice'], level: 5 },
  X25519MLKEM768: { families: ['ecc', 'lattice'], level: 3 },
  SecP256r1MLKEM768: { families: ['ecc', 'lattice'], level: 3 },
  MLKEM1024: { families: ['lattice'], level: 5 },
  MLKEM768: { families: ['lattice'], level: 3 },
  MLKEM512: { families: ['lattice'], level: 1 },
  X25519: { families: ['ecc'] },
  prime256v1: { families: ['ecc'] },
  secp384r1: { families: ['ecc'] },
};

// Key types as Node reports them (KeyObject.asymmetricKeyType).
const KEY_FAMILY = [
  [/^rsa/, 'rsa'],
  [/^(ec|ed25519|ed448|x25519|x448)$/, 'ecc'],
  [/^(dh|dsa)$/, 'dh'],
  [/^ml-(kem|dsa)/, 'lattice'],
  [/^slh-dsa/, 'hash'],
];

export function keyFamily(type) {
  return KEY_FAMILY.find(([re]) => re.test(type))?.[1] ?? 'unknown';
}

// classical | pq-single | hybrid — the one distinction the whole tool turns on.
export function classify(families) {
  const pq = families.filter((f) => FAMILIES[f]?.pq);
  if (pq.length === 0) return 'classical';
  return new Set(families).size > 1 ? 'hybrid' : 'pq-single';
}

// Grade a TLS endpoint's key exchange from the list of groups it accepted.
// This rubric is ours. It turns the review group's advice (keep migrating,
// use hybrids, pick the highest level, stay swappable) into four checks.
export function gradeKex(accepted) {
  const info = accepted.map((g) => ({ group: g, ...TLS_GROUPS[g], kind: classify(TLS_GROUPS[g].families) }));
  const pq = info.filter((i) => i.kind !== 'classical');
  const hybrid = info.filter((i) => i.kind === 'hybrid');
  const checks = {
    postQuantum: pq.length > 0,
    hybrid: hybrid.length > 0,
    highestLevel: hybrid.some((i) => i.level === 5),
    swappable: pq.length > 1,
  };
  const grade = !checks.postQuantum ? 'D' : !checks.hybrid ? 'C' : !checks.highestLevel ? 'B' : 'A';
  return { grade, checks };
}

export const GRADE_MEANING = {
  A: 'hybrid key exchange at the highest security level',
  B: 'hybrid key exchange, but not at the highest security level',
  C: 'post-quantum key exchange resting on a single kind of maths',
  D: 'classical key exchange only: traffic recorded today can be decrypted by a future quantum computer',
};

// ---- The reference service's crypto suite -------------------------------
// Three layers, each a list of algorithms used together. The operator never
// picks algorithms: they only declare which families are broken, and the
// suite is derived from that. Swapping an algorithm is a one-line policy edit.
const KEX = ['SecP384r1MLKEM1024', 'X25519MLKEM768', 'MLKEM1024', 'X25519']; // TLS, best first
const WRAP = ['x25519', 'ml-kem-1024']; // data at rest: both must break
const SIGN = ['ed25519', 'ml-dsa-87']; // tokens: both must verify
const SIGN_SPARE = 'slh-dsa-sha2-256s'; // hash-based: big signatures, so held in reserve
export const CERT = { keyType: 'ec', curve: 'P-256' }; // TLS certificate, fixed (see posture)

export function derive(broken = []) {
  if (!Array.isArray(broken) || broken.some((f) => !Object.hasOwn(FAMILIES, f))) {
    throw new Error(`policy.broken must list families from: ${Object.keys(FAMILIES).join(', ')}`);
  }
  const alive = (families) => !families.some((f) => broken.includes(f));
  const kexAlive = KEX.filter((g) => alive(TLS_GROUPS[g].families));
  const kind = (g) => classify(TLS_GROUPS[g].families);
  const best = ['hybrid', 'pq-single', 'classical'].find((k) => kexAlive.some((g) => kind(g) === k));
  const sign = SIGN.filter((a) => alive([keyFamily(a)]));
  if (!sign.some((a) => FAMILIES[keyFamily(a)].pq) && alive(['hash'])) sign.push(SIGN_SPARE);
  const suite = {
    kex: kexAlive.filter((g) => kind(g) === best),
    wrap: WRAP.filter((a) => alive([keyFamily(a)])),
    sign,
  };
  const empty = Object.keys(suite).filter((layer) => suite[layer].length === 0);
  if (empty.length) throw new Error(`no algorithm left for: ${empty.join(', ')}. Too many families marked broken.`);
  return suite;
}

// Where a derived suite stands, layer by layer, with plain-language warnings.
export function posture(suite, broken = []) {
  const layers = {
    kex: { families: [...new Set(suite.kex.flatMap((g) => TLS_GROUPS[g].families))] },
    wrap: { families: suite.wrap.map(keyFamily) },
    sign: { families: suite.sign.map(keyFamily) },
  };
  const names = { kex: 'key exchange (data in transit)', wrap: 'key wrapping (data at rest)', sign: 'token signatures' };
  const warnings = [];
  for (const [layer, info] of Object.entries(layers)) {
    info.kind = classify(info.families);
    if (info.kind === 'classical') {
      warnings.push(
        layer === 'sign'
          ? `${names[layer]}: no post-quantum algorithm left.`
          : `${names[layer]}: no post-quantum algorithm left. This runtime has no second post-quantum family to fall back on, so data captured now can be decrypted by a future quantum computer.`,
      );
    } else if (info.kind === 'pq-single') {
      warnings.push(`${names[layer]}: rests on a single family (${info.families[0]}). There is no second line of defence.`);
    }
  }
  if (broken.includes(keyFamily(CERT.keyType))) {
    warnings.push('TLS certificate: still ECDSA P-256, a family marked broken. No replacement is built in.');
  }
  return { layers, warnings };
}
