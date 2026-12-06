import tls from 'node:tls';
import { TLS_GROUPS, gradeKex, keyFamily, classify } from './algos.js';

const CLASSICAL = 'X25519:prime256v1:secp384r1';

// One handshake offering only `groups`. Resolves with what was negotiated, or
// null if the server refused. We never send application data.
function handshake(host, port, groups, opts = {}) {
  return new Promise((resolve) => {
    const socket = tls.connect({
      host,
      port,
      servername: host,
      ecdhCurve: groups,
      // A scanner has to look at misconfigured servers too, so an invalid
      // certificate is reported (certValid) rather than treated as a failure.
      rejectUnauthorized: false,
      timeout: 8000,
      ...opts,
    });
    const done = (value) => {
      socket.destroy();
      resolve(value);
    };
    socket.once('secureConnect', () => {
      const cert = socket.getPeerX509Certificate();
      done({
        protocol: socket.getProtocol(),
        group: socket.getEphemeralKeyInfo().name ?? null,
        certValid: socket.authorized,
        cert: cert && {
          keyType: cert.publicKey.asymmetricKeyType,
          keyBits: cert.publicKey.asymmetricKeyDetails?.modulusLength ?? null,
          curve: cert.publicKey.asymmetricKeyDetails?.namedCurve ?? null,
          signature: cert.signatureAlgorithm,
          validTo: cert.validTo,
        },
      });
    });
    socket.once('error', (err) => done({ error: err.code ?? err.message }));
    socket.once('timeout', () => done({ error: 'TIMEOUT' }));
  });
}

export async function auditHost(target, opts = {}) {
  const [host, port = '443'] = target.replace(/^https?:\/\//, '').replace(/\/.*$/, '').split(':');
  if (!/^[a-zA-Z0-9.-]+$/.test(host) || !/^\d+$/.test(port)) {
    return { target, error: 'not a valid host[:port]' };
  }
  const pqGroups = Object.keys(TLS_GROUPS).filter((g) => classify(TLS_GROUPS[g].families) !== 'classical');

  // What a modern client gets by default, what a classical-only client gets,
  // and one probe per post-quantum group to see exactly which are accepted.
  const [preferred, classical, ...probes] = await Promise.all([
    handshake(host, +port, 'auto', opts),
    handshake(host, +port, CLASSICAL, opts),
    ...pqGroups.map((g) => handshake(host, +port, g, { minVersion: 'TLSv1.3', ...opts })),
  ]);
  const reached = [preferred, classical, ...probes].find((r) => !r.error);
  if (!reached) return { target, error: preferred.error };

  const accepted = pqGroups.filter((g, i) => probes[i].group === g);
  if (classical.group) accepted.push(classical.group);
  const { cert } = reached;
  return {
    target: `${host}:${port}`,
    ...gradeKex(accepted.filter((g) => TLS_GROUPS[g])),
    accepted,
    preferred: preferred.group ?? null,
    protocol: reached.protocol,
    certificate: cert && { ...cert, family: keyFamily(cert.keyType), valid: reached.certValid },
  };
}
