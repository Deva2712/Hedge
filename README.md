# Hedge

See how exposed your cryptography is to a quantum computer, and rehearse the day an algorithm falls.

Two tools in one command, no dependencies:

- **`hedge audit`** and **`hedge scan`** tell you where you stand.
- **`hedge drill`** and **`hedge serve`** show what swapping an algorithm out of a live service takes.

## Why this exists

In late November 2026 a rumour spread that an AI lab had broken RSA-2048. It had not.
What was published on 30 November is a theoretical quantum attack on *structured lattices*, the maths under the new post-quantum standards (ML-KEM, ML-DSA).
An independent group of cryptographers reviewed it and [concluded](https://cirg.org/statements/1/) the attack is far from practical. Their advice:

1. Keep moving to post-quantum cryptography.
2. Use hybrids that combine different mathematical foundations.
3. Choose the highest security level each application can support.
4. Build systems so an algorithm can be replaced quickly.

Hedge checks points 1 to 3 on real systems and lets you practise point 4.

## Requirements

- Node.js 24.7 or newer (it ships ML-KEM, ML-DSA and SLH-DSA).
- The `openssl` command, only for `drill` and `serve` (to create a local certificate).

## Use

```sh
npx hedge-pq audit example.com another.example:8443
npx hedge-pq scan ./my-project
npx hedge-pq drill lattice
npx hedge-pq serve
```

From a clone of this repository, replace `npx hedge-pq` with `node src/cli.js`.

Add `--json` to any command for machine-readable output. Run the tests with `npm test`.

### audit

Connects to each server several times, offering one key-exchange group at a time, and records which ones the server accepts. No application data is sent.

| Grade | Meaning |
| --- | --- |
| A | Hybrid key exchange at the highest security level |
| B | Hybrid key exchange, lower security level |
| C | Post-quantum key exchange resting on a single kind of maths |
| D | Classical only: traffic recorded today can be decrypted by a future quantum computer |

The grade covers key exchange only, because that is what an attacker can record now and decrypt later. The certificate is reported but not graded.

### scan

Walks a directory and reports:

- **Keys and certificates**, identified by parsing them (PEM, X.509, SSH). Only the type and size are shown, never the key.
- **Algorithm names in code and config**, found by text matching. These are leads to review, not proof of use.

It ends with the number of files that name a classical algorithm, which is how many places a swap has to touch.

### drill

Starts a throwaway copy of the reference service, fills it with notes, declares one family broken (`lattice`, `ecc`, `hash`), and swaps it out. Then it checks that every note still decrypts, no key or record of the broken family remains, old login tokens are rejected, and the server refuses the broken key exchange. It reports how long the swap took and what it could not fix.

### serve

Runs the reference service on `https://localhost:8443` with its state in `./.hedge`. Every cryptographic choice is derived from one file:

```json
{ "broken": ["lattice"] }
```

Edit `.hedge/policy.json` and the running service re-keys itself: new TLS key exchange, re-encrypted records, new token signatures.

| Layer | Normal | If lattices fall | If elliptic curves fall |
| --- | --- | --- | --- |
| Key exchange (TLS 1.3) | SecP384r1MLKEM1024, X25519MLKEM768 | X25519 | MLKEM1024 |
| Key wrapping (stored notes) | X25519 + ML-KEM-1024 | X25519 | ML-KEM-1024 |
| Token signatures | Ed25519 + ML-DSA-87 | Ed25519 + SLH-DSA | ML-DSA-87 |

## Limits you should know about

- **Not audited.** The reference service is a demonstration. Do not protect real secrets with it.
- **No second post-quantum key exchange.** Node and OpenSSL ship only lattice-based key exchange today, so if lattices fall the service drops back to classical key exchange. The drill reports this instead of hiding it.
- **The TLS certificate is fixed** (ECDSA P-256). Marking elliptic curves broken does not replace it; the drill warns about it.
- **Old clients cannot connect** to the reference service: it only accepts post-quantum key exchange, which needs OpenSSL 3.5 or newer on the client.
- **Re-encrypting does not reach copies already stolen.** Those stay protected only by whichever algorithm of the old hybrid still stands.
- **The grading rubric is ours.** It is derived from the reviewers' advice, not published by them.
- **The audit sees what one connection sees.** It tests the groups listed in `src/algos.js` from where you run it; large sites may answer differently from other locations.
- **No login.** The service issues a token to any name. It demonstrates signatures, not authentication.
