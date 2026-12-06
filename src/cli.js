#!/usr/bin/env node
import { auditHost } from './tls.js';
import { scanDir } from './scan.js';
import { drill } from './drill.js';
import { start } from './service.js';
import { FAMILIES, GRADE_MEANING, TLS_GROUPS, classify } from './algos.js';

const tty = process.stdout.isTTY;
const paint = (code) => (s) => (tty ? `\x1b[${code}m${s}\x1b[0m` : String(s));
const [bold, dim, red, green, yellow] = [1, 2, 31, 32, 33].map(paint);
const mark = (ok) => (ok ? green('yes') : red('no '));
const gradeColor = { A: green, B: green, C: yellow, D: red };
const KIND = { classical: red('classical'), 'pq-single': yellow('post-quantum, single family'), hybrid: green('hybrid') };

const USAGE = `hedge: see how exposed your cryptography is, and rehearse swapping it out.

  hedge audit <host[:port]>...   grade the key exchange of live TLS servers
  hedge scan <directory>         find keys, certificates and algorithm names in a project
  hedge drill <family>           pretend a family fell (${Object.keys(FAMILIES).join(', ')}) and time the swap
  hedge serve [port]             run the reference service (state in ./.hedge, default port 8443)

  --json                         machine-readable output`;

function printAudit(r) {
  if (r.error) return console.log(`${bold(r.target)}  ${red('unreachable')} (${r.error})\n`);
  const c = r.checks;
  console.log(`${bold(r.target)}  grade ${gradeColor[r.grade](bold(r.grade))}  ${dim(GRADE_MEANING[r.grade])}`);
  console.log(`  ${mark(c.postQuantum)} post-quantum key exchange`);
  console.log(`  ${mark(c.hybrid)} hybrid: two kinds of maths, both must break`);
  console.log(`  ${mark(c.highestLevel)} highest security level available`);
  console.log(`  ${mark(c.swappable)} more than one post-quantum option, so one can be switched off`);
  console.log(`  accepts: ${r.accepted.map((g) => `${g} ${dim(`(${TLS_GROUPS[g] ? classify(TLS_GROUPS[g].families) : '?'})`)}`).join(', ') || 'nothing we offered'}`);
  console.log(`  this client's default handshake got: ${r.preferred ?? 'no forward-secret key exchange'}`);
  const cert = r.certificate;
  if (cert) {
    const size = cert.keyBits ? `-${cert.keyBits}` : cert.curve ? ` ${cert.curve}` : '';
    console.log(`  certificate: ${cert.keyType}${size} ${dim(`(${cert.family}; not part of the grade)`)}${cert.valid ? '' : red('  not trusted')}`);
  }
  console.log();
}

function printScan(r) {
  console.log(`${bold(r.root)}  ${r.files} files read\n`);
  console.log(bold(`Keys and certificates (${r.keys.length})`) + dim('  identified by parsing them'));
  for (const k of r.keys) {
    const kind = k.family === 'unknown' ? dim('unknown') : KIND[classify([k.family])];
    console.log(`  ${k.file}  ${k.what}  ${k.keyType}${k.bits ? `-${k.bits}` : ''}  ${kind}`);
  }
  if (!r.keys.length) console.log(dim('  none found'));
  console.log(`\n${bold(`Algorithm names in code and config (${r.code.length})`)}${dim('  text matches: review, not proof')}`);
  for (const c of r.code) {
    const kind = c.family === 'hybrid' ? KIND.hybrid : KIND[classify([c.family])];
    console.log(`  ${c.file}:${c.lines.join(',')}  ${c.family === 'hybrid' ? '' : c.family}${c.count > 5 ? ` (${c.count} lines)` : ''}  ${kind}`);
  }
  if (!r.code.length) console.log(dim('  none found'));
  const s = r.summary;
  console.log(`\n${bold('Summary')}`);
  console.log(`  keys: ${s.keys.classical} classical, ${s.keys['pq-single']} post-quantum, ${s.keys.hybrid} hybrid`);
  console.log(`  ${s.filesNamingClassical} file(s) name a classical algorithm: that is how many places a swap has to touch`);
}

function printDrill(r) {
  const row = (layer, label) => console.log(`  ${label.padEnd(26)} ${r.before[layer].join(' + ').padEnd(38)} ${bold('->')} ${r.after[layer].join(' + ')}`);
  console.log(`${bold(`Drill: the ${FAMILIES[r.family].label} family is declared broken`)}\n`);
  row('kex', 'key exchange (in transit)');
  row('wrap', 'key wrapping (at rest)');
  row('sign', 'token signatures');
  if (!r.changed) console.log(`\n  ${dim('Nothing in use belongs to this family, so no algorithm had to change.')}`);
  console.log(`\n  swapped in ${bold(`${r.ms.toFixed(0)} ms`)}, ${r.notes} stored notes re-encrypted`);
  console.log(`  login token size: ${r.tokenBytes.before} -> ${r.tokenBytes.after} bytes`);
  console.log(`  audit grade of the service: ${r.grade.before} -> ${r.grade.after}\n`);
  for (const [name, ok] of Object.entries(r.checks)) console.log(`  ${ok ? green('pass') : red('FAIL')}  ${name}`);
  if (r.warnings.length) console.log(`\n${bold('What the swap could not fix')}`);
  for (const w of r.warnings) console.log(`  ${yellow('!')} ${w}`);
  console.log(dim('\n  Re-encrypting protects new copies only. Copies an attacker took before the swap are'));
  console.log(dim('  protected by whichever algorithm in the old hybrid is still standing.'));
}

const args = process.argv.slice(2);
const json = args.includes('--json');
const [command, ...rest] = args.filter((a) => a !== '--json');
const out = (value, print) => (json ? console.log(JSON.stringify(value, null, 2)) : [value].flat().forEach(print));

try {
  if (command === 'audit' && rest.length) {
    out(await Promise.all(rest.map((t) => auditHost(t))), printAudit);
  } else if (command === 'scan' && rest.length === 1) {
    out(scanDir(rest[0]), printScan);
  } else if (command === 'drill' && rest.length === 1) {
    const report = await drill(rest[0]);
    out(report, printDrill);
    process.exitCode = report.passed ? 0 : 1;
  } else if (command === 'serve') {
    const svc = await start('.hedge', Number(rest[0] ?? 8443), (msg, report) => {
      console.log(msg);
      for (const w of report?.warnings ?? []) console.log(`  ! ${w}`);
    });
    console.log(`Reference service on https://localhost:${svc.port}  (demonstration only, self-signed certificate)`);
    console.log(`Suite: ${JSON.stringify(svc.suite())}`);
    console.log('Edit .hedge/policy.json, for example {"broken":["lattice"]}, and the service swaps itself over.');
  } else {
    console.log(USAGE);
    process.exitCode = command ? 1 : 0;
  }
} catch (err) {
  console.error(`hedge: ${err.message}`);
  process.exitCode = 1;
}
