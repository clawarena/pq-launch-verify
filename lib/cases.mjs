import { createHash } from 'node:crypto';
import { readFileSync } from 'node:fs';
import { OFFICIAL_MANIFEST as m } from '../dist/pq-verify.mjs';
export const load = name => JSON.parse(readFileSync(new URL('../' + name, import.meta.url), 'utf8'));
export const vector = load('testvectors/mainnet.json');
export const sha256 = x => createHash('sha256').update(Buffer.from(x.slice(2),'hex')).digest('hex');
const {registry, launcher, mlVerifier, slhVerifier} = m.contracts;
const {mlDsa65, slhDsaSha2_128s} = m.nativePrecompiles;
const join = (...xs) => '0x' + xs.map(x => x.slice(2)).join('');
const word = n => '0x' + BigInt(n).toString(16).padStart(64, '0');
export const ONE = word(1), ZERO = word(0);
export function flip(x, i = 0) {
  const b = Buffer.from(x.slice(2), 'hex');
  if (i < 0 || i >= b.length) throw Error('Invalid byte index');
  b[i] ^= 1;
  return '0x' + b.toString('hex');
}

// A tuple consisting only of ABI bytes fields. Offsets are relative to this tuple.
function tuple(...fields) {
  let offset = fields.length * 32;
  const tails = [];
  const heads = fields.map(field => {
    const n = (field.length - 2) / 2, padded = Math.ceil(n / 32) * 32;
    const head = word(offset);
    tails.push(word(n), field.padEnd(2 + 2 * padded, '0'));
    offset += 32 + padded;
    return head;
  });
  return join(...heads, ...tails);
}
export function inputs({digest:d, signatures:{pkM,pkS,sigM,sigS}} = vector) {
  const changed = flip(d,31), badM = flip(sigM), badS = flip(sigS);
  const ml = (s,h) => join(pkM, s, h);
  const slh = (s,h) => join('0x3187b2d4',tuple(pkS,'0x',h,s));
  // The first launch was issued with launch role 0, key version 0.
  const check = (sm,ss,h) => join('0x99aca62d',word(0),word(0),h,word(128),tuple(pkS,ss,pkM,sm));
  const evm = (name, to, data) => ({name, tx:{from:to === registry ? launcher.address : registry.address,
    to:to.address, data, gas:'0xb71b00'}});
  const native = (name,to,data) => ({name,tx:{to,data,gas:'0x7a120'}});
  return {
    evm: [
      evm('ml.original',mlVerifier,ml(sigM,d)),
      evm('ml.changedSignature',mlVerifier,ml(badM,d)),
      evm('ml.changedDigest',mlVerifier,ml(sigM,changed)),
      evm('slh.original',slhVerifier,slh(sigS,d)),
      evm('slh.changedSignature',slhVerifier,slh(badS,d)),
      evm('slh.changedDigest',slhVerifier,slh(sigS,changed)),
      evm('registry.original',registry,check(sigM,sigS,d)),
      evm('registry.changedML',registry,check(badM,sigS,d)),
      evm('registry.changedSLH',registry,check(sigM,badS,d)),
      evm('registry.changedDigest',registry,check(sigM,sigS,changed))
    ],
    native: [
      native('71.original',mlDsa65,join(pkM,d,sigM)),
      native('71.changedDigest',mlDsa65,join(pkM,changed,sigM)),
      native('72.original',slhDsaSha2_128s,join(pkS,d,sigS)),
      native('72.changedDigest',slhDsaSha2_128s,join(pkS,changed,sigS))
    ]
  };
}
export function decode(raw) {
  if (raw === ONE) return 'PASS';
  if (raw === ZERO) return 'REJECT';
  if (raw === '0x') return 'EMPTY';
  return 'UNEXPECTED';
}
