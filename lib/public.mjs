import { CHECKS, SDK_VERSION, OFFICIAL_MANIFEST as protocol } from '../dist/pq-verify.mjs';

const select = (x, values) => values.includes(x) ? x : null;
const mode = x => select(x, ['EVM', 'NATIVE']);
const native = x => select(x, ['PASS', 'INVALID', 'NOT_ACTIVE', 'RPC_ERROR']);
const evm = x => select(x, [true, false]);
const pair = (x, fn) => x ? { mlDsa65: fn(x.mlDsa65), slhDsaSha2_128s: fn(x.slhDsaSha2_128s) } : null;
export const validAddress = x => typeof x === 'string' && /^0x[0-9a-fA-F]{40}$/.test(x);

// Deliberately build a new object. Do not copy free text, raw errors or future SDK fields.
export function publicReport(r, ca) {
  if (!validAddress(ca) || r.token?.toLowerCase() !== ca.toLowerCase() || r.manifest !== 'official')
    throw Error('Unexpected report');
  return {
    sdkVersion: SDK_VERSION, protocol: protocol.protocolId,
    token: ca.toLowerCase(), chainId: select(r.rpcChainId, [56]),
    verdict: select(r.verdict, ['VERIFIED', 'FAILED', 'UNVERIFIABLE', 'NOT_OFFICIAL']) ?? 'UNVERIFIABLE',
    launchBlock: typeof r.launch?.block === 'string' && /^[1-9]\d{0,18}$/.test(r.launch.block) ? r.launch.block : null,
    launchMode: mode(r.mode), registryModeNow: mode(r.registryMode),
    keyVersion: Number.isInteger(r.keyVersion) && r.keyVersion >= 0 && r.keyVersion <= 0xffffffff ? r.keyVersion : null,
    digest: typeof r.digest === 'string' && /^0x[0-9a-fA-F]{64}$/.test(r.digest) ? r.digest : null,
    checks: Object.fromEntries(CHECKS.map(([id]) => [id,
      select(r.checks.find(x => x.id === id)?.status, ['pass','fail','unknown']) ?? 'unknown'])),
    evmReplay: pair(r.onchainEvm, evm),
    mainnetNative: pair(r.native, native)
  };
}

export function endpoint(value) {
  const u = new URL(value);
  if (u.protocol !== 'https:' && !(u.protocol === 'http:' && ['localhost','127.0.0.1','[::1]'].includes(u.hostname)))
    throw Error('HTTPS or loopback required');
  return u.href;
}

export function textReport(r) {
  const line = (label, v) => label.padEnd(22) + (v ?? 'unknown');
  const describe = p => p ? 'ML=' + (p.mlDsa65 ?? '?') + '  SLH=' + (p.slhDsaSha2_128s ?? '?') : 'unavailable';
  return [
    r.verdict + '  ' + r.token, line('Protocol', r.protocol), line('BSC block', r.launchBlock),
    line('Launch mode', r.launchMode), line('Key version', r.keyVersion), line('Digest', r.digest),
    ...Object.entries(r.checks).map(([k,v]) => line(k,v)),
    line('EVM replay', describe(r.evmReplay)), line('Mainnet native', describe(r.mainnetNative)),
    'VERIFIED covers issuance. Only PASS confirms a native check.'
  ].join('\n');
}
