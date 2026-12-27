/**
 * PQ Launch verification SDK. Works in Node and browsers, needs only a public BSC RPC.
 * No wallet, no private key, no project server.
 *
 * Trust model: the launcher and registry addresses and their runtime code hashes come from the protocol
 * manifest shipped with this SDK, never from the token being checked.
 */
import { ml_dsa65 } from '@noble/post-quantum/ml-dsa.js';
import { slh_dsa_sha2_128s } from '@noble/post-quantum/slh-dsa.js';
import {
  concatHex, createPublicClient, decodeAbiParameters, decodeEventLog, decodeFunctionData, encodeAbiParameters,
  getAddress, hexToBytes, http, isAddress, keccak256, parseAbi, toHex, type Address, type Hex,
} from 'viem';
import official from '../protocols/bsc-mainnet/v1.json';

export const SDK_VERSION = '1.0.0';
export const DEFAULT_RPC = 'https://bsc-dataseed.bnbchain.org';
export const OFFICIAL_MANIFEST = official as unknown as Manifest;

export interface Contract { address: Address; codeHash: Hex }
export interface Manifest {
  chainId: number; protocolId: string; protocolVersion: number; name: string;
  contracts: { launcher: Contract; registry: Contract; slhVerifier: Contract; mlVerifier: Contract };
  flap: { portal: Address };
  nativePrecompiles: { mlDsa65: Address; slhDsaSha2_128s: Address };
  launchKeys: { version: number; slhKeyHash: Hex; mlKeyHash: Hex }[];
}
export type Status = 'pass' | 'fail' | 'unknown';
export type NativeStatus = 'PASS' | 'INVALID' | 'NOT_ACTIVE' | 'RPC_ERROR';
export type Verdict = 'VERIFIED' | 'NOT_OFFICIAL' | 'FAILED' | 'UNVERIFIABLE';
export const CHECKS = [
  ['official_launcher', 'Official Launcher'],
  ['official_registry', 'Official Registry'],
  ['bytecode', 'Contract Bytecode Match'],
  ['protocol_version', 'Protocol Version'],
  ['signing_keys', 'Historical Signing Keys'],
  ['launch_transaction', 'Original Launch Transaction'],
  ['signed_parameters', 'Signed Parameters Match'],
  ['ml_dsa_65', 'ML-DSA-65 Signature'],
  ['slh_dsa_128s', 'SLH-DSA-SHA2-128s Signature'],
] as const;
export type CheckId = (typeof CHECKS)[number][0];
export interface Check { id: CheckId; label: string; status: Status; detail: string }
export interface Signatures { pkS: Hex; sigS: Hex; pkM: Hex; sigM: Hex }
export interface Report {
  sdkVersion: string; verdict: Verdict; manifest: 'official' | 'custom'; checkedAt: string; rpcChainId: number | null;
  protocol: { name: string; id: string; version: number }; token: string; checks: Check[];
  mode: 'EVM' | 'NATIVE' | null; registryMode: 'EVM' | 'NATIVE' | null; native: { mlDsa65: NativeStatus; slhDsaSha2_128s: NativeStatus } | null;
  onchainEvm: { mlDsa65: boolean; slhDsaSha2_128s: boolean } | null;
  launch: { transaction: Hex; block: string; creator: Address } | null;
  signed: { wallet?: Address | null; name: string; symbol: string; meta: string; quoteToken: Address; firstBuy: string; taxRate: number; deadline: string; keyVersion: number } | null;
  digest: Hex | null; keyVersion: number | null; signatures: Signatures | null; error: string | null;
}

const launcherAbi = parseAbi([
  'struct Request { address token; string name; string symbol; string meta; bytes32 salt; address quoteToken; uint96 firstBuy; uint16 taxRate; uint64 deadline; uint32 keyVersion; }',
  'struct Sigs { bytes pkS; bytes sigS; bytes pkM; bytes sigM; }',
  'struct Record { bytes32 digest; uint64 deadline; uint32 keyVersion; address quote; uint64 blockNumber; uint8 mode; uint16 taxRate; address creator; uint96 firstBuy; }',
  'function registry() view returns (address)',
  'function record(address token) view returns (Record)',
  'function launchToWallet(Request r, Sigs g, address wallet) payable returns (address)',
  'function launch(Request r, Sigs g) payable returns (address)',
  'event Launched(address indexed token, address indexed creator, bytes32 digest, uint32 keyVersion, uint8 mode)',
]);
const registryAbi = parseAbi([
  'struct KeySet { bytes32 slh; bytes32 ml; address pubkeys; uint64 activatedBlock; uint64 retiredBlock; }',
  'struct Sigs { bytes pkS; bytes sigS; bytes pkM; bytes sigM; }',
  'function keySet(uint8 role, uint32 version) view returns (KeySet)',
  'function slhEvm() view returns (address)',
  'function mlEvm() view returns (address)',
  'function mode() view returns (uint8)',
  'function verifyEvm(bytes32 digest, Sigs g) view returns (bool ml, bool slh)',
]);
const tokenAbi = parseAbi(['function name() view returns (string)', 'function symbol() view returns (string)', 'function metaURI() view returns (string)', 'function buyTaxRate() view returns (uint16)']);
const tokenCreated = ['uint256', 'address', 'uint256', 'address', 'string', 'string', 'string'].map((type) => ({ type }));
const T = (type: string) => ({ type });
const MODES = ['EVM', 'NATIVE'] as const;

/** The exact 32 bytes both algorithms sign (protocol PQFlap.Launcher.v1) */
export function launchDigest(m: {
  chainId: bigint; launcher: Address; slhKeyHash: Hex; mlKeyHash: Hex; creator: Address; token: Address;
  name: string; symbol: string; meta: string; quoteToken: Address; firstBuy: bigint; taxRate: number; deadline: bigint; keyVersion: number;
}): Hex {
  const text = keccak256(encodeAbiParameters([T('bytes32'), T('bytes32'), T('bytes32')], [keccak256(toHex(m.name)), keccak256(toHex(m.symbol)), keccak256(toHex(m.meta))]));
  const terms = keccak256(encodeAbiParameters([T('address'), T('uint96'), T('uint16'), T('uint64'), T('uint32')], [m.quoteToken, m.firstBuy, m.taxRate, m.deadline, m.keyVersion]));
  return keccak256(encodeAbiParameters(
    [T('bytes32'), T('uint256'), T('address'), T('bytes32'), T('bytes32'), T('address'), T('address'), T('bytes32'), T('bytes32')],
    [keccak256(toHex('PQFlap.Launcher.v1')), m.chainId, m.launcher, m.slhKeyHash, m.mlKeyHash, m.creator, m.token, text, terms],
  ));
}

export function walletDigest(base: Hex, wallet: Address): Hex {
  return keccak256(encodeAbiParameters([T('bytes32'),T('bytes32'),T('address')], [keccak256(toHex('PQFlap.Launcher.wallet.v1')),base,wallet]));
}

/** Pure signature checks against the raw 32-byte digest (FIPS 204 / 205, empty context) */
export function verifySignatures(digest: Hex, g: Signatures): { mlDsa65: boolean; slhDsaSha2_128s: boolean } {
  const attempt = (f: () => boolean) => { try { return f(); } catch { return false; } };
  const message = hexToBytes(digest);
  return {
    mlDsa65: attempt(() => ml_dsa65.verify(hexToBytes(g.sigM), message, hexToBytes(g.pkM))),
    slhDsaSha2_128s: attempt(() => slh_dsa_sha2_128s.verify(hexToBytes(g.sigS), message, hexToBytes(g.pkS))),
  };
}

/**
 * BEP-736 call: publicKey || message || signature. Exactly 32 bytes with value 1 is the only success.
 * An empty answer means the precompile is not active, never that the signature is fine.
 */
export async function nativeVerify(rpc: string, precompile: Address, publicKey: Hex, digest: Hex, signature: Hex): Promise<NativeStatus> {
  try {
    const res = await fetch(rpc, { method: 'POST', headers: { 'content-type': 'application/json' }, body: JSON.stringify({ jsonrpc: '2.0', id: 1, method: 'eth_call', params: [{ to: precompile, data: concatHex([publicKey, digest, signature]), gas: '0x4c4b40' }, 'latest'] }) });
    const out: unknown = (await res.json()).result;
    if (typeof out !== 'string') return 'RPC_ERROR';
    if (out === '0x') return 'NOT_ACTIVE';
    return out === `0x${'0'.repeat(63)}1` ? 'PASS' : 'INVALID';
  } catch {
    return 'RPC_ERROR';
  }
}

export interface Options { rpc?: string; manifest?: Manifest }

export async function verify(token: string, options: Options = {}): Promise<Report> {
  const manifest = options.manifest ?? OFFICIAL_MANIFEST;
  const rpc = options.rpc ?? DEFAULT_RPC;
  const checks: Check[] = CHECKS.map(([id, label]) => ({ id, label, status: 'unknown', detail: 'not checked' }));
  const set = (id: CheckId, ok: boolean, detail: string) => Object.assign(checks.find((c) => c.id === id)!, { status: ok ? 'pass' : 'fail', detail });
  const report: Report = {
    sdkVersion: SDK_VERSION, verdict: 'UNVERIFIABLE', manifest: options.manifest ? 'custom' : 'official', checkedAt: new Date().toISOString(), rpcChainId: null,
    protocol: { name: manifest.name, id: manifest.protocolId, version: manifest.protocolVersion }, token, checks,
    mode: null, registryMode: null, native: null, onchainEvm: null, launch: null, signed: null, digest: null, keyVersion: null, signatures: null, error: null,
  };
  const finish = (verdict?: Verdict) => {
    report.verdict = verdict ?? (checks.some((c) => c.status === 'fail') ? 'FAILED' : checks.every((c) => c.status === 'pass') ? 'VERIFIED' : 'UNVERIFIABLE');
    return report;
  };
  if (!isAddress(token, { strict: false })) { report.error = 'not an address'; return finish(); }
  const ca = getAddress(token);
  report.token = ca;

  try {
    const client = createPublicClient({ transport: http(rpc, { timeout: 30_000, retryCount: 2 }) });
    const read = (address: Address, abi: any, functionName: string, args: unknown[] = []) => client.readContract({ address, abi, functionName, args } as never) as Promise<any>;
    report.rpcChainId = await client.getChainId();
    if (report.rpcChainId !== manifest.chainId) { report.error = `wrong chain ${report.rpcChainId}, expected ${manifest.chainId}`; return finish(); }

    const { launcher, registry, slhVerifier, mlVerifier } = manifest.contracts;
    const codes = await Promise.all([launcher, registry, slhVerifier, mlVerifier].map((c) => client.getCode({ address: c.address })));
    const bad = [launcher, registry, slhVerifier, mlVerifier].filter((c, i) => !codes[i] || keccak256(codes[i]!) !== c.codeHash);
    set('bytecode', bad.length === 0, bad.length ? `code hash differs at ${bad.map((c) => c.address).join(', ')}` : 'launcher, registry and both verifiers match the manifest');

    const record = await read(launcher.address, launcherAbi, 'record', [ca]);
    if (record.blockNumber === 0n) {
      set('official_launcher', false, 'the official launcher has no record of this token');
      return finish('NOT_OFFICIAL');
    }
    set('official_launcher', true, launcher.address);
    report.keyVersion = Number(record.keyVersion);
    report.digest = record.digest;
    report.mode = MODES[Number(record.mode)] ?? null;

    const [onRegistry, slhAddress, mlAddress, registryMode, keys] = await Promise.all([
      read(launcher.address, launcherAbi, 'registry'), read(registry.address, registryAbi, 'slhEvm'), read(registry.address, registryAbi, 'mlEvm'),
      read(registry.address, registryAbi, 'mode'), read(registry.address, registryAbi, 'keySet', [0, record.keyVersion]),
    ]);
    const same = (a: string, b: string) => a.toLowerCase() === b.toLowerCase();
    set('official_registry', same(onRegistry, registry.address) && same(slhAddress, slhVerifier.address) && same(mlAddress, mlVerifier.address), registry.address);
    report.registryMode = MODES[Number(registryMode)] ?? null;

    const listed = manifest.launchKeys.find((k) => k.version === Number(record.keyVersion));
    const activeThen = keys.activatedBlock <= record.blockNumber && (keys.retiredBlock === 0n || keys.retiredBlock >= record.blockNumber);
    const matchesListed = !listed || (listed.slhKeyHash === keys.slh && listed.mlKeyHash === keys.ml);
    set('signing_keys', activeThen && matchesListed, `key version ${record.keyVersion}, ${activeThen ? 'active at launch' : 'NOT active at launch'}${listed ? '' : ' (rotated after this SDK release; taken from the official registry history)'}`);

    // the launch transaction: top-level call to the launcher in the recorded block
    const block = await client.getBlock({ blockNumber: record.blockNumber, includeTransactions: true });
    let found: { wallet: Address | null; tx: any; request: any; sigs: Signatures; receipt: any } | null = null;
    for (const tx of block.transactions as any[]) {
      if (!tx.to || !same(tx.to, launcher.address)) continue;
      let call: any;
      try { call = decodeFunctionData({ abi: launcherAbi, data: tx.input }); } catch { continue; }
      if (!['launch', 'launchToWallet'].includes(call.functionName) || !same(call.args[0].token, ca)) continue;
      const receipt = await client.getTransactionReceipt({ hash: tx.hash });
      if (receipt.status === 'success') { found = { wallet: call.args[2] ?? null, tx, request: call.args[0], sigs: call.args[1], receipt }; break; }
    }
    if (!found) { report.error = 'the RPC did not return the launch transaction; use a node that keeps block history'; return finish(); }
    const { wallet, tx, request, sigs, receipt } = found;
    report.launch = { transaction: tx.hash, block: String(record.blockNumber), creator: record.creator };
    report.signatures = { pkS: sigs.pkS, sigS: sigs.sigS, pkM: sigs.pkM, sigM: sigs.sigM };

    let event: any = null, flapCreated = false;
    for (const log of receipt.logs) {
      if (same(log.address, launcher.address)) {
        try { const e = decodeEventLog({ abi: launcherAbi, data: log.data, topics: log.topics }); if (e.eventName === 'Launched' && same((e.args as any).token, ca)) event = e.args; } catch { /* other event */ }
      } else if (same(log.address, manifest.flap.portal)) {
        try {
          const [, creator, , created, name, symbol, meta] = decodeAbiParameters(tokenCreated, log.data) as any;
          if (same(created, ca) && same(creator, launcher.address) && name === request.name && symbol === request.symbol && meta === request.meta) flapCreated = true;
        } catch { /* other event */ }
      }
    }
    set('launch_transaction', !!event && flapCreated && event.digest === record.digest && same(event.creator, record.creator) && Number(event.keyVersion) === Number(record.keyVersion) && same(tx.from, record.creator),
      `${tx.hash}: Launched event ${event ? 'found' : 'missing'}, Flap TokenCreated ${flapCreated ? 'found' : 'missing'}`);

    const [name, symbol, meta, taxRate] = await Promise.all(['name', 'symbol', 'metaURI', 'buyTaxRate'].map((f) => read(ca, tokenAbi, f)));
    report.signed = { wallet, name, symbol, meta, quoteToken: record.quote, firstBuy: String(record.firstBuy), taxRate: Number(record.taxRate), deadline: String(record.deadline), keyVersion: Number(record.keyVersion) };
    const baseDigest = launchDigest({
      chainId: BigInt(manifest.chainId), launcher: launcher.address, slhKeyHash: keys.slh, mlKeyHash: keys.ml, creator: record.creator, token: ca,
      name, symbol, meta, quoteToken: record.quote, firstBuy: record.firstBuy, taxRate: Number(record.taxRate), deadline: record.deadline, keyVersion: Number(record.keyVersion),
    });
    const digest = wallet ? walletDigest(baseDigest, wallet) : baseDigest;
    const differs = [
      [request.name, name, 'name'], [request.symbol, symbol, 'symbol'], [request.meta, meta, 'image'], [Number(taxRate), Number(record.taxRate), 'tax rate'],
      [Number(request.taxRate), Number(record.taxRate), 'signed tax rate'], [request.firstBuy, record.firstBuy, 'first buy'], [request.deadline, record.deadline, 'deadline'],
      [String(request.quoteToken).toLowerCase(), String(record.quote).toLowerCase(), 'quote token'], [Number(request.keyVersion), Number(record.keyVersion), 'key version'],
    ].filter(([a, b]) => a !== b).map(([, , label]) => label);
    if (block.timestamp > record.deadline) differs.push('mined after the deadline');
    if (digest !== record.digest) differs.push('digest');
    set('signed_parameters', differs.length === 0, differs.length ? `mismatch: ${differs.join(', ')}` : 'token, creator, name, symbol, image, quote, first buy, tax and deadline reproduce the digest');
    set('protocol_version', digest === record.digest, `${manifest.protocolId} v${manifest.protocolVersion}`);

    const keyed = keccak256(sigs.pkS) === keys.slh && keccak256(sigs.pkM) === keys.ml;
    const result = verifySignatures(record.digest, sigs);
    set('ml_dsa_65', keyed && result.mlDsa65, !keyed ? 'public key is not the registered one' : result.mlDsa65 ? 'verified locally against the registered key' : 'signature rejected');
    set('slh_dsa_128s', keyed && result.slhDsaSha2_128s, !keyed ? 'public key is not the registered one' : result.slhDsaSha2_128s ? 'verified locally against the registered key' : 'signature rejected');

    const [ml, slh] = await Promise.all([
      nativeVerify(rpc, manifest.nativePrecompiles.mlDsa65, sigs.pkM, record.digest, sigs.sigM),
      nativeVerify(rpc, manifest.nativePrecompiles.slhDsaSha2_128s, sigs.pkS, record.digest, sigs.sigS),
    ]);
    report.native = { mlDsa65: ml, slhDsaSha2_128s: slh };
    // an active precompile that rejects the signature is a failure, not a footnote
    if (ml === 'INVALID') set('ml_dsa_65', false, 'rejected by the native precompile');
    if (slh === 'INVALID') set('slh_dsa_128s', false, 'rejected by the native precompile');
    try {
      const [a, b] = (await client.readContract({ address: registry.address, abi: registryAbi, functionName: 'verifyEvm', args: [record.digest, sigs], gas: 12_000_000n } as never)) as [boolean, boolean];
      report.onchainEvm = { mlDsa65: a, slhDsaSha2_128s: b };
    } catch { /* some nodes refuse heavy eth_call; the local checks above do not depend on it */ }
    return finish();
  } catch (e) {
    report.error = `could not verify: ${(e as { shortMessage?: string }).shortMessage ?? (e as Error).message.split('\n')[0]}`;
    return finish();
  }
}
