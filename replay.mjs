#!/usr/bin/env node
import { DEFAULT_RPC, verify, OFFICIAL_MANIFEST as manifest } from './dist/pq-verify.mjs';
import { endpoint } from './lib/public.mjs';
import { load, vector, inputs, sha256, decode } from './lib/cases.mjs';
import { isDeepStrictEqual } from 'node:util';

const snapshot = load('reports/first-launch.json');
const calls = inputs();
const args = process.argv.slice(2);
const archive = args.length === 0;
const bsc = process.env.BSC_RPC_URL || (archive ? 'https://bsc-rpc.publicnode.com' : DEFAULT_RPC);
const chapel = process.env.CHAPEL_RPC_URL || (archive ? 'https://bsc-testnet-rpc.publicnode.com' : 'https://bsc-testnet-dataseed.bnbchain.org');
let seq = 0;
async function rpc(url, method, params = []) {
  const id = ++seq;
  const response = await fetch(endpoint(url), {
    method:'POST', headers:{'content-type':'application/json'}, redirect:'error',
    body: JSON.stringify({jsonrpc:'2.0',id,method,params}), signal: AbortSignal.timeout(30000)
  });
  if (!response.ok) throw Error();
  const data = await response.json();
  if (data.id !== id || data.error || data.result == null) throw Error();
  return data.result;
}

async function trace() {
  const r = await verify(vector.token, {rpc:endpoint(bsc)});
  if (!r.launch || r.verdict !== 'VERIFIED' || r.digest !== vector.digest ||
      !isDeepStrictEqual(r.signatures,vector.signatures)) return 'UNCONFIRMED';
  const tx = r.launch.transaction;
  const receipt = await rpc(bsc,'eth_getTransactionReceipt',[tx]);
  if (receipt.blockHash !== snapshot.launchBlockHash || receipt.status !== '0x1') return 'MISMATCH';
  const traceRpc = process.env.BSC_TRACE_RPC_URL || bsc;
  if (Number(await rpc(traceRpc,'eth_chainId')) !== 56) return 'UNCONFIRMED';
  const frame = await rpc(traceRpc,'debug_traceTransaction',[tx,{tracer:'callTracer',tracerConfig:{onlyTopCall:false,withLog:true},timeout:'25s'}]);
  if (frame.error || frame.to?.toLowerCase() !== manifest.contracts.launcher.address || !frame.input?.startsWith('0xa6d66738')) return 'MISMATCH';
  const parent = frame.calls?.[1];
  const nodes = [parent?.calls?.[0],parent?.calls?.[1],parent,frame.calls?.[2]];
  const good = snapshot.traceReturnOrder.every((expected,idx) => {
    const f = nodes[idx];
    return f && !f.error && f.type === expected.call && f.to.toLowerCase() === expected.to &&
      sha256(f.input) === expected.inputSHA256 && f.output === expected.output &&
      (expected.gasUsed === undefined || Number(f.gasUsed) === expected.gasUsed);
  });
  return good ? 'MATCH' : 'MISMATCH';
}

async function compare(name, sample, live) {
  const url = sample.chainId === 56 ? bsc : chapel;
  const callList = name === 'bscEvm' ? calls.evm : calls.native;
  if (Number(await rpc(url,'eth_chainId')) !== sample.chainId) return 'WRONG_NETWORK';
  const tag = live ? 'latest' : '0x' + sample.block.toString(16);
  const block = await rpc(url,'eth_getBlockByNumber',[tag,false]);
  if (!/^0x[0-9a-f]{1,16}$/.test(block.number)) return 'UNCONFIRMED';
  if (!live && (block.number !== tag || block.hash !== sample.blockHash)) return 'BLOCK_MISMATCH';
  console.log(name, 'block', Number(block.number));
  let ok = true, empty = 0;
  for (const [j, {name:key,tx}] of callList.entries()) {
    const record = sample.results[j];
    if (key !== record.name || tx.to !== record.to || sha256(tx.data) !== record.inputSHA256) return 'INPUT_MISMATCH';
    const raw = await rpc(url,'eth_call',[tx,block.number]);
    const status = decode(raw);
    console.log('  ' + key.padEnd(25) + status);
    if (status === 'EMPTY') empty++;
    if (live ? status !== (key.endsWith('.original') ? 'PASS' : 'REJECT') : raw !== record.output) ok = false;
  }
  if ((await rpc(url,'eth_getBlockByNumber',[block.number,false])).hash !== block.hash) return 'BLOCK_MISMATCH';
  if (empty === callList.length && name === 'bscNative') {
    if (live) return 'NO_NATIVE_VERDICT';
    if (ok) return 'MATCH_EMPTY_SNAPSHOT';
  }
  return ok ? 'MATCH' : 'MISMATCH';
}

async function firstToken(live) {
  const first = snapshot.firstToken, to = manifest.contracts.launcher.address;
  const tag = live ? 'latest' : '0x'+first.observedBlock.toString(16);
  if (Number(await rpc(bsc,'eth_chainId')) !== 56) return 'WRONG_NETWORK';
  const block = await rpc(bsc,'eth_getBlockByNumber',[tag,false]);
  if (!live && block.hash !== first.observedBlockHash) return 'BLOCK_MISMATCH';
  const token = await rpc(bsc,'eth_call',[{to,data:'0x4f64b2be'+'0'.repeat(64)},block.number]);
  const count = await rpc(bsc,'eth_call',[{to,data:'0x9f181b5e'},block.number]);
  if (!/^0x[0-9a-f]{64}$/.test(count) || !/^0x[0-9a-f]{64}$/.test(token)) return 'UNCONFIRMED';
  if (first.index !== 0 || token !== '0x'+'0'.repeat(24)+vector.token.slice(2) || first.token !== vector.token ||
      BigInt(count) === 0n || (!live && BigInt(count) !== BigInt(first.countAtObservation))) return 'MISMATCH';
  return 'MATCH';
}

async function run() {
  if (args.length > 1 || args.some(a => !['--live','--trace'].includes(a))) {
    console.error('node replay.mjs [--live | --trace]'); return 4;
  }
  if (args[0] === '--trace') {
    const result = await trace();
    console.log('Issuance trace',result);
    return result === 'MATCH' ? 0 : result === 'UNCONFIRMED' ? 3 : 1;
  }
  const live = args[0] === '--live';
  let failed = false, incomplete = false;
  try {
    const result = await firstToken(live);
    console.log('Launcher.tokens(0)', result);
    if (result === 'UNCONFIRMED') incomplete = true;
    else if (result !== 'MATCH') failed = true;
  } catch { console.log('Launcher.tokens(0) RPC_UNAVAILABLE'); incomplete = true; }
  for (const [key,sample] of Object.entries(snapshot.samples)) {
    if (live && key === 'chapelRepeat') continue;
    try {
      const result = await compare(key,sample,live);
      console.log(key,result);
      if (result === 'NO_NATIVE_VERDICT') incomplete = true;
      else if (!['MATCH','MATCH_EMPTY_SNAPSHOT'].includes(result)) failed = true;
    } catch {
      console.log(key,'RPC_UNAVAILABLE'); incomplete = true;
    }
  }
  if (!live) console.log('Empty data never verifies a signature.');
  else console.log('Registry.check uses the current key version and mode. A rotation may change its result.');
  return failed ? 1 : incomplete ? 3 : 0;
}
try { process.exitCode = await run(); }
catch { console.error('UNCONFIRMED. Check RPC history and callTracer support.'); process.exitCode = 3; }
