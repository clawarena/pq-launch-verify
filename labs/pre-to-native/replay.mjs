// First issuance only. Read-only calls. No admin keys or transaction submission.
import { isDeepStrictEqual as same } from 'node:util';
import { DEFAULT_RPC, OFFICIAL_MANIFEST as manifest, verify, verifySignatures } from '../../dist/pq-verify.mjs';
import { load, vector, inputs, sha256, flip, ONE, ZERO } from '../../lib/cases.mjs';
import { endpoint } from '../../lib/public.mjs';

const args = new Set(process.argv.slice(2));
const pinned = args.has('--pinned'), offline = args.has('--offline');
const issuer = load('reports/first-launch.json');
const saved = () => load('labs/pre-to-native/evidence.json');
const { token, digest, signatures } = vector;
const { pkM, sigM, pkS, sigS } = signatures;
const registry = manifest.contracts.registry.address;
const { evm, native } = inputs(vector);
const lengths = x => (x.length - 2) / 2;
const join = (...xs) => '0x' + xs.map(x => x.slice(2)).join('');
const requireThat = (cond, reason) => { if (!cond) throw Error(reason); };
const hash = x => /^0x[0-9a-f]{64}$/.test(x);
const approved = [ONE, ZERO, ZERO, ZERO, ZERO, ZERO];
const names = ['original', 'changedDigest', 'changedSignature', 'short', 'long', 'empty'];

function sample(id, key, sig) {
  // The same five negative cases as PQRegistry._requireNativeRejects.
  const data = [
    join(key, digest, sig), join(key, flip(digest,31), sig), join(key, digest, flip(sig)),
    join(key, digest, sig.slice(0,-2)), join(key, digest, sig, '0x00'), '0x'
  ];
  const { tx } = native.find(x => x.name === id+'.original');
  requireThat(tx.data === data[0] && tx.to === '0x'+id.padStart(40,'0'), 'Packing mismatch');
  for (const snap of ['chapelNative','chapelRepeat','bscNative']) {
    const prior = issuer.samples[snap].results.find(x => x.name === id+'.original');
    requireThat(prior.to === tx.to && prior.inputSHA256 === sha256(data[0]), 'Original native fingerprint mismatch');
  }
  return {id, to:tx.to, data};
}
const samples = [sample('71',pkM,sigM), sample('72',pkS,sigS)];
const calls = ['slh.original','ml.original'].map((name,i)=>{
  const {tx} = evm.find(x=>x.name===name);
  const frame = issuer.traceReturnOrder[i];
  requireThat(frame.to === tx.to && sha256(tx.data) === frame.inputSHA256 && frame.output === ONE,
    'Launch trace mismatch');
  return tx;
});

function checkVector() {
  const v = verifySignatures(digest,signatures);
  requireThat(v.mlDsa65 && v.slhDsaSha2_128s && issuer.issuance.token === token &&
    issuer.issuance.digest === digest && issuer.issuance.launchMode === 'EVM' &&
    same(samples.map(s=>lengths(s.data[0])),[5293,7920]), 'First launch vector mismatch');
}
function classify(outputs) {
  const rows = samples.map(s=>names.map(n=>outputs[s.id][n]));
  if (rows.every(row=>row.every(x=>x==='0x'))) return 'NO_NATIVE_VERDICT';
  return rows.every(row=>same(row,approved)) ? 'BOTH_PASS_AND_CONTROLS_REJECT' : 'MISMATCH';
}
function base() {
  return {token, issuanceBlock:Number(issuer.issuance.launchBlock), launchMode:'EVM', digest,
    launchKeyVersion:issuer.issuance.keyVersion,
    inputs:samples.map(s=>({to:s.to, bytes:lengths(s.data[0]), sha256:sha256(s.data[0])}))};
}
function validate(r) {
  const {bsc, chapel, ...summary} = r;
  requireThat(same(summary,base()), 'Issuance evidence mismatch');
  for (const [chain,id] of [[bsc,56],[chapel,97]]) {
    requireThat(chain.chainId===id && Number.isSafeInteger(chain.block) && chain.block>0 &&
      hash(chain.blockHash) && chain.status===classify(chain.outputs) && chain.status!=='MISMATCH',
      'Unexpected result or incomplete controls');
  }
  requireThat(chapel.status==='BOTH_PASS_AND_CONTROLS_REJECT','Chapel returned no verdict');
  requireThat(bsc.evm.slh===ONE && bsc.evm.ml===ONE,'EVM replay mismatch');
  const n = bsc.nativeActivatedBlock;
  requireThat((bsc.registryMode==='EVM' && n===0) ||
    (bsc.registryMode==='NATIVE' && Number.isSafeInteger(n) && n>0 && n<=bsc.block &&
    bsc.status==='BOTH_PASS_AND_CONTROLS_REJECT'), 'Registry state inconsistent');
}

let seq=0, stage='options';
function rpcClient(url) {
  return async (method, params=[]) => {
    const id=++seq;
    const res=await fetch(endpoint(url),{method:'POST',headers:{'content-type':'application/json'},
      body:JSON.stringify({jsonrpc:'2.0',id,method,params}),redirect:'error',signal:AbortSignal.timeout(25000)});
    requireThat(res.ok,'RPC response');
    const x=await res.json();
    requireThat(x.id===id && !x.error && x.result!=null,'RPC result');
    return x.result;
  };
}
async function probe(chainId,url,record) {
  const rpc=rpcClient(url);
  stage='chain '+chainId+' block selection';
  requireThat(Number(await rpc('eth_chainId'))===chainId,'Wrong chain');
  const block=pinned ? record.block : Number(await rpc('eth_blockNumber'))-8;
  const tag='0x'+block.toString(16);
  const header=async()=>rpc('eth_getBlockByNumber',[tag,false]);
  const start=await header();
  requireThat(start.number===tag && hash(start.hash) && (!pinned || start.hash===record.blockHash),'Block mismatch');
  const call=tx=>rpc('eth_call',[tx,tag]);
  const out={chainId,block,blockHash:start.hash};
  if(chainId===56) {
    stage='Registry mode and EVM replay';
    const mode=await call({to:registry,data:'0x295a5212'}); // mode()
    const activated=await call({to:registry,data:'0xc18b2315'}); // nativeActivatedBlock()
    requireThat([ZERO,ONE].includes(mode) && hash(activated),'Registry unavailable');
    out.registryMode=mode===ONE?'NATIVE':'EVM';
    out.nativeActivatedBlock=Number(activated);
    out.evm={slh:await call(calls[0]),ml:await call(calls[1])};
  }
  out.outputs={};
  for(const {id,to,data} of samples){
    const results=out.outputs[id]={};
    for(const [i,key] of names.entries()){
      stage='chain '+chainId+' / 0x'+id+' / '+key;
      results[key]=await call({to,data:data[i],gas:'0x7a120'});
    }
  }
  stage='chain '+chainId+' snapshot';
  requireThat((await header()).hash===start.hash,'Block changed');
  out.status=classify(out.outputs);
  return out;
}

async function run() {
  requireThat(!(pinned && offline) && [...args].every(x=>['--offline','--pinned','--json'].includes(x)), 'Options');
  stage='public test vector';
  checkVector();
  if(offline) {const r=saved();validate(r);return r;}
  const source=endpoint(process.env.BSC_RPC_URL || DEFAULT_RPC);
  stage='BSC issuance provenance from CA';
  const live=await verify(token,{rpc:source});
  requireThat(live.verdict==='VERIFIED' && live.mode==='EVM' && live.rpcChainId===56 &&
    live.keyVersion===issuer.issuance.keyVersion && live.launch?.block===issuer.issuance.launchBlock &&
    live.digest===digest && same(live.signatures,signatures),'Issuance mismatch');
  const fixture=pinned ? saved() : undefined;
  const bsc=await probe(56,process.env.BSC_RPC_URL || (pinned?'https://bsc-rpc.publicnode.com':DEFAULT_RPC),fixture?.bsc);
  const chapel=await probe(97,process.env.CHAPEL_RPC_URL ||
    (pinned?'https://bsc-testnet-rpc.publicnode.com':'https://bsc-testnet-dataseed.bnbchain.org'),fixture?.chapel);
  const r={...base(),bsc,chapel};
  stage='EVM, native and control results';
  validate(r);
  if(pinned)requireThat(same(r,fixture),'Snapshot mismatch');
  return r;
}
try {
  const r=await run();
  if(args.has('--json'))console.log(JSON.stringify(r,null,2));
  else {
    console.log(offline?'OFFLINE / stored observations only':pinned?'PINNED / historical calls matched':'LIVE / read-only');
    console.log('Issued at BSC',r.issuanceBlock,'via',r.launchMode);
    console.log('BSC block',r.bsc.block,'/ Registry',r.bsc.registryMode,'/ activated at',r.bsc.nativeActivatedBlock||'none');
    console.log('BSC EVM replay    BOTH_PASS');
    console.log('BSC native       ',r.bsc.status);
    console.log('Chapel native    ',r.chapel.status,'at block',r.chapel.block);
    for (const x of r.inputs) console.log('0x'+x.to.slice(-2),x.bytes,'bytes / SHA-256',x.sha256);
  }
  // In live mode, distinguish a mainnet without a native verdict from a successful native replay.
  if(!pinned && !offline && r.bsc.status==='NO_NATIVE_VERDICT')process.exitCode=3;
} catch {
  console.error('Unconfirmed during '+stage+'. No positive verdict. Check flags, inputs, RPC and history.');
  process.exitCode=1;
}
