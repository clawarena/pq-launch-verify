// Chapel only. Create a temporary copy of the public Registry inside eth_simulateV1.
// No wallet, keys from disk, real deployment or method for sending transactions.
import { readFileSync } from 'node:fs';
import assert from 'node:assert/strict';
import solc from 'solc';
import { encodeAbiParameters, parseAbiParameters, decodeEventLog, decodeFunctionResult, encodeDeployData,
  encodeFunctionData, getContractAddress, keccak256, toHex, hexToBytes, concatHex } from 'viem';
import { slh_dsa_sha2_128s as slh } from '@noble/post-quantum/slh-dsa.js';
import { ml_dsa65 as ml } from '@noble/post-quantum/ml-dsa.js';
import { vector, load, flip } from '../../lib/cases.mjs';
import { endpoint } from '../../lib/public.mjs';

const manifest = load('protocols/bsc-mainnet/v1.json');
const {signatures:g,digest} = vector;
const file = name => readFileSync(new URL('../../contracts/'+name,import.meta.url),'utf8');
const abi=JSON.parse(file('abi/PQRegistry.json'));
const name='contracts/PQRegistry.sol';
let stage='arguments', seq=0;
const args=process.argv.slice(2);
const pinned=args.includes('--pinned');
const url=endpoint(process.env.CHAPEL_RPC_URL || 'https://bsc-testnet-dataseed.bnbchain.org');
async function rpc(method,params=[]) {
  assert.ok(['eth_chainId','eth_getBlockByNumber','eth_simulateV1'].includes(method));
  const id=++seq;
  const r=await fetch(url,{method:'POST',headers:{'content-type':'application/json'},redirect:'error',
    body:JSON.stringify({jsonrpc:'2.0',id,method,params}),signal:AbortSignal.timeout(60000)});
  assert.ok(r.ok);
  const response=await r.json();
  assert.ok(response.id===id && !response.error && response.result!=null);
  return response.result;
}

function compile() {
  assert.equal(solc.version().split('.Emscripten')[0],manifest.source.solc);
  const src=JSON.parse(file('standard-input/PQRegistry.json'));
  for (const [path,value] of Object.entries(src.sources))
    assert.equal(value.content,file(path.replace('contracts/','src/')));
  const c=JSON.parse(solc.compile(JSON.stringify(src))).contracts[name].PQRegistry;
  assert.deepEqual(c.abi,abi);
  assert.deepEqual(JSON.parse(c.metadata),JSON.parse(file('metadata/PQRegistry.json')));
  return '0x'+c.evm.bytecode.object;
}
function runtime(dir, entry) {
  const code='0x'+file('verifiers/'+dir+'/runtime.hex').trim().replace(/^0x/,'');
  assert.equal(keccak256(code),entry.codeHash);
  return {code};
}
async function simulate() {
  assert.ok(args.length===0 || (args.length===1 && pinned));
  stage='Chapel network';
  assert.equal(await rpc('eth_chainId'),'0x61');
  const prior=pinned?load('labs/pre-to-native/rehearsal.json'):undefined;
  const head=await rpc('eth_getBlockByNumber',[pinned?toHex(prior.parentBlock):'latest',false]);
  if(pinned)assert.equal(head.hash,prior.parentHash);
  stage='published compiler input and verifier hashes';
  const bytecode=compile();
  const {mlVerifier:M,slhVerifier:S}=manifest.contracts;
  const from='0x1111111111111111111111111111111111111111';
  const relay='0x3333333333333333333333333333333333333333';
  const to=getContractAddress({from,nonce:0n});
  const stateOverrides={
    [S.address]:runtime('glaux',S), [M.address]:runtime('ml-dsa-fv',M),
    [from]:{balance:'0x56bc75e2d63100000',nonce:'0x0',code:'0x'},
    [relay]:{balance:'0x56bc75e2d63100000',nonce:'0x0',code:'0x'}
  };
  assert.equal(keccak256(g.pkS),manifest.launchKeys[0].slhKeyHash);
  assert.equal(keccak256(g.pkM),manifest.launchKeys[0].mlKeyHash);
  stage='temporary test authorization';
  // Domain = testnet, simulated address, ADMIN v0, nonce 0. Never use project keys.
  const d=keccak256(encodeAbiParameters(parseAbiParameters('bytes32,uint256,address,uint32,uint256'),
    [keccak256(toHex('PQPad.ActivateNative.v1')),97n,to,0,0n]));
  function temporary(scheme) {
    const k=scheme.keygen();
    try { return [toHex(k.publicKey),toHex(scheme.sign(hexToBytes(d),k.secretKey))]; }
    finally {k.secretKey.fill(0);}
  }
  const [pkS,sigS]=temporary(slh), [pkM,sigM]=temporary(ml);
  const admin={pkS,sigS,pkM,sigM};
  // No buyback calls are made, but the published constructor requires a third key set.
  const disposable=scheme=>{const k=scheme.keygen();k.secretKey.fill(0);return toHex(k.publicKey);};
  const init=encodeDeployData({abi,bytecode,args:[S.address,M.address,concatHex([g.pkS,g.pkM]),
    concatHex([pkS,pkM]),concatHex([disposable(slh),disposable(ml)])]});
  const gas='0xffffff';
  const calls=[{from,gas,data:init}], names=['constructor'];
  function add(fn,...params) {
    names.push(fn);
    calls.push({from:relay,to,data:encodeFunctionData({abi,functionName:fn,args:params}),gas});
  }
  add('activationDigest');
  add('mode');
  add('check',0,0,digest,g);
  add('verifyNative',digest,g);
  add('activateNative',admin);
  add('mode');
  add('nativeActivatedBlock');
  add('check',0,0,digest,g);
  add('verifyNative',digest,g);
  add('check',0,0,flip(digest,31),g);
  add('activateNative',admin);
  stage='eth_simulateV1 on Chapel';
  const [block]=await rpc('eth_simulateV1',[{blockStateCalls:[{stateOverrides,calls}]},head.number]);
  assert.equal(block.calls.length,names.length);
  const result=block.calls;
  const read=i=>{
    stage='call '+i+' / '+names[i];
    assert.equal(result[i].status,'0x1');
    return decodeFunctionResult({abi,functionName:names[i],data:result[i].returnData});
  };
  assert.equal(result[0].status,'0x1');
  assert.equal(read(1),d);
  assert.equal(read(2),0);
  assert.equal(read(3),true);
  assert.deepEqual(read(4),[true,true]);
  stage='activation event';
  assert.equal(result[5].status,'0x1');
  const log=result[5].logs.find(x=>x.address.toLowerCase()===to.toLowerCase());
  const event=decodeEventLog({abi,topics:log.topics,data:log.data});
  assert.equal(event.eventName,'NativeVerificationActivated');
  assert.equal(event.args.activationDigest,d);
  assert.equal(event.args.mode,1);
  assert.equal(read(6),1);
  assert.equal(read(7),BigInt(block.number));
  assert.equal(event.args.blockNumber,BigInt(block.number));
  assert.equal(read(8),true);
  assert.deepEqual(read(9),[true,true]);
  assert.equal(read(10),false);
  stage='second activation';
  const reason=result[11].error?.data || result[11].returnData;
  assert.equal(result[11].status,'0x0');
  assert.ok(reason.startsWith('0x08c379a0') && reason.includes(toHex('already native').slice(2)));
  stage='snapshot';
  assert.equal((await rpc('eth_getBlockByNumber',[head.number,false])).hash,head.hash);
  // Observations only. Random ADMIN keys and simulation payloads stay out of the report.
  const summary={chainId:97,parentBlock:Number(head.number),parentHash:head.hash,
    method:'eth_simulateV1',scope:'Temporary PQRegistry only. No Flap deployment. No broadcast.',
    originalIssuanceDigest:digest,creationBytecodeKeccak256:keccak256(bytecode),
    precompilesOverridden:false,before:{mode:'EVM',launchCheck:read(3),nativeReplay:read(4)},
    activation:{event:event.eventName,mode:'NATIVE',recordedSimulatedBlock:Number(read(7))},
    after:{mode:'NATIVE',launchCheck:read(8),nativeReplay:read(9),changedDigest:read(10),secondActivation:'already native'}};
  if(pinned)assert.deepEqual(summary,prior);
  console.log(JSON.stringify(summary,null,2));
}
try {await simulate();}
catch {console.error('Unconfirmed during '+stage+'. Check test dependencies, Chapel history and simulation support.');process.exitCode=1;}
