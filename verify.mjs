#!/usr/bin/env node
import { parseArgs } from 'node:util';
import { writeFileSync } from 'node:fs';
import { verify, DEFAULT_RPC } from './dist/pq-verify.mjs';
import { validAddress, publicReport, textReport, endpoint } from './lib/public.mjs';

const usage = 'node verify.mjs <BSC token address> [--json] [--out new-file.json]';
async function main() {
  const {values, positionals} = parseArgs({allowPositionals:true, options:{
    json:{type:'boolean'}, out:{type:'string'}, help:{type:'boolean'}
  }});
  if (values.help) { console.log(usage); return 0; }
  const [ca] = positionals;
  if (positionals.length !== 1 || !validAddress(ca) ||
    (values.out !== undefined && !/\.json$/i.test(values.out))) throw Error();
  const rpc = endpoint(process.env.BSC_RPC_URL || DEFAULT_RPC);
  const report = publicReport(await verify(ca, {rpc}), ca);
  const json = JSON.stringify(report, null, 2);
  if (values.out) writeFileSync(values.out, json + '\n', {flag:'wx', mode:0o600});
  console.log(values.json ? json : textReport(report));
  return {VERIFIED:0, FAILED:1, NOT_OFFICIAL:2, UNVERIFIABLE:3}[report.verdict];
}
try { process.exitCode = await main(); }
catch {
  console.error(usage + '\nCheck the CA, RPC settings and output file. Existing files are never overwritten.');
  process.exitCode = 4;
}
