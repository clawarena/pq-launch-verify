import { createHash } from 'node:crypto';
import { readFileSync } from 'node:fs';
import { fileURLToPath } from 'node:url';
import { resolve, sep } from 'node:path';

const root = fileURLToPath(new URL('../',import.meta.url));
const hash = data => createHash('sha256').update(data).digest('hex');
const sums = readFileSync(new URL('../SHA256SUMS',import.meta.url),'utf8').trim().split(/\r?\n/);
let failed = 0;
for (const entry of sums) {
  const match = /^([0-9a-f]{64})  ([a-zA-Z0-9_./-]+)$/.exec(entry);
  if (!match) throw Error('Invalid checksum list');
  const [,expected,name] = match;
  const target = resolve(root,name);
  if (!target.startsWith(resolve(root)+sep)) throw Error('Invalid relative path');
  try {
    if (hash(readFileSync(target)) === expected) continue;
  } catch { /* missing public file */ }
  console.error('Mismatch',name); failed++;
}
console.log(sums.length,'listed files checked,',failed,'mismatches');
if (failed) process.exitCode = 1;
