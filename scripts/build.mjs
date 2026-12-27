// Deterministic build: same lockfile, same sources -> same bytes. Writes dist/ and its SHA-256.
import { build } from 'esbuild';
import { createHash } from 'node:crypto';
import { execFileSync } from 'node:child_process';
import fs from 'node:fs';
import { fileURLToPath } from 'node:url';

process.chdir(fileURLToPath(new URL('..', import.meta.url)));
await build({ entryPoints: ['src/index.ts'], outfile: 'dist/pq-verify.mjs', bundle: true, format: 'esm', platform: 'browser', target: 'es2022', minify: true, legalComments: 'eof', logLevel: 'warning' });
fs.copyFileSync('src/worker.js', 'dist/worker.mjs');
const sha = (f) => createHash('sha256').update(fs.readFileSync(f)).digest('hex');
let commit = null;
try { commit = execFileSync('git', ['rev-parse', 'HEAD'], { stdio: ['ignore', 'pipe', 'ignore'] }).toString().trim(); } catch { /* not a git checkout yet */ }
const info = { version: JSON.parse(fs.readFileSync('package.json')).version, sha256: { 'pq-verify.mjs': sha('dist/pq-verify.mjs'), 'worker.mjs': sha('dist/worker.mjs') }, commit, release: null };
fs.writeFileSync('dist/build.json', JSON.stringify(info, null, 2) + '\n');
fs.writeFileSync('dist/SHA256SUMS', Object.entries(info.sha256).map(([f, h]) => `${h}  ${f}`).join('\n') + '\n');
process.stdout.write(`built ${info.version} ${info.sha256['pq-verify.mjs']}\n`);
