// Browser worker: imports the exact published bundle, so what the website runs can be hashed and compared.
import { verify } from './pq-verify.mjs';
self.onmessage = async (e) => self.postMessage(await verify(e.data.token, { rpc: e.data.rpc }));
