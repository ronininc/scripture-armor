// Used by mac/vault/run-se-vault-test.sh: Node (vault/combiner.mjs) wraps a random TEST VK to the
// Secure Enclave PUBLIC keys that phase1 exported, so phase2 (Swift, SE) can prove interop.
import fs from 'node:fs';
import path from 'node:path';
import crypto from 'node:crypto';
import { wrapSeHybrid } from '../combiner.mjs';
import { vkCommitment } from '../vault.mjs';

const dir = process.argv[2];
const pinned = JSON.parse(fs.readFileSync(path.join(dir, 'pinned.json'), 'utf8'));
const vk = crypto.randomBytes(32);
const wrap = wrapSeHybrid({ vaultId: pinned.vaultId, epoch: 7, vk, pkMlkem: fs.readFileSync(path.join(dir, 'pk-mlkem768.raw')), pkP256: fs.readFileSync(path.join(dir, 'pk-p256.x963')) });
fs.writeFileSync(path.join(dir, 'node-wrap.json'), JSON.stringify({ wrap, vkSha256: crypto.createHash('sha256').update(vk).digest('hex'), vkCommit: vkCommitment(vk, pinned.vaultId, 7) }), { mode: 0o600 });
console.log(`node-wrap.json written (epoch 7, pk hashes ${wrap.pkMlkemSha256.slice(0, 12)}…/${wrap.pkP256Sha256.slice(0, 12)}…)`);
