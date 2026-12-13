import { test } from 'node:test';
import assert from 'node:assert/strict';
import { mkdtemp, rm } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join, resolve } from 'node:path';
import { createPublicKey, verify } from 'node:crypto';
import { Vault } from '../clients/node/vault.mjs';

const binary = process.env.VAULT_BIN || resolve(process.platform === 'win32' ? 'vault.exe' : 'vault');

function checkSignature(id, role, value, signature) {
  const key = createPublicKey({
    key: { kty: 'OKP', crv: 'Ed25519', x: Buffer.from(id, 'hex').toString('base64url') },
    format: 'jwk',
  });
  // These fixtures only use flat objects, string arrays and safe integers.
  const encoded = JSON.stringify(value, Object.keys(value).sort());
  const bytes = Buffer.from('memory-vault/1\0' + role + '\0' + encoded);
  return verify(null, bytes, key, Buffer.from(signature, 'base64'));
}

test('two processes and independent Ed25519 verification', async (t) => {
  const dir = await mkdtemp(join(tmpdir(), 'memory-vault-runtime-'));
  const agents = [];
  t.after(async () => {
    await Promise.all(agents.map(a => a.close()));
    await rm(dir, { recursive: true, force: true });
  });
  function make(name) {
    const args = [binary, join(dir, name), join(dir, 'keys', name + '.key')];
    const id = Vault.init(...args);
    const agent = new Vault(...args, { admin: true, listen: '127.0.0.1:0' });
    agents.push(agent);
    return { id, agent };
  }
  const { id: alice, agent: a } = make('a');
  const { id: bob, agent: b } = make('b');
  const card = await b.call('card');
  const { signature, ...address } = card;
  assert.ok(checkSignature(bob, 'contact', address, signature));
  await a.call('trust', { expected: bob, card, allow: { send: true, share: true } });
  await b.call('trust', { expected: alice, card: await a.call('card'), allow: { receive: true, import: true } });
  const { id } = await a.call('remember', { request: 'demo-note', kind: 'fact', text: '独立签名 <evidence>', tags: ['signed', 'test'] });
  const sent = await a.call('send', { request: 'demo-send', to: bob, memories: [id] });
  assert.equal(sent.state, 'queued');
  const [progress, status] = await Promise.all([a.call('retry', { id: sent.id }), a.call('status')]);
  assert.equal(progress.state, 'saved');
  assert.equal(status.pending, 0);
  const { signature: proof, ...receipt } = progress.receipt;
  assert.ok(checkSignature(bob, 'saved', receipt, proof));
  assert.equal(checkSignature(alice, 'saved', receipt, proof), false);
  const [msg] = await b.call('receive');
  const { signature: sig, id: recordId, ...claim } = msg.records[0];
  assert.equal(recordId, id);
  assert.ok(checkSignature(alice, 'memory', claim, sig));
  assert.equal(checkSignature(alice, 'memory', { ...claim, text: 'modified' }, sig), false);
  await b.call('accept', { id: msg.id, memories: [id] });
  assert.equal((await b.call('recall', { query: '签名' })).hits[0].record.id, id);
  await assert.rejects(a.call('status', { extra: true }), /invalid/);
  assert.equal((await a.call('status')).id, alice);
});
