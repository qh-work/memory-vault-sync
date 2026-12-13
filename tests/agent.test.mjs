import { test } from 'node:test';
import { once } from 'node:events';
import { spawn, spawnSync } from 'node:child_process';
import { createInterface } from 'node:readline';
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
  // Fixture keys are ASCII and numbers are safe integers. Invitations
  // include a nested signed contact, so canonicalize each object.
  const encoded = JSON.stringify(value, (_key, item) => {
    if (!item || typeof item !== 'object' || Array.isArray(item)) return item;
    return Object.fromEntries(Object.keys(item).sort().map(k => [k, item[k]]));
  });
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

test('independent verification of a short-lived, pinned operator invitation', async t => {
  const home = await mkdtemp(join(tmpdir(), 'vault-invitation-'));
  const env = { ...process.env, HOME: home, USERPROFILE: home };
  const peer = Vault.init(binary, join(home, 'b'), join(home, 'keys', 'b.key'));
  const issuer = spawn(binary, ['invite', '--profile', 'a', '--as', 'blue', '--expect', peer],
    { env, stdio: ['ignore', 'pipe', 'pipe'], timeout: 30000 });
  const exited = once(issuer, 'close');
  const lines = createInterface({ input: issuer.stdout })[Symbol.asyncIterator]();
  t.after(async () => {
    if (issuer.exitCode === null && issuer.signalCode === null) issuer.kill();
    await exited;
    await rm(home, { recursive: true, force: true });
  });
  const { value: token } = await lines.next();
  assert.ok(token?.startsWith('mv1.') && token.length <= 2048);
  const { signature, ...offer } = JSON.parse(Buffer.from(token.slice(4), 'base64url'));
  const { signature: cardSignature, ...address } = offer.card;
  const now = Math.floor(Date.now() / 1000);
  assert.ok(offer.until > now && offer.until <= now + 300);
  assert.ok(offer.expect === peer && !offer.via && /^[0-9a-f]{64}$/.test(offer.nonce));
  assert.ok(checkSignature(address.id, 'contact', address, cardSignature));
  assert.ok(checkSignature(address.id, 'invite', offer, signature));
  assert.ok(!checkSignature(address.id, 'invite', { ...offer, until: offer.until + 10 }, signature));
  const paired = spawnSync(binary, ['pair', '--state', join(home, 'b'), '--key-file', join(home, 'keys', 'b.key'),
    '--as', 'green', '--expect', address.id], { input: token + '\n', env, timeout: 15000 });
  assert.equal(paired.status, 0);
  assert.equal(JSON.parse(paired.stdout).id, address.id);
  assert.equal(JSON.parse((await lines.next()).value).id, peer);
  assert.equal((await exited)[0], 0);
});
