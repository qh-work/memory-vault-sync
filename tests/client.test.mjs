import { test } from 'node:test';
import assert from 'node:assert/strict';
import { mkdtemp, rm } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join, resolve } from 'node:path';
import { Session, Vault } from '../clients/node/vault.mjs';

const binary = process.env.VAULT_BIN || resolve(process.platform === 'win32' ? 'vault.exe' : 'vault');

test('session notes stay local to one process, including concurrent calls', async t => {
  const first = new Session(binary), second = new Session(binary);
  t.after(() => Promise.all([first.close(), second.close()]));
  const [saved, read, other] = await Promise.all([
    first.remember('Blue sample', { topic: 'Tray', aka: 'Cobalt' }),
    first.recall('Cobalt'), second.recall('Cobalt'),
  ]);
  assert.deepEqual(saved, { ok: true, saved: true, scope: 'session', untrusted: true });
  assert.deepEqual(read.hits, [{ from: 'session', topic: 'Tray', text: 'Blue sample' }]);
  assert.deepEqual(other.hits, []);
  await assert.rejects(first.remember('unsaved', { request: 'write-key' }), /invalid/);
  await assert.rejects(first.remember(' '), /invalid/);
  await first.remember('Green sample', { topic: 'Tray' });
  assert.deepEqual((await first.recall('Cobalt')).hits, []);
  await first.close();
  await assert.rejects(first.recall('Tray'), /unavailable/);
});

test('a send-only host preserves plain mail and optional work without operator grants', async t => {
  const root = await mkdtemp(join(tmpdir(), 'vault-client-'));
  t.after(() => rm(root, { recursive: true, force: true }));
  const paths = n => [binary, join(root, n), join(root, 'keys', n + '.key')];
  const a = paths('a'), b = paths('b');
  const alice = Vault.init(...a), bob = Vault.init(...b);
  const admin = { admin: true, listen: '127.0.0.1:0' };
  const host = new Vault(...a, admin), receiver = new Vault(...b, admin);
  try {
    await host.call('trust', { expected: bob, card: await receiver.call('card'), allow: { send: true } });
    await receiver.call('trust', { expected: alice, card: await host.call('card'), allow: { receive: true } });
    await host.close();
    const sender = new Vault(...a, { send: true, network: true });
    try {
      const work = { v: 1, kind: 'request', memory: 'review' };
      for (const kind of ['command', 'proposal', 'agree', 'decline', 'withdraw']) {
        await assert.rejects(sender.call('send', { request: 'admin-' + kind, to: bob,
          text: 'test', work: { v: 1, kind } }), /unauthorized/);
      }
      for (const fields of [{}, { work }]) {
        const request = fields.work ? 'typed-01' : 'plain-01';
        const sent = await sender.call('send', { request, to: bob, text: 'Please review', ...fields });
        assert.equal((await sender.call('retry', { id: sent.id })).state, 'saved');
      }
      const [plain, typed] = await receiver.call('receive');
      assert.ok(!('work' in plain));
      assert.deepEqual(typed.work, work);
      assert.equal((await receiver.call('status')).memories, 0);
    } finally {
      await sender.close();
    }
  } finally {
    await Promise.all([host.close(), receiver.close()]);
  }
});
