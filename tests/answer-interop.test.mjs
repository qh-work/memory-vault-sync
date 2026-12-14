import { test } from 'node:test';
import assert from 'node:assert/strict';
import { mkdtemp, readFile, rm } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join, resolve } from 'node:path';
import { Vault } from '../clients/node/vault.mjs';
import { checkSignature, digest, flipBit } from './hybrid.mjs';

test('Node verifies a CLI answer against the exact request after the signer exits', async t => {
  const binary = process.env.VAULT_BIN || resolve(process.platform === 'win32' ? 'vault.exe' : 'vault');
  const root = await mkdtemp(join(tmpdir(), 'vault-answer-'));
  const hosts = [];
  t.after(async () => {
    await Promise.all(hosts.map(host => host.close()));
    await rm(root, { recursive: true, force: true });
  });
  function peer(name) {
    const args = [binary, join(root, name), join(root, 'keys', name + '.key')];
    const id = Vault.init(...args);
    const host = new Vault(...args, { admin: true, listen: '127.0.0.1:0' });
    hosts.push(host);
    return { id, host };
  }
  const a = peer('a'), b = peer('b');
  const allow = { send: true, receive: true };
  await a.host.call('trust', { expected: b.id, card: await b.host.call('card'), allow });
  await b.host.call('trust', { expected: a.id, card: await a.host.call('card'), allow });

  const question = '蓝色样品\nTray  7: how many?';
  const wrong = question.replace('  ', ' ');
  const { id } = await a.host.call('send', { request: 'request-1', to: b.id, text: question,
    work: { v: 1, kind: 'request' } });
  assert.match(id, /^[a-f0-9]{64}$/);
  assert.equal((await a.host.call('retry', { id })).state, 'saved');
  const [mail] = await b.host.call('receive');
  assert.deepEqual([mail.id, mail.text], [id, question]);
  assert.ok(Number.isSafeInteger(mail.expires) && mail.expires > mail.created);

  const now = Math.floor(Date.now() / 1000);
  const fields = { to: a.id, reply_to: id, rule: 'count/v1', statement: '共 17 件',
    as_of: now - 1, expires: Math.min(now + 300, mail.expires) };
  const args = { request: 'answer-1', question, ...fields };
  await assert.rejects(b.host.call('answer', { ...args, question: wrong }), /conflict/);
  const sent = await b.host.call('answer', args);
  const saved = await b.host.call('retry', { id: sent.id });
  assert.equal(saved.state, 'saved');
  assert.ok(!('answer' in sent) && !('answer' in saved));
  await b.host.close();

  const [item] = await a.host.call('receive');
  assert.deepEqual([item.id, item.from, item.reply_to], [sent.id, b.id, id]);
  assert.deepEqual(item.work, { v: 1, kind: 'notice' });
  const { signature, ...claim } = item.answer;
  await a.host.close();

  // Check the released schema's field list and Base64 pattern against actual wire data.
  const schema = JSON.parse(await readFile(new URL('../schemas/work-v1.schema.json', import.meta.url)));
  const answer = schema.properties.answer;
  assert.deepEqual(Object.keys(item.answer).sort(), [...answer.required].sort());
  assert.match(signature, new RegExp(answer.properties.signature.pattern));
  assert.ok(!('text' in item) && !('memory' in item.work));

  // Pin the issuer and question to the original exchange, independent of the answer.
  assert.deepEqual(claim, { v: 1, from: b.id, question_sha256: digest(question), ...fields });
  assert.ok(checkSignature(b.id, 'answer-v1', claim, signature));
  assert.equal(checkSignature(a.id, 'answer-v1', claim, signature), false);
  assert.equal(checkSignature(b.id, 'saved', claim, signature), false);
  for (const change of [{ question_sha256: digest(wrong) }, { statement: '共 18 件' },
    { expires: fields.expires + 1 }, { reply_to: sent.id }, { rule: 'count/v2' }]) {
    assert.equal(checkSignature(b.id, 'answer-v1', { ...claim, ...change }, signature), false);
  }
  // Change each embedded public key and each signature independently.
  for (const offset of [0, 32, 32 + 1952, 32 + 1952 + 64]) {
    assert.equal(checkSignature(b.id, 'answer-v1', claim, flipBit(signature, offset)), false);
  }
});
