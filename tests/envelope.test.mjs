// Independent, test-only v2 reader using the published synthetic window seed.
// No personal key, Go code or third-party JavaScript library is involved.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { readFile } from 'node:fs/promises';
import { checkSignature, decrypt, digest, domain, flipBit } from './hybrid.mjs';

const { card, seed, content, packet, receipt } =
  JSON.parse(await readFile(new URL('../testdata/envelope.json', import.meta.url), 'utf8'));

test('public vector verifies the contact, packet, X-Wing plaintext, records and receipt', () => {
  const { signature: cardSig, ...address } = card;
  assert.equal(card.id, packet.to);
  assert.ok(checkSignature(card.id, 'contact', address, cardSig));
  const { cipher, signature, ...header } = packet;
  const commitment = { ...header, digest: digest(Buffer.from(cipher, 'base64')) };
  assert.ok(checkSignature(header.from, 'packet', commitment, signature));
  assert.equal(receipt.id, digest(domain('packet', commitment)));
  assert.deepEqual(decrypt(card, seed, packet), content);
  assert.ok(content.records.length > 0);
  for (const { signature: sig, id, ...claim } of content.records) {
    assert.equal(claim.author, header.from);
    assert.equal(id, digest(domain('memory', claim)));
    assert.ok(checkSignature(header.from, 'memory', claim, sig));
  }
  const { signature: ack, ...saved } = receipt;
  assert.equal(saved.from, header.from);
  assert.equal(saved.to, header.to);
  assert.ok(checkSignature(card.id, 'saved', saved, ack));
});

test('the recipient ID pins both signing keys and a receipt needs both signatures', () => {
  const { signature, ...saved } = receipt;
  for (const offset of [0, 32, 32 + 1952, 32 + 1952 + 64]) {
    assert.equal(checkSignature(card.id, 'saved', saved, flipBit(signature, offset)), false);
  }
});

test('HPKE authenticates the header and both X-Wing components', () => {
  assert.throws(() => decrypt(card, seed, { ...packet, expires: packet.expires + 1 }), /authenticate/);
  for (const [part, offset] of [['ML-KEM-768', 0], ['X25519', 1088]]) {
    const changed = { ...packet, cipher: flipBit(packet.cipher, offset) };
    assert.throws(() => decrypt(card, seed, changed), /authenticate/, part);
  }
});
