// Independent, test-only RFC 9180 reader for the synthetic public vector.
// No personal key, Go code or third-party JavaScript library is involved.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { readFile } from 'node:fs/promises';
import { createDecipheriv, createHash, createHmac, createPrivateKey, createPublicKey,
         diffieHellman, hkdfSync, verify } from 'node:crypto';

const concat = (...pieces) => Buffer.concat(pieces.map(p => Buffer.from(p)));
const sha = b => createHash('sha256').update(b).digest();
const hmac = (key, b) => createHmac('sha256', key).update(b).digest();
const domain = (role, obj) => Buffer.from('memory-vault/1\0' + role + '\0' +
  JSON.stringify(obj, Object.keys(obj).sort()));
const kem = concat('KEM', [0, 0x20]);
const suite = concat('HPKE', [0, 0x20, 0, 1, 0, 2]);
const empty = Buffer.alloc(0);
const extract = (s, salt, label, ikm) => hmac(salt, concat('HPKE-v1', s, label, ikm));
// All requested outputs fit in one SHA-256 expansion block.
const expand = (s, key, label, info, length) =>
  hmac(key, concat([0, length], 'HPKE-v1', s, label, info, [1])).subarray(0, length);
const pub = (crv, raw) => createPublicKey({ format: 'jwk',
  key: { kty: 'OKP', crv, x: raw.toString('base64url') } });

function decrypt(card, packet) {
  const { cipher, signature, ...header } = packet;
  const seed = sha('Memory Vault public fixture recipient');
  const ikm = hkdfSync('sha256', seed, empty, 'memory-vault/1/hpke', 32);
  const sk = expand(kem, extract(kem, empty, 'dkp_prk', ikm), 'sk', empty, 32);
  const privateKey = createPrivateKey({ format: 'der', type: 'pkcs8',
    key: concat(Buffer.from('302e020100300506032b656e04220420', 'hex'), sk) });
  const raw = Buffer.from(cipher, 'base64');
  const enc = raw.subarray(0, 32);
  const recipient = Buffer.from(card.box, 'base64');
  assert.deepEqual(createPublicKey(privateKey).export({ format: 'jwk' }).x, recipient.toString('base64url'));
  const dh = diffieHellman({ privateKey, publicKey: pub('X25519', enc) });
  const eae = extract(kem, empty, 'eae_prk', dh);
  const ss = expand(kem, eae, 'shared_secret', concat(enc, recipient), 32);
  const ctx = concat([0], extract(suite, empty, 'psk_id_hash', empty),
    extract(suite, empty, 'info_hash', domain('hpke', header)));
  const secret = extract(suite, ss, 'secret', empty);
  const aes = createDecipheriv('aes-256-gcm', expand(suite, secret, 'key', ctx, 32),
    expand(suite, secret, 'base_nonce', ctx, 12));
  aes.setAuthTag(raw.subarray(-16));
  const padded = concat(aes.update(raw.subarray(32, -16)), aes.final());
  const n = padded.readUInt32BE(0);
  assert.equal(padded.length % 1024, 0);
  assert.ok(n > 0 && n + 4 <= padded.length && padded.length - n - 4 < 1024);
  assert.ok(padded.subarray(4 + n).every(x => x === 0));
  return JSON.parse(padded.subarray(4, 4 + n));
}

test('public vector verifies its sender, HPKE plaintext, padding and receipt', async () => {
  const doc = JSON.parse(await readFile(new URL('../testdata/envelope.json', import.meta.url), 'utf8'));
  const { card, content, packet, receipt } = doc;
  const { cipher, signature, ...header } = packet;
  const commitment = { ...header, digest: sha(Buffer.from(cipher, 'base64')).toString('hex') };
  const signing = pub('Ed25519', Buffer.from(header.from, 'hex'));
  assert.ok(verify(null, domain('packet', commitment), signing, Buffer.from(signature, 'base64')));
  assert.equal(sha(Buffer.from(signature, 'base64')).toString('hex'), receipt.id);
  assert.deepEqual(decrypt(card, packet), content);
  assert.throws(() => decrypt(card, { ...packet, expires: packet.expires + 1 }));
  const { signature: ack, ...saved } = receipt;
  assert.ok(verify(null, domain('saved', saved), pub('Ed25519', Buffer.from(card.id, 'hex')),
    Buffer.from(ack, 'base64')));
});
