// Independent v2 checks for the Node tests. No private signing keys are needed.
import assert from 'node:assert/strict';
import { createDecipheriv, createHash, createHmac, createPrivateKey, createPublicKey,
         decapsulate, diffieHellman, verify } from 'node:crypto';

export const digest = bytes => createHash('sha256').update(bytes).digest('hex');
const prefix = role => Buffer.from('memory-vault/2\0' + role + '\0');

// The fixtures have ASCII field names and safe integers. Sort recursively
// because invitations contain a signed card and content contains records.
export function canonical(value) {
  return JSON.stringify(value, (_key, item) => {
    if (!item || typeof item !== 'object' || Array.isArray(item)) return item;
    return Object.fromEntries(Object.keys(item).sort().map(k => [k, item[k]]));
  });
}

export const domain = (role, value) => Buffer.concat([prefix(role), Buffer.from(canonical(value))]);

export function flipBit(base64, offset) {
  const raw = Buffer.from(base64, 'base64');
  raw[offset] ^= 1;
  return raw.toString('base64');
}

export function checkSignature(id, role, value, signature) {
  const raw = Buffer.from(signature, 'base64');
  const keysEnd = 32 + 1952;
  const edEnd = keysEnd + 64;
  if (raw.length !== edEnd + 3309 || raw.toString('base64') !== signature) return false;
  const keys = raw.subarray(0, keysEnd);
  if (id !== digest(Buffer.concat([prefix('identity'), keys]))) return false;

  const ed = createPublicKey({ format: 'jwk',
    key: { kty: 'OKP', crv: 'Ed25519', x: keys.subarray(0, 32).toString('base64url') } });
  // Wrap the 1952 raw public bytes in ML-DSA-65 SubjectPublicKeyInfo.
  const ml = createPublicKey({ format: 'der', type: 'spki',
    key: Buffer.concat([Buffer.from('308207b2300b0609608648016503040312038207a100', 'hex'), keys.subarray(32)]) });
  const bytes = domain(role, value);
  return verify(null, bytes, ed, raw.subarray(keysEnd, edEnd)) &&
    verify(null, bytes, ml, raw.subarray(edEnd));
}

// Test-only X-Wing reader for public synthetic window seeds.
const concat = (...pieces) => Buffer.concat(pieces.map(p => Buffer.from(p)));
const week = 7 * 86400;
const boxSize = 1184 + 32;
const encSize = 1088 + 32;

function recipientKey(card, created) {
  const first = Math.floor(Math.max(0, card.expires - 30 * 86400 - 120) / week);
  const last = Math.floor((card.expires - 1) / week);
  const window = Math.floor(created / week);
  const keys = Buffer.from(card.box, 'base64');
  assert.equal(keys.length, (last - first + 1) * boxSize);
  assert.ok(window >= first && window <= last);
  const offset = (window - first) * boxSize;
  return keys.subarray(offset, offset + boxSize);
}

function xWing(seed, recipient, enc) {
  assert.equal(seed.length, 32);
  const expanded = createHash('shake256', { outputLength: 96 }).update(seed).digest();
  // PKCS#8 headers for the ML-KEM-768 seed and X25519 private key.
  const ml = createPrivateKey({ format: 'der', type: 'pkcs8',
    key: concat(Buffer.from('3054020100300b060960864801650304040204428040', 'hex'), expanded.subarray(0, 64)) });
  const x = createPrivateKey({ format: 'der', type: 'pkcs8',
    key: concat(Buffer.from('302e020100300506032b656e04220420', 'hex'), expanded.subarray(64)) });
  const mlPub = createPublicKey(ml).export({ format: 'der', type: 'spki' }).subarray(-1184);
  const xPub = Buffer.from(createPublicKey(x).export({ format: 'jwk' }).x, 'base64url');
  assert.deepEqual(concat(mlPub, xPub), recipient);

  const mlSecret = decapsulate(ml, enc.subarray(0, 1088));
  const ephemeral = enc.subarray(1088);
  const publicKey = createPublicKey({ format: 'jwk',
    key: { kty: 'OKP', crv: 'X25519', x: ephemeral.toString('base64url') } });
  const dh = diffieHellman({ privateKey: x, publicKey });
  const label = Buffer.from('5c2e2f2f5e5c', 'hex'); // X-Wing combiner label
  return createHash('sha3-256').update(concat(mlSecret, dh, ephemeral, xPub, label)).digest();
}

// RFC 9180 base mode, X-Wing / HKDF-SHA256 / AES-256-GCM.
const suite = concat('HPKE', [0x64, 0x7a, 0, 1, 0, 2]);
const empty = Buffer.alloc(0);
const hmac = (key, bytes) => createHmac('sha256', key).update(bytes).digest();
const extract = (salt, label, ikm) => hmac(salt, concat('HPKE-v1', suite, label, ikm));
// All requested outputs fit in one SHA-256 expansion block.
const expand = (key, label, info, length) =>
  hmac(key, concat([0, length], 'HPKE-v1', suite, label, info, [1])).subarray(0, length);

export function decrypt(card, seed, packet) {
  const { cipher, signature, ...header } = packet;
  const raw = Buffer.from(cipher, 'base64');
  const recipient = recipientKey(card, packet.created);
  const ss = xWing(Buffer.from(seed, 'base64'), recipient, raw.subarray(0, encSize));
  const ctx = concat([0], extract(empty, 'psk_id_hash', empty),
    extract(empty, 'info_hash', domain('hpke', header)));
  const secret = extract(ss, 'secret', empty);
  const aes = createDecipheriv('aes-256-gcm', expand(secret, 'key', ctx, 32),
    expand(secret, 'base_nonce', ctx, 12));
  aes.setAuthTag(raw.subarray(-16));
  const padded = concat(aes.update(raw.subarray(encSize, -16)), aes.final());
  const n = padded.readUInt32BE(0);
  assert.equal(padded.length % 1024, 0);
  assert.ok(n > 0 && n + 4 <= padded.length && padded.length - n - 4 < 1024);
  assert.ok(padded.subarray(4 + n).every(x => x === 0));
  const plaintext = padded.subarray(4, 4 + n);
  const content = JSON.parse(plaintext);
  assert.deepEqual(plaintext, Buffer.from(canonical(content)));
  return content;
}
