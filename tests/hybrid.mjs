// Independent v2 checks for the Node tests. No private signing keys are needed.
import { createHash, createPublicKey, verify } from 'node:crypto';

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
