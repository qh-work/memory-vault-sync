import { test } from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { runInNewContext } from 'node:vm';

const page = readFileSync(new URL('../docs/capacity.html', import.meta.url), 'utf8');
const code = page.match(/<script id="math">([\s\S]*?)<\/script>/)[1];
const estimate = runInNewContext(code + '\nestimate');
const values = Object.fromEntries([...page.matchAll(/<input [^>]*id="(\w+)" [^>]*value="([^"]+)"/g)]
  .map(m => [m[1], Number(m[2])]));

test('offline sizing equations and published defaults', () => {
  const n = estimate(values);
  assert.equal(n.population, 10 ** 13);
  assert.equal(n.active, 10 ** 11);
  assert.equal(n.directories, 10 ** 8);
  assert.equal(n.storage, 1.024e18);
  assert.equal(Math.round(n.writes), 38580247);
  assert.equal(Math.round(n.traffic / 1e9), 3413);
  assert.equal(Math.round(n.signed / 1e9), 15942);
  assert.equal(n.exchangeBytes, 31134);
  assert.equal(Math.round(n.direct / 1e8), 513711);
  assert.equal(n.idle, 10746 * n.polls);
  assert.equal(n.held, 2.88e12);
  assert.equal(n.liveBytes, 10589);
  assert.equal(n.liveSlots, 50700);
  assert.equal(n.relays, 56804734);
  assert.equal(n.queued, 30.49632e15);
  assert.equal(n.receiptBytes, 6381);
  assert.equal(n.receiptSlots, 65536);
  assert.equal(n.confirmed, 43945313);
  assert.equal(n.receipts, 18.37728e15);
  assert.match(page, /v2\.0\.0-alpha\.1/);
  assert.doesNotMatch(page, /https?:|fetch\(|XMLHttpRequest|localStorage|document\.cookie/i);
});

test('the published v2 envelope agrees with the estimated signature and cipher sizes', () => {
  const { card, content, packet, receipt } = JSON.parse(
    readFileSync(new URL('../testdata/envelope.json', import.meta.url), 'utf8'));
  // Substitute plain text with the same encoded length as the vector's full content.
  const body = Buffer.byteLength(JSON.stringify(content)) - Buffer.byteLength('{"text":""}');
  const n = estimate({ ...values, size: body / 1024 });
  assert.equal(n.receiptBytes, 1024 + Buffer.from(receipt.signature, 'base64').length);
  const signed = Buffer.from(packet.signature, 'base64').length + Buffer.from(packet.cipher, 'base64').length;
  assert.equal(n.liveBytes, 1024 + signed);
  assert.equal(n.signed, n.rate * signed);
  const proofs = 2 * (4 + Buffer.from(packet.signature, 'base64').length);
  const frames = 2 * 4;
  const size = value => Buffer.byteLength(JSON.stringify(value));
  assert.equal(n.exchangeBytes, proofs + frames + size({ op: 'deliver', packet }) + size({ receipt }));
  assert.equal(n.idle, n.polls * (proofs + frames + size({ op: 'fetch' }) + size({})));
  assert.ok(Buffer.byteLength(JSON.stringify(card)) < n.storage / n.slots);
});

test('the JSON wrapper and encrypted length count towards 1 KiB padding', () => {
  const atBoundary = estimate({ ...values, size: 1009 / 1024 });
  const above = estimate({ ...values, size: 1010 / 1024 });
  const max = estimate({ ...values, size: 16 });
  assert.equal(atBoundary.liveBytes, 8541);
  assert.equal(atBoundary.liveSlots, 62858);
  assert.equal(above.liveBytes, atBoundary.liveBytes + 1024);
  assert.equal(max.liveBytes, 24925);
  assert.equal(max.liveSlots, 21539);
  for (const n of [atBoundary, above, max]) {
    assert.ok(n.liveSlots * n.liveBytes <= 512 * 1024 ** 2);
    assert.ok((n.liveSlots + 1) * n.liveBytes > 512 * 1024 ** 2);
    assert.equal(n.receiptSlots, 65536);
    assert.equal(n.receipts, atBoundary.receipts);
  }
});

test('a partial final relay still requires a separate instance', () => {
  const at = items => estimate({ ...values, power: 6, online: items / 10000, seconds: 60,
    relay: 100, redundancy: 1, ttl: 1 });
  assert.equal(at(50700).relays, 1);
  assert.equal(at(50701).relays, 2);
  assert.equal(at(65536).confirmed, 1);
  assert.equal(at(65537).confirmed, 2);
});

test('online, directory and forwarding scenarios vary independently', () => {
  const closed = estimate({ ...values, online: 0, public: 0 });
  assert.equal(closed.rate + closed.relays + closed.directories + closed.polls + closed.signed, 0);
  const direct = estimate({ ...values, relay: 0 });
  assert.equal(direct.direct, direct.rate * direct.exchangeBytes);
  assert.equal(estimate({ ...values, relay: 100 }).direct, 0);
  assert.equal(closed.direct + closed.idle, 0);
  assert.equal(direct.held + direct.relays + direct.confirmed + direct.queued + direct.receipts, 0);
  assert.ok(direct.signed > 0);
  const sparse = estimate({ ...values, public: 1 });
  assert.equal(sparse.directories, 1000000);
  assert.equal(sparse.storage, 10.24e15);
  assert.equal(estimate({ ...values, power: 17 }).active, 10 ** 15);
});

test('the offline controls recalculate, clear invalid results and reset', () => {
  const elements = Object.fromEntries([...page.matchAll(/\bid="(\w+)"/g)].map(([, id]) => [id, {
    id, value: values[id], defaultValue: values[id], validity: { valid: true },
    setAttribute(key, value) { this[key] = value; },
    addEventListener(event, callback) { this[event] = callback; }
  }]));
  const inputs = Object.keys(values).map(id => elements[id]);
  const results = [...page.match(/<section [^>]*aria-live[^>]*>([\s\S]*?)<\/section>/)[1]
    .matchAll(/\bid="(\w+)"/g)].map(([, id]) => elements[id]);
  const document = { getElementById: id => elements[id],
    querySelectorAll: selector => selector === 'input' ? inputs : results };
  runInNewContext(code + '\n' + page.match(/<script>([\s\S]*?)<\/script>/)[1], { document });
  const { size, relays, confirmed, error, power, reset } = elements;
  assert.equal(relays.textContent, '56,804,734');
  size.value = '16';
  size.input();
  assert.equal(relays.textContent, '133,710,943');
  assert.equal(confirmed.textContent, '43,945,313');
  Object.assign(size, { value: '', min: '0.1', max: '16', labels: [{ textContent: '每条正文 KiB' }] });
  size.input();
  assert.equal(error.hidden, false);
  assert.match(error.textContent, /每条正文 KiB.*0\.1.*16/);
  assert.ok(results.every(field => field.textContent === '—'));
  power.value = '6';
  power.input();
  assert.match(power['aria-valuetext'], /100万/);
  reset.click();
  assert.equal(error.hidden, true);
  assert.equal(relays.textContent, '56,804,734');
  assert.ok(results.every(field => field.textContent && !/—|NaN|undefined/.test(field.textContent)));
});
