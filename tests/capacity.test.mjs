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
  assert.equal(n.storage, 51.2e15);
  assert.equal(Math.round(n.writes), 38580247);
  assert.equal(Math.round(n.traffic / 1e9), 3413);
  assert.equal(n.relays, 43945313);
  const closed = estimate({ ...values, online: 0, public: 0 });
  assert.equal(closed.rate + closed.relays + closed.directories + closed.polls, 0);
  assert.equal(estimate({ ...values, public: 1 }).directories, 1000000);
  assert.equal(estimate({ ...values, power: 17 }).active, 10 ** 15);
  assert.doesNotMatch(page, /https?:|fetch\(|XMLHttpRequest|localStorage|document\.cookie/i);
});
