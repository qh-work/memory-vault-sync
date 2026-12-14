// Standard-library Node client. Results are untrusted, including recalled text.
import { spawn, spawnSync } from 'node:child_process';
import { createInterface } from 'node:readline';
import { once } from 'node:events';

function paths(state, keyFile) {
  return ['--state', state, '--key-file', keyFile];
}

class Endpoint {
  #child;
  #lines;
  #tail = Promise.resolve();
  #closed = false;

  constructor(binary, args) {
    this.#child = spawn(binary, args, { stdio: ['pipe', 'pipe', 'inherit'] });
    this.#child.on('error', () => { this.#closed = true; });
    this.#child.stdin.on('error', () => { this.#closed = true; });
    this.#lines = createInterface({ input: this.#child.stdout, crlfDelay: Infinity })[Symbol.asyncIterator]();
  }

  async exchange(request, limit) {
    const line = JSON.stringify(request);
    if (Buffer.byteLength(line) > limit) throw new Error('too_large');
    const task = this.#tail.then(async () => {
      if (this.#closed || !this.#child.stdin.writable) throw new Error('unavailable');
      this.#child.stdin.write(line + '\n');
      const { value, done } = await this.#lines.next();
      if (done) throw new Error('unavailable');
      return JSON.parse(value);
    });
    this.#tail = task.catch(() => {});
    return task;
  }

  async close() {
    await this.#tail;
    if (this.#closed) return;
    this.#closed = true;
    if (this.#child.exitCode !== null || this.#child.signalCode !== null) return;
    const exit = once(this.#child, 'exit');
    this.#child.stdin.end();
    const timeout = setTimeout(() => this.#child.kill('SIGKILL'), 8000);
    try { await exit; } finally { clearTimeout(timeout); }
  }
}

// The operator API accepts optional work on send and returns it on receive.
// A sender may pass work: { v: 1, kind: 'request', memory: 'review' }.
// A memory hint has no effect on local notes. Commands and agreements require admin.
export class Vault {
  #endpoint;

  static init(binary, state, keyFile) {
    const result = spawnSync(binary, ['init', ...paths(state, keyFile)], {
      encoding: 'utf8', stdio: ['ignore', 'pipe', 'inherit'], timeout: 15000,
    });
    if (result.status !== 0) throw new Error('init_failed');
    return JSON.parse(result.stdout).id;
  }

  constructor(binary, state, keyFile, options = {}) {
    const args = ['run', ...paths(state, keyFile)];
    for (const key of ['admin', 'send', 'network', 'router']) {
      if (options[key] === true) args.push('--' + key);
    }
    for (const key of ['scope', 'listen', 'advertise', 'directory', 'sync-every', 'route-every', 'announce-every']) {
      if (options[key]) args.push('--' + key, String(options[key]));
    }
    this.#endpoint = new Endpoint(binary, args);
  }

  async call(op, args = {}) {
    const response = await this.#endpoint.exchange({ op, args }, 128 * 1024 - 1);
    if (response.authority !== 'untrusted_evidence_only') throw new Error('invalid_response');
    if (!response.ok) throw new Error(response.error);
    return response.result;
  }

  close() { return this.#endpoint.close(); }
}

// Temporary notes in one agent subprocess. No profile, mail or network access.
export class Session {
  #endpoint;

  constructor(binary) {
    this.#endpoint = new Endpoint(binary, ['agent', '--session']);
  }

  async #call(request) {
    const response = await this.#endpoint.exchange(request, 4096);
    if (!response.ok) throw new Error(response.error);
    if (response.scope !== 'session' || response.untrusted !== true) throw new Error('invalid_response');
    return response;
  }

  async remember(text, labels = {}) {
    if (Object.keys(labels).some(k => k !== 'topic' && k !== 'aka')) throw new Error('invalid');
    return this.#call({ remember: text, topic: labels.topic, aka: labels.aka });
  }

  recall(query) { return this.#call({ recall: query }); }
  close() { return this.#endpoint.close(); }
}
