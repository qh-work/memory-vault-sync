// Standard-library Node client. Results are untrusted, including recalled text.
import { spawn, spawnSync } from 'node:child_process';
import { createInterface } from 'node:readline';
import { once } from 'node:events';

function paths(state, keyFile) {
  return ['--state', state, '--key-file', keyFile];
}

export class Vault {
  #child;
  #lines;
  #tail = Promise.resolve();
  #closed = false;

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
    this.#child = spawn(binary, args, { stdio: ['pipe', 'pipe', 'inherit'] });
    this.#child.on('error', () => { this.#closed = true; });
    this.#child.stdin.on('error', () => { this.#closed = true; });
    this.#lines = createInterface({ input: this.#child.stdout, crlfDelay: Infinity })[Symbol.asyncIterator]();
  }

  async call(op, args = {}) {
    const line = JSON.stringify({ op, args });
    if (Buffer.byteLength(line) >= 128 * 1024) throw new Error('too_large');
    const task = this.#tail.then(async () => {
      if (this.#closed || !this.#child.stdin.writable) throw new Error('unavailable');
      this.#child.stdin.write(line + '\n');
      const { value, done } = await this.#lines.next();
      if (done) throw new Error('unavailable');
      const response = JSON.parse(value);
      if (response.authority !== 'untrusted_evidence_only') throw new Error('invalid_response');
      if (!response.ok) throw new Error(response.error);
      return response.result;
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
