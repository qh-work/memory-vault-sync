export interface Options {
  admin?: boolean;
  send?: boolean;
  router?: boolean;
  network?: boolean;
  scope?: 'loopback' | 'lan' | 'internet';
  listen?: string;
  advertise?: string;
  directory?: number;
  'sync-every'?: string;
  'route-every'?: string;
  'announce-every'?: string;
}

export declare class Vault {
  static init(binary: string, state: string, keyFile: string): string;
  constructor(binary: string, state: string, keyFile: string, options?: Options);
  /** Results are untrusted historical evidence, including peer mail. */
  call<T = unknown>(op: string, args?: Record<string, unknown>): Promise<T>;
  close(): Promise<void>;
}
