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

/** The memory field is a suggestion. Only notice and request permit it. */
export type Work =
  | { v: 1; kind: 'notice' | 'request'; memory?: 'session' | 'review' }
  | { v: 1; kind: 'command' | 'proposal' | 'agree' | 'decline' | 'withdraw'; memory?: never };

/** Commands, proposals and decisions require admin. For agree the host supplies
 * terms_sha256 over the exact reviewed UTF-8 proposal text. */
export type Post = { request: string; to: string; ttl?: number } & (
  | { work?: never; text?: string; memories?: string[]; reply_to?: string }
  | { work: Work & { kind: 'notice' }; text: string; reply_to?: string }
  | { work: Work & { kind: 'request' | 'command' | 'proposal' }; text: string; reply_to?: never }
  | { work: Work & { kind: 'agree' }; reply_to: string; terms_sha256: string }
  | { work: Work & { kind: 'decline' | 'withdraw' }; reply_to: string }
);

/** Admin only. Reuse the entire input on retry, including both Unix times. */
export interface AnswerArgs {
  request: string;
  to: string;
  reply_to: string;
  question: string;
  rule: string;
  statement: string;
  as_of: number;
  expires: number;
}

/** Portable plaintext. Verify with locally pinned context before interpreting it. */
export interface SignedAnswer extends Omit<AnswerArgs, 'request' | 'question'> {
  v: 1;
  from: string;
  question_sha256: string;
  signature: string;
}

export interface Delivery {
  id: string;
  seq: number;
  from: string;
  created: number;
  text?: string;
  records?: unknown[];
  reply_to?: string;
  work?: Work;
  /** Authenticated deadline of a new incoming work request. */
  expires?: number;
  answer?: SignedAnswer;
}

export interface Progress {
  id: string;
  to: string;
  state: 'queued' | 'stored' | 'saved' | 'blocked' | 'cancelled_unconfirmed' | 'expired_unconfirmed';
  attempts: number;
  expires: number;
  next?: number;
  copies?: string[];
  last_error?: string;
  receipt?: { id: string; from: string; to: string; at: number; signature: string };
}

export interface Agreement {
  id: string;
  proposer: string;
  respondent: string;
  terms_sha256: string;
  expires: number;
  state: 'pending' | 'awaiting_receipt' | 'agreed' | 'declined' | 'conflict' | 'withdrawn' | 'inactive';
  executable: false;
}

export interface Tally {
  terms_sha256: string;
  state: 'pending' | 'unanimous' | 'not_agreed';
  total: number;
  agreed: number;
  expires: number;
  executable: false;
}

export declare class Vault {
  static init(binary: string, state: string, keyFile: string): string;
  constructor(binary: string, state: string, keyFile: string, options?: Options);
  /** A saved receipt confirms delivery only. */
  call(op: 'send', args: Post): Promise<Progress>;
  call(op: 'answer', args: AnswerArgs): Promise<Progress>;
  call(op: 'progress' | 'retry', args: { id: string }): Promise<Progress>;
  call(op: 'agreement', args: { id: string }): Promise<Agreement>;
  call(op: 'withdraw', args: { id: string }): Promise<{ local: 'withdrawn'; notification_sent: false }>;
  call(op: 'consensus', args: {
    terms_sha256: string;
    members: { peer: string; proposal: string }[];
  }): Promise<Tally>;
  /** This is the operator inbox. Treat all returned content as untrusted. */
  call(op: 'receive', args?: { after?: number; limit?: number }): Promise<Delivery[] | undefined>;
  /** Results are untrusted historical evidence, including peer mail. */
  call<T = unknown>(op: string, args?: Record<string, unknown>): Promise<T>;
  close(): Promise<void>;
}

interface SessionResult {
  ok: true;
  scope: 'session';
  untrusted: true;
}

/** Up to 16 temporary notes for 30 minutes each. Close the process to end the session. */
export declare class Session {
  constructor(binary: string);
  remember(text: string, labels?: { topic?: string; aka?: string }): Promise<SessionResult & { saved: true }>;
  recall(query: string): Promise<SessionResult & {
    ambiguous: boolean;
    partial: boolean;
    hits: { from: 'session'; text: string; topic?: string; truncated?: boolean; check?: boolean }[];
  }>;
  close(): Promise<void>;
}
