import type {
  HardwareTier,
  RpcEnvelope,
  SignedRequestHeaders,
} from './types.ts';

export const MAX_TIMESTAMP_SKEW_MS = 300_000;

/**
 * Computes lowercase 64-char hex SHA-256 of an ArrayBuffer / Uint8Array / File.
 */
export async function computeSha256Hex(
  input: ArrayBuffer | Uint8Array | Blob | string,
): Promise<string> {
  const subtle = globalThis.crypto?.subtle;
  if (!subtle) {
    throw new Error('Web Crypto SubtleCrypto is unavailable in this runtime.');
  }

  let buffer: ArrayBuffer;
  if (typeof input === 'string') {
    buffer = new TextEncoder().encode(input).buffer;
  } else if (input instanceof Blob) {
    buffer = await input.arrayBuffer();
  } else if (input instanceof Uint8Array) {
    buffer = input.slice().buffer;
  } else {
    buffer = input;
  }

  const digest = await subtle.digest('SHA-256', buffer);
  const bytes = new Uint8Array(digest);
  return Array.from(bytes)
    .map((b) => b.toString(16).padStart(2, '0'))
    .join('');
}

/**
 * Signs "$timestampMs.$nonce.$payload" using HMAC-SHA256 and returns lowercase hex.
 */
export async function signHmacSha256(
  secret: string,
  timestampMs: number,
  nonce: string,
  payload: string,
): Promise<string> {
  const subtle = globalThis.crypto?.subtle;
  if (!subtle) {
    throw new Error('Web Crypto SubtleCrypto is unavailable for HMAC signing.');
  }
  const encoder = new TextEncoder();
  const key = await subtle.importKey(
    'raw',
    encoder.encode(secret),
    { name: 'HMAC', hash: 'SHA-256' },
    false,
    ['sign'],
  );
  const signingInput = `${timestampMs}.${nonce}.${payload}`;
  const sigBuffer = await subtle.sign('HMAC', key, encoder.encode(signingInput));
  const bytes = new Uint8Array(sigBuffer);
  return Array.from(bytes)
    .map((b) => b.toString(16).padStart(2, '0'))
    .join('');
}

export async function verifyHmacSha256(
  secret: string,
  timestampMs: number,
  nonce: string,
  payload: string,
  signatureHex: string,
): Promise<boolean> {
  const expected = await signHmacSha256(secret, timestampMs, nonce, payload);
  const actual = signatureHex.trim().toLowerCase();
  if (expected.length !== actual.length) return false;
  let diff = 0;
  for (let i = 0; i < expected.length; i++) {
    diff |= expected.charCodeAt(i) ^ actual.charCodeAt(i);
  }
  return diff === 0;
}

/**
 * Tracks seen nonces with TTL pruning and timestamp freshness validation (<= 300_000 ms).
 */
export class NonceTracker {
  private seq = 0;
  private readonly seen = new Map<string, number>();
  private readonly ttlMs: number;

  constructor(ttlMs = MAX_TIMESTAMP_SKEW_MS) {
    this.ttlMs = ttlMs;
  }

  issueNonce(): string {
    this.seq += 1;
    const uuid =
      globalThis.crypto?.randomUUID?.() ??
      `${Math.random().toString(16).slice(2)}-${Date.now().toString(16)}`;
    return `${this.seq}-${uuid}`;
  }

  prune(nowMs = Date.now()): void {
    for (const [nonce, seenAt] of this.seen.entries()) {
      if (nowMs - seenAt > this.ttlMs) {
        this.seen.delete(nonce);
      }
    }
  }

  validateAndRecord(
    nonce: string,
    timestampMs: number,
    nowMs = Date.now(),
  ): { ok: boolean; reason?: string } {
    if (!Number.isFinite(timestampMs)) {
      return { ok: false, reason: 'Invalid timestampMs.' };
    }
    if (Math.abs(nowMs - timestampMs) > this.ttlMs) {
      return {
        ok: false,
        reason: `Timestamp skew |${nowMs} - ${timestampMs}| exceeds ${this.ttlMs}ms window.`,
      };
    }
    const cleanNonce = nonce.trim();
    if (!cleanNonce || !/^\d+-[a-zA-Z0-9-]+$/.test(cleanNonce)) {
      return { ok: false, reason: 'Malformed nonce (expected <seq>-<uuid>).' };
    }
    this.prune(nowMs);
    if (this.seen.has(cleanNonce)) {
      return { ok: false, reason: `Duplicate nonce "${cleanNonce}" rejected.` };
    }
    this.seen.set(cleanNonce, nowMs);
    return { ok: true };
  }

  size(): number {
    return this.seen.size;
  }
}

export async function createSignedEnvelope(params: {
  deviceSlotId: string;
  hardwareInstallId: string;
  command: string;
  args: Record<string, string>;
  tier: HardwareTier;
  authToken: string;
  hmacSecret?: string;
  nonce: string;
  timestampMs: number;
}): Promise<{ envelope: RpcEnvelope; headers: SignedRequestHeaders }> {
  const envelope: RpcEnvelope = {
    deviceSlotId: params.deviceSlotId,
    hardwareInstallId: params.hardwareInstallId,
    command: params.command,
    args: params.args,
    timestampMs: params.timestampMs,
    nonce: params.nonce,
    tier: params.tier,
    authToken: params.authToken,
  };

  const payload = JSON.stringify(envelope);
  const headers: SignedRequestHeaders = {
    Authorization: `Bearer ${params.authToken || 'unconfigured'}`,
    'X-SuperCore-Timestamp': String(params.timestampMs),
    'X-SuperCore-Nonce': params.nonce,
  };

  if (params.hmacSecret && params.hmacSecret.trim().length > 0) {
    headers['X-SuperCore-Signature'] = await signHmacSha256(
      params.hmacSecret.trim(),
      params.timestampMs,
      params.nonce,
      payload,
    );
  }

  return { envelope, headers };
}
