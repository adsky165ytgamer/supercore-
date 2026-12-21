import { parseAndLintScript, validateSlotIdentityPair } from './cliParser.ts';
import {
  MAX_TIMESTAMP_SKEW_MS,
  NonceTracker,
  signHmacSha256,
} from './crypto.ts';
import type {
  HardwareTier,
  LintIssue,
  ParsedCommandKind,
  RpcEnvelope,
  RpcErrorCode,
  RpcResponse,
  SignedRequestHeaders,
  StagedUpdateRecord,
  UpdateManifest,
} from './types.ts';

export const SUPERCORE_APPLICATION_ID = 'com.supercore.service.package';
export const SUPERCORE_NAMESPACE = 'com.supercore.service.pkg.*';

export const DEFAULT_RELAY_BASE_URL =
  (typeof import.meta !== 'undefined' &&
    (import.meta as { env?: Record<string, string | undefined> }).env
      ?.VITE_SUPERCORE_RELAY_URL) ||
  'https://asia-south1-gen-lang-client-0675781359.cloudfunctions.net';

export function mapParsedKindToRpcCommand(kind: ParsedCommandKind): string {
  switch (kind) {
    case 'INFO_ALL_DEVICES':
      return 'info_alldevices';
    case 'INFO_DEVICE':
    case 'SCOPED_INFO':
      return 'info';
    case 'SCOPED_DEVICE_SDK_GET':
      return 'devicesdk_get';
    case 'SCOPED_DEVICE_LEVEL':
      return 'device_level';
    case 'SCOPED_CHECK':
      return 'check';
    case 'CONNECTED_SERVICES_GET':
      return 'bindings_get';
    case 'DATABASE_READ':
      return 'db_read';
    case 'DATABASE_WRITE':
      return 'db_write';
    case 'DATABASE_SLICE':
      return 'db_slice';
    case 'UPDATE_UPLOAD':
      return 'update_upload';
    default:
      return 'unknown';
  }
}

export interface StorageStagingMetadata {
  storagePath: string;
  fileName: string;
  downloadUrl: string;
}

export interface TransportConfig {
  baseUrl: string;
  authToken: string;
  hmacSecret: string;
  deviceSlotId: string;
  hardwareInstallId: string;
  tier?: HardwareTier;
  stagedUpdate: StagedUpdateRecord | null;
  storageStagingResult?: StorageStagingMetadata | null;
  timestampMsOverride?: number;
  nonceOverride?: string;
}

export interface LiveExecutionResult {
  responses: RpcResponse[];
  envelopes: RpcEnvelope[];
  rawResponseBodies: string[];
  httpStatuses: number[];
  requestUrl: string | null;
  requestHeaders: SignedRequestHeaders | null;
  lintIssues: LintIssue[];
}

export interface RelayRouteResult {
  ok: boolean;
  httpStatus: number | null;
  url: string | null;
  rawBody: string;
  errorCode: RpcErrorCode | null;
}

export function validateRelayUrl(rawUrl: string): {
  ok: boolean;
  normalizedUrl: string;
  error?: string;
} {
  const trimmed = rawUrl.trim();
  if (!trimmed) {
    return {
      ok: false,
      normalizedUrl: '',
      error: 'Relay URL is unset. Configure via: set url https://<host>',
    };
  }

  let parsed: URL;
  try {
    parsed = new URL(trimmed);
  } catch {
    return {
      ok: false,
      normalizedUrl: '',
      error: `Invalid relay URL "${trimmed}".`,
    };
  }

  if (parsed.protocol !== 'https:') {
    return {
      ok: false,
      normalizedUrl: '',
      error: `TLS error: relay URL must use https:// (received ${parsed.protocol}).`,
    };
  }

  return {
    ok: true,
    normalizedUrl: parsed.toString().replace(/\/+$/, ''),
  };
}

export function resolveRelayRoute(
  normalizedBaseUrl: string,
  route: '/rpc' | '/api/updates/stage' | '/api/telemetry/install' | '/api/rpc/verify',
): string {
  const lower = normalizedBaseUrl.toLowerCase();
  if (lower.endsWith(route)) {
    return normalizedBaseUrl;
  }
  return `${normalizedBaseUrl}${route}`;
}

function makeErrorResponse(
  command: string,
  errorCode: RpcErrorCode,
  message: string,
  deviceSlotId: string | null,
  hardwareInstallId: string | null,
): RpcResponse {
  return {
    ok: false,
    command,
    errorCode,
    message,
    deviceSlotId,
    hardwareInstallId,
    deviceLevel: null,
    check: null,
    fleetDevices: {},
    packages: [],
    bindingsBySlot: {},
    installSessionId: null,
  };
}

function normalizeWireResponse(
  item: Partial<RpcResponse>,
  fallbackCommand: string,
): RpcResponse {
  return {
    ok: Boolean(item.ok),
    command: typeof item.command === 'string' ? item.command : fallbackCommand,
    errorCode: item.errorCode ?? null,
    message: typeof item.message === 'string' ? item.message : '',
    deviceSlotId: item.deviceSlotId ?? null,
    hardwareInstallId: item.hardwareInstallId ?? null,
    deviceLevel: item.deviceLevel ?? null,
    check: item.check ?? null,
    fleetDevices: item.fleetDevices ?? {},
    packages: Array.isArray(item.packages) ? item.packages : [],
    bindingsBySlot: item.bindingsBySlot ?? {},
    installSessionId:
      typeof item.installSessionId === 'number' ? item.installSessionId : null,
  };
}

export function buildRpcEnvelopes(
  script: string,
  config: TransportConfig,
  nonceSource: NonceTracker,
): {
  envelopes: RpcEnvelope[];
  lintIssues: LintIssue[];
  preflightError: RpcResponse | null;
} {
  const hwMap: Record<string, string> = {};
  if (config.deviceSlotId && config.hardwareInstallId) {
    hwMap[config.deviceSlotId] = config.hardwareInstallId;
  }

  const parsed = parseAndLintScript(script, {
    activeSlot: config.deviceSlotId,
    hardwareInstallIdBySlot: hwMap,
    stagedUpdate: config.stagedUpdate,
  });

  if (
    config.hardwareInstallId &&
    !validateSlotIdentityPair(config.deviceSlotId, config.hardwareInstallId)
  ) {
    return {
      envelopes: [],
      lintIssues: parsed.issues,
      preflightError: makeErrorResponse(
        'slot_invariant',
        'INVALID_SYNTAX',
        `Invariant violation: deviceSlotId (${config.deviceSlotId}) must not equal hardwareInstallId (${config.hardwareInstallId}).`,
        config.deviceSlotId,
        config.hardwareInstallId,
      ),
    };
  }

  if (parsed.hasErrors || parsed.commands.length === 0) {
    const checksumErr = parsed.issues.find((i) => i.code === 'CHECKSUM_MISMATCH');
    const firstErr = parsed.issues.find((i) => i.severity === 'ERROR');
    return {
      envelopes: [],
      lintIssues: parsed.issues,
      preflightError: makeErrorResponse(
        parsed.commands[0] ? mapParsedKindToRpcCommand(parsed.commands[0].kind) : 'cli_parser',
        checksumErr ? 'CHECKSUM_MISMATCH' : 'INVALID_SYNTAX',
        firstErr?.message ?? 'No valid SuperCore commands found in input script.',
        config.deviceSlotId || null,
        config.hardwareInstallId || null,
      ),
    };
  }

  const nowMs = Date.now();
  const envelopes: RpcEnvelope[] = [];

  for (const cmd of parsed.commands) {
    const targetSlot = cmd.deviceSlotId ?? config.deviceSlotId;
    if (
      config.hardwareInstallId &&
      !validateSlotIdentityPair(targetSlot, config.hardwareInstallId)
    ) {
      return {
        envelopes: [],
        lintIssues: parsed.issues,
        preflightError: makeErrorResponse(
          mapParsedKindToRpcCommand(cmd.kind),
          'INVALID_SYNTAX',
          `Invariant violation: deviceSlotId (${targetSlot}) must not equal hardwareInstallId (${config.hardwareInstallId}).`,
          targetSlot,
          config.hardwareInstallId,
        ),
      };
    }

    const timestampMs = config.timestampMsOverride ?? nowMs;
    const nonce = config.nonceOverride ?? nonceSource.issueNonce();
    const nonceCheck = nonceSource.validateAndRecord(nonce, timestampMs, nowMs);
    if (!nonceCheck.ok) {
      return {
        envelopes: [],
        lintIssues: parsed.issues,
        preflightError: makeErrorResponse(
          mapParsedKindToRpcCommand(cmd.kind),
          'STALE_NONCE',
          `STALE_NONCE: ${nonceCheck.reason}`,
          targetSlot,
          config.hardwareInstallId || null,
        ),
      };
    }

    const args: Record<string, string> = { ...cmd.args };
    if (cmd.kind === 'UPDATE_UPLOAD') {
      if (config.storageStagingResult) {
        args.fileName = args.fileName ?? config.storageStagingResult.fileName;
        args.storagePath = args.storagePath ?? config.storageStagingResult.storagePath;
        args.storageUrl = config.storageStagingResult.downloadUrl;
      } else if (config.stagedUpdate) {
        args.fileName = args.fileName ?? config.stagedUpdate.fileName;
        args.storagePath = args.storagePath ?? config.stagedUpdate.stagedPath;
      }
      if (!args.versionCode && config.stagedUpdate?.versionCode) {
        args.versionCode = String(config.stagedUpdate.versionCode);
      }
    }

    envelopes.push({
      deviceSlotId: targetSlot,
      hardwareInstallId: config.hardwareInstallId || '',
      command: mapParsedKindToRpcCommand(cmd.kind),
      args,
      timestampMs,
      nonce,
      tier: config.tier ?? 'UNKNOWN',
      authToken: config.authToken,
    });
  }

  return { envelopes, lintIssues: parsed.issues, preflightError: null };
}

export class SuperCoreLiveTransport {
  readonly nonceTracker = new NonceTracker(MAX_TIMESTAMP_SKEW_MS);

  private async buildSignedHeaders(params: {
    authToken: string;
    hmacSecret: string;
    timestampMs: number;
    nonce: string;
    rawJsonBody: string;
  }): Promise<SignedRequestHeaders> {
    const headers: SignedRequestHeaders = {
      'X-SuperCore-Timestamp': String(params.timestampMs),
      'X-SuperCore-Nonce': params.nonce,
    };
    if (params.authToken.trim()) {
      headers.Authorization = `Bearer ${params.authToken.trim()}`;
    }
    if (params.hmacSecret.trim()) {
      headers['X-SuperCore-Signature'] = await signHmacSha256(
        params.hmacSecret.trim(),
        params.timestampMs,
        params.nonce,
        params.rawJsonBody,
      );
    }
    return headers;
  }

  async postRelayRoute(
    route: '/api/updates/stage' | '/api/telemetry/install' | '/api/rpc/verify',
    bodyObject: unknown,
    config: Pick<TransportConfig, 'baseUrl' | 'authToken' | 'hmacSecret'>,
    fetchImpl: typeof fetch = fetch,
  ): Promise<RelayRouteResult> {
    const urlCheck = validateRelayUrl(config.baseUrl);
    if (!urlCheck.ok) {
      return {
        ok: false,
        httpStatus: null,
        url: null,
        rawBody: urlCheck.error ?? 'Invalid relay URL.',
        errorCode: 'UPSTREAM_ERROR',
      };
    }

    const nowMs = Date.now();
    const nonce = this.nonceTracker.issueNonce();
    const check = this.nonceTracker.validateAndRecord(nonce, nowMs, nowMs);
    if (!check.ok) {
      return {
        ok: false,
        httpStatus: null,
        url: null,
        rawBody: check.reason ?? 'Stale nonce.',
        errorCode: 'STALE_NONCE',
      };
    }

    const url = resolveRelayRoute(urlCheck.normalizedUrl, route);
    const payload = JSON.stringify(bodyObject);
    const headers = await this.buildSignedHeaders({
      authToken: config.authToken,
      hmacSecret: config.hmacSecret,
      timestampMs: nowMs,
      nonce,
      rawJsonBody: payload,
    });

    try {
      const res = await fetchImpl(url, {
        method: 'POST',
        headers: {
          'Content-Type': 'application/json',
          ...headers,
        },
        body: payload,
      });
      const rawBody = await res.text();
      return {
        ok: res.ok,
        httpStatus: res.status,
        url,
        rawBody,
        errorCode: res.ok ? null : 'UPSTREAM_ERROR',
      };
    } catch (err) {
      return {
        ok: false,
        httpStatus: null,
        url,
        rawBody: err instanceof Error ? err.message : String(err),
        errorCode: 'UPSTREAM_ERROR',
      };
    }
  }

  async stageUpdateManifest(
    manifest: UpdateManifest & { fileName?: string; storagePath?: string },
    config: Pick<TransportConfig, 'baseUrl' | 'authToken' | 'hmacSecret'>,
    fetchImpl: typeof fetch = fetch,
  ): Promise<RelayRouteResult> {
    return this.postRelayRoute('/api/updates/stage', manifest, config, fetchImpl);
  }

  async verifyEnvelope(
    config: Pick<
      TransportConfig,
      'baseUrl' | 'authToken' | 'hmacSecret' | 'deviceSlotId' | 'hardwareInstallId' | 'tier'
    >,
    fetchImpl: typeof fetch = fetch,
  ): Promise<RelayRouteResult> {
    const nowMs = Date.now();
    const nonce = this.nonceTracker.issueNonce();
    const urlCheck = validateRelayUrl(config.baseUrl);
    if (!urlCheck.ok) {
      return {
        ok: false,
        httpStatus: null,
        url: null,
        rawBody: urlCheck.error ?? 'Invalid relay URL.',
        errorCode: 'UPSTREAM_ERROR',
      };
    }
    const url = resolveRelayRoute(urlCheck.normalizedUrl, '/api/rpc/verify');
    const envelope: RpcEnvelope = {
      deviceSlotId: config.deviceSlotId,
      hardwareInstallId: config.hardwareInstallId || '',
      command: 'rpc_verify',
      args: {},
      timestampMs: nowMs,
      nonce,
      tier: config.tier ?? 'UNKNOWN',
      authToken: config.authToken,
    };
    const payload = JSON.stringify(envelope);
    const headers = await this.buildSignedHeaders({
      authToken: config.authToken,
      hmacSecret: config.hmacSecret,
      timestampMs: nowMs,
      nonce,
      rawJsonBody: payload,
    });

    try {
      const res = await fetchImpl(url, {
        method: 'POST',
        headers: {
          'Content-Type': 'application/json',
          ...headers,
        },
        body: payload,
      });
      const rawBody = await res.text();
      return {
        ok: res.ok,
        httpStatus: res.status,
        url,
        rawBody,
        errorCode: res.ok ? null : 'UPSTREAM_ERROR',
      };
    } catch (err) {
      return {
        ok: false,
        httpStatus: null,
        url,
        rawBody: err instanceof Error ? err.message : String(err),
        errorCode: 'UPSTREAM_ERROR',
      };
    }
  }

  async executeScript(
    script: string,
    config: TransportConfig,
    fetchImpl: typeof fetch = fetch,
  ): Promise<LiveExecutionResult> {
    const built = buildRpcEnvelopes(script, config, this.nonceTracker);
    if (built.preflightError) {
      return {
        responses: [built.preflightError],
        envelopes: [],
        rawResponseBodies: [],
        httpStatuses: [],
        requestUrl: null,
        requestHeaders: null,
        lintIssues: built.lintIssues,
      };
    }

    const urlCheck = validateRelayUrl(config.baseUrl);
    if (!urlCheck.ok) {
      return {
        responses: [
          makeErrorResponse(
            built.envelopes[0]?.command ?? 'transport',
            'UPSTREAM_ERROR',
            urlCheck.error ?? 'Invalid relay URL.',
            config.deviceSlotId || null,
            config.hardwareInstallId || null,
          ),
        ],
        envelopes: built.envelopes,
        rawResponseBodies: [],
        httpStatuses: [],
        requestUrl: null,
        requestHeaders: null,
        lintIssues: built.lintIssues,
      };
    }

    const endpointUrl = resolveRelayRoute(urlCheck.normalizedUrl, '/rpc');
    const responses: RpcResponse[] = [];
    const rawResponseBodies: string[] = [];
    const httpStatuses: number[] = [];
    let lastHeaders: SignedRequestHeaders | null = null;

    for (const envelope of built.envelopes) {
      const payload = JSON.stringify(envelope);
      const headers = await this.buildSignedHeaders({
        authToken: config.authToken,
        hmacSecret: config.hmacSecret,
        timestampMs: envelope.timestampMs,
        nonce: envelope.nonce,
        rawJsonBody: payload,
      });
      lastHeaders = headers;

      let httpRes: Response;
      try {
        httpRes = await fetchImpl(endpointUrl, {
          method: 'POST',
          headers: {
            'Content-Type': 'application/json',
            ...headers,
          },
          body: payload,
        });
      } catch (err) {
        const errMsg = err instanceof Error ? err.message : String(err);
        responses.push(
          makeErrorResponse(
            envelope.command,
            'UPSTREAM_ERROR',
            `Transport failure contacting ${endpointUrl}: ${errMsg}`,
            envelope.deviceSlotId,
            envelope.hardwareInstallId || null,
          ),
        );
        continue;
      }

      httpStatuses.push(httpRes.status);
      const rawText = await httpRes.text();
      rawResponseBodies.push(rawText);

      let jsonBody: unknown = null;
      try {
        jsonBody = rawText ? JSON.parse(rawText) : null;
      } catch {
        jsonBody = null;
      }

      if (!httpRes.ok) {
        if (jsonBody && typeof jsonBody === 'object' && !Array.isArray(jsonBody)) {
          const obj = jsonBody as Record<string, unknown>;
          if ('errorCode' in obj || 'message' in obj || 'error' in obj) {
            const code = (typeof obj.errorCode === 'string'
              ? obj.errorCode
              : 'UPSTREAM_ERROR') as RpcErrorCode;
            const msg = String(
              obj.message ?? obj.error ?? `HTTP ${httpRes.status} ${httpRes.statusText}`,
            );
            responses.push(
              makeErrorResponse(
                typeof obj.command === 'string' ? obj.command : envelope.command,
                code,
                `HTTP ${httpRes.status}: ${msg}`,
                envelope.deviceSlotId,
                envelope.hardwareInstallId || null,
              ),
            );
            continue;
          }
        }
        responses.push(
          makeErrorResponse(
            envelope.command,
            'UPSTREAM_ERROR',
            `HTTP ${httpRes.status} ${httpRes.statusText}${rawText ? `: ${rawText}` : ''}`,
            envelope.deviceSlotId,
            envelope.hardwareInstallId || null,
          ),
        );
        continue;
      }

      if (Array.isArray(jsonBody)) {
        for (const item of jsonBody) {
          responses.push(
            normalizeWireResponse(item as Partial<RpcResponse>, envelope.command),
          );
        }
      } else if (jsonBody && typeof jsonBody === 'object') {
        const obj = jsonBody as Record<string, unknown>;
        if (Array.isArray(obj.responses)) {
          for (const item of obj.responses) {
            responses.push(
              normalizeWireResponse(item as Partial<RpcResponse>, envelope.command),
            );
          }
        } else if ('ok' in obj && 'command' in obj) {
          responses.push(
            normalizeWireResponse(obj as Partial<RpcResponse>, envelope.command),
          );
        } else {
          responses.push(
            makeErrorResponse(
              envelope.command,
              'UPSTREAM_ERROR',
              `Unexpected JSON response from ${endpointUrl}: ${rawText}`,
              envelope.deviceSlotId,
              envelope.hardwareInstallId || null,
            ),
          );
        }
      } else {
        responses.push(
          makeErrorResponse(
            envelope.command,
            'UPSTREAM_ERROR',
            `Unexpected non-JSON response from ${endpointUrl}: ${rawText || '(empty body)'}`,
            envelope.deviceSlotId,
            envelope.hardwareInstallId || null,
          ),
        );
      }
    }

    return {
      responses,
      envelopes: built.envelopes,
      rawResponseBodies,
      httpStatuses,
      requestUrl: endpointUrl,
      requestHeaders: lastHeaders,
      lintIssues: built.lintIssues,
    };
  }
}
