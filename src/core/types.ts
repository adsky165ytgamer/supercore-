export type HardwareTier = 'LOW' | 'MID' | 'HIGH' | 'UNKNOWN';

export type RpcErrorCode =
  | 'INVALID_SYNTAX'
  | 'CHECKSUM_MISMATCH'
  | 'STALE_NONCE'
  | 'BINDING_UNAVAILABLE'
  | 'INSTALL_REJECTED'
  | 'UPSTREAM_ERROR';

export interface DeviceLevelSnapshot {
  sdkInt: number;
  release: string;
  supportedAbis: string[];
  mediaPerformanceClass: number;
  isLowRamDevice: boolean;
  memoryClassMb: number;
  tier: HardwareTier;
}

export interface CheckSnapshot {
  reachable: boolean;
  sessionEpoch: string;
  lastHeartbeatAgeMs: number;
  checkedAtMs: number;
}

export interface BindingRecord {
  packageName: string;
  uid: number;
  boundAtElapsedMs: number;
  lastSeenElapsedMs: number;
  certMatchesSuite: boolean;
  deviceSlotId: string;
}

export interface RpcResponse {
  ok: boolean;
  command: string;
  errorCode: RpcErrorCode | null;
  message: string;
  deviceSlotId: string | null;
  hardwareInstallId: string | null;
  deviceLevel: DeviceLevelSnapshot | null;
  check: CheckSnapshot | null;
  fleetDevices: Record<string, string>;
  packages: string[];
  bindingsBySlot: Record<string, BindingRecord[]>;
  installSessionId: number | null;
}

export interface RpcEnvelope {
  deviceSlotId: string;
  hardwareInstallId: string;
  command: string;
  args: Record<string, string>;
  timestampMs: number;
  nonce: string;
  tier: HardwareTier;
  authToken: string;
}

export interface UpdateManifest {
  deviceId: string | null;
  sha256: string;
  versionCode: number;
}

export type LintSeverity = 'INFO' | 'WARN' | 'ERROR';

export interface LintIssue {
  line: number;
  severity: LintSeverity;
  code: string;
  message: string;
  command?: string;
}

export type ParsedCommandKind =
  | 'INFO_ALL_DEVICES'
  | 'INFO_DEVICE'
  | 'SCOPED_INFO'
  | 'SCOPED_DEVICE_SDK_GET'
  | 'SCOPED_DEVICE_LEVEL'
  | 'SCOPED_CHECK'
  | 'CONNECTED_SERVICES_GET'
  | 'DATABASE_READ'
  | 'DATABASE_WRITE'
  | 'DATABASE_SLICE'
  | 'UPDATE_UPLOAD'
  | 'UNKNOWN';

export interface ParsedCommand {
  line: number;
  raw: string;
  kind: ParsedCommandKind;
  commandName: string;
  deviceSlotId: string | null;
  args: Record<string, string>;
}

export interface CliParseResult {
  commands: ParsedCommand[];
  issues: LintIssue[];
  hasErrors: boolean;
}

export interface StagedUpdateRecord {
  deviceId: string | null;
  fileName: string;
  sizeBytes: number;
  sha256: string;
  versionCode: number;
  stagedPath: string;
  installSessionId: number | null;
  status: 'STAGED_LOCAL' | 'HANDOFF_PENDING_USER_ACTION' | 'CHECKSUM_REJECTED' | 'INSTALL_CONFIRMED';
  updatedAtMs: number;
}

export interface SignedRequestHeaders {
  Authorization?: string;
  'X-SuperCore-Timestamp': string;
  'X-SuperCore-Nonce': string;
  'X-SuperCore-Signature'?: string;
}
