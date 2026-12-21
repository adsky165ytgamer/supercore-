import type {
  CliParseResult,
  LintIssue,
  ParsedCommand,
  StagedUpdateRecord,
} from './types.ts';

export const ANDROID_PACKAGE_REGEX = /^[a-zA-Z][a-zA-Z0-9_]*(\.[a-zA-Z0-9_]+)+$/;
export const SHA256_HEX_REGEX = /^[a-f0-9]{64}$/;

const SCOPED_COMMANDS = new Set([
  'supercore_info',
  'supercore_devicesdk_get',
  'supercore_device_level',
  'supercore_check',
]);

/**
 * Mirrors Android SuperCoreCliParser slot normalization:
 * - Strip leading underscores
 * - Map devices_<x> -> device_<x>
 * - Keep device_<x>
 * - Prefix bare tokens (e.g. "1" -> "device_1")
 */
export function normalizeDeviceSlot(raw: string): string {
  const stripped = raw.trim().replace(/^_+/, '');
  if (!stripped) {
    return '';
  }
  if (stripped.startsWith('devices_')) {
    const suffix = stripped.slice('devices_'.length);
    return suffix ? `device_${suffix}` : '';
  }
  if (stripped.startsWith('device_')) {
    const suffix = stripped.slice('device_'.length);
    return suffix ? `device_${suffix}` : '';
  }
  return `device_${stripped}`;
}

export function validatePackageName(pkg: string): boolean {
  return ANDROID_PACKAGE_REGEX.test(pkg.trim());
}

export function validateSha256Hex(hash: string): boolean {
  return SHA256_HEX_REGEX.test(hash.trim());
}

export function validateSlotIdentityPair(
  deviceSlotId: string,
  hardwareInstallId: string,
): boolean {
  const slot = deviceSlotId.trim();
  const hw = hardwareInstallId.trim();
  return Boolean(slot && hw && slot !== hw);
}

function parseKeyValueTokens(tokens: string[]): Record<string, string> {
  const args: Record<string, string> = {};
  for (const token of tokens) {
    const eqIdx = token.indexOf('=');
    if (eqIdx > 0) {
      const key = token.slice(0, eqIdx).trim();
      const value = token.slice(eqIdx + 1).trim();
      if (key) {
        args[key] = value;
      }
    }
  }
  return args;
}

export interface LinterContext {
  activeSlot?: string;
  hardwareInstallIdBySlot?: Record<string, string>;
  stagedUpdate?: StagedUpdateRecord | null;
}

export function parseAndLintScript(
  script: string,
  context: LinterContext = {},
): CliParseResult {
  const lines = script.split(/\r?\n/);
  const commands: ParsedCommand[] = [];
  const issues: LintIssue[] = [];

  let activeBlockSlot: string | null = null;
  let activeBlockLine: number | null = null;
  let activeBlockCount = 0;

  const closeActiveBlock = () => {
    if (activeBlockSlot && activeBlockCount === 0 && activeBlockLine !== null) {
      issues.push({
        line: activeBlockLine,
        severity: 'WARN',
        code: 'EMPTY_SCOPED_BLOCK',
        message: `Scoped block for ${activeBlockSlot} had no inner commands before closing.`,
      });
    }
    activeBlockSlot = null;
    activeBlockLine = null;
    activeBlockCount = 0;
  };

  for (let i = 0; i < lines.length; i++) {
    const lineNum = i + 1;
    const rawLine = lines[i];
    const trimmed = rawLine.trim();

    if (!trimmed) {
      closeActiveBlock();
      continue;
    }

    if (trimmed.startsWith('#')) {
      continue;
    }

    // Critical parity rule: exact `/supercore_device_level` inside a block must NOT open a new block;
    // it routes as a scoped command.
    const firstToken = trimmed.split(/\s+/)[0];
    const normalizedNoSlash = firstToken.startsWith('/') ? firstToken.slice(1) : firstToken;

    if (activeBlockSlot && SCOPED_COMMANDS.has(normalizedNoSlash)) {
      activeBlockCount += 1;
      const tokens = trimmed.split(/\s+/);
      const args = parseKeyValueTokens(tokens.slice(1));

      let kind: ParsedCommand['kind'] = 'UNKNOWN';
      if (normalizedNoSlash === 'supercore_info') kind = 'SCOPED_INFO';
      else if (normalizedNoSlash === 'supercore_devicesdk_get') kind = 'SCOPED_DEVICE_SDK_GET';
      else if (normalizedNoSlash === 'supercore_device_level') kind = 'SCOPED_DEVICE_LEVEL';
      else if (normalizedNoSlash === 'supercore_check') kind = 'SCOPED_CHECK';

      commands.push({
        line: lineNum,
        raw: trimmed,
        kind,
        commandName: normalizedNoSlash,
        deviceSlotId: activeBlockSlot,
        args,
      });
      continue;
    }

    // Outside a block, `/supercore_device_level` or bare scoped commands must NOT open a block.
    if (!activeBlockSlot && SCOPED_COMMANDS.has(normalizedNoSlash)) {
      issues.push({
        line: lineNum,
        severity: 'ERROR',
        code: 'MISSING_DEVICE_SCOPE',
        command: firstToken,
        message: `${firstToken} requires an active /supercore_<device_id> scoped block and does not open a block on its own.`,
      });
      commands.push({
        line: lineNum,
        raw: trimmed,
        kind: 'UNKNOWN',
        commandName: normalizedNoSlash,
        deviceSlotId: null,
        args: {},
      });
      continue;
    }

    // Any top-level `/` command closes a prior scoped block
    if (trimmed.startsWith('/')) {
      closeActiveBlock();
    } else if (activeBlockSlot) {
      // Unrecognized indented/inner line inside a block
      issues.push({
        line: lineNum,
        severity: 'ERROR',
        code: 'INVALID_SCOPED_COMMAND',
        command: trimmed,
        message: `Unrecognized scoped command "${trimmed}" inside ${activeBlockSlot} block. Allowed: supercore_info, supercore_devicesdk_get, supercore_device_level, supercore_check.`,
      });
      commands.push({
        line: lineNum,
        raw: trimmed,
        kind: 'UNKNOWN',
        commandName: trimmed,
        deviceSlotId: activeBlockSlot,
        args: {},
      });
      continue;
    } else {
      issues.push({
        line: lineNum,
        severity: 'ERROR',
        code: 'INVALID_SYNTAX',
        command: trimmed,
        message: `Top-level commands must begin with "/" (received "${trimmed}").`,
      });
      commands.push({
        line: lineNum,
        raw: trimmed,
        kind: 'UNKNOWN',
        commandName: trimmed,
        deviceSlotId: null,
        args: {},
      });
      continue;
    }

    // Parse top-level `/` commands
    const tokens = trimmed.split(/\s+/);
    const cmdToken = tokens[0];
    const restTokens = tokens.slice(1);
    const inlineArgs = parseKeyValueTokens(restTokens);

    // 1. /supercore_info_alldevices
    if (cmdToken === '/supercore_info_alldevices') {
      commands.push({
        line: lineNum,
        raw: trimmed,
        kind: 'INFO_ALL_DEVICES',
        commandName: 'supercore_info_alldevices',
        deviceSlotId: null,
        args: inlineArgs,
      });
      continue;
    }

    // 2. /supercore_info_<device_id>
    if (cmdToken.startsWith('/supercore_info_')) {
      const rawSlot = cmdToken.slice('/supercore_info_'.length);
      const slot = normalizeDeviceSlot(rawSlot);
      if (!slot) {
        issues.push({
          line: lineNum,
          severity: 'ERROR',
          code: 'INVALID_SLOT',
          command: cmdToken,
          message: `Invalid device slot in "${cmdToken}".`,
        });
      }
      commands.push({
        line: lineNum,
        raw: trimmed,
        kind: 'INFO_DEVICE',
        commandName: 'supercore_info_device',
        deviceSlotId: slot || null,
        args: inlineArgs,
      });
      continue;
    }

    // 3. /supercore_connected_services_get[=[_]<device_id>]
    if (
      cmdToken === '/supercore_connected_services_get' ||
      cmdToken.startsWith('/supercore_connected_services_get=')
    ) {
      let targetSlot: string | null = null;
      if (cmdToken.startsWith('/supercore_connected_services_get=')) {
        const suffix = cmdToken.slice('/supercore_connected_services_get='.length);
        if (suffix.trim()) {
          targetSlot = normalizeDeviceSlot(suffix);
          if (!targetSlot) {
            issues.push({
              line: lineNum,
              severity: 'ERROR',
              code: 'INVALID_SLOT',
              command: cmdToken,
              message: `Invalid target slot "${suffix}" on ${cmdToken}.`,
            });
          }
        }
      }
      commands.push({
        line: lineNum,
        raw: trimmed,
        kind: 'CONNECTED_SERVICES_GET',
        commandName: 'supercore_connected_services_get',
        deviceSlotId: targetSlot,
        args: inlineArgs,
      });
      continue;
    }

    // 4. /supercore_database_read
    if (cmdToken === '/supercore_database_read') {
      commands.push({
        line: lineNum,
        raw: trimmed,
        kind: 'DATABASE_READ',
        commandName: 'supercore_database_read',
        deviceSlotId: null,
        args: inlineArgs,
      });
      continue;
    }

    // 5. /supercore_database_write (inline or next-line package= / pkg=)
    if (cmdToken === '/supercore_database_write') {
      const mergedArgs: Record<string, string> = { ...inlineArgs };
      if (!mergedArgs.package && !mergedArgs.pkg && i + 1 < lines.length) {
        const nextTrimmed = lines[i + 1].trim();
        if (nextTrimmed && !nextTrimmed.startsWith('/')) {
          const nextArgs = parseKeyValueTokens(nextTrimmed.split(/\s+/));
          if (nextArgs.package || nextArgs.pkg) {
            Object.assign(mergedArgs, nextArgs);
            i += 1; // consume next-line key=val
          }
        }
      }

      const pkgValue = (mergedArgs.package ?? mergedArgs.pkg ?? '').trim();
      if (!pkgValue) {
        issues.push({
          line: lineNum,
          severity: 'ERROR',
          code: 'MISSING_PACKAGE_ARG',
          command: cmdToken,
          message:
            '/supercore_database_write requires package=<com.example.app> or pkg=<com.example.app> (inline or next line). Note: CommandRouter silently drops malformed args before routing.',
        });
      } else if (!validatePackageName(pkgValue)) {
        issues.push({
          line: lineNum,
          severity: 'ERROR',
          code: 'INVALID_PACKAGE_NAME',
          command: cmdToken,
          message: `Package "${pkgValue}" fails Android package regex ^[a-zA-Z][a-zA-Z0-9_]*(\\.[a-zA-Z0-9_]+)+$. CommandRouter drops malformed args silently before routing.`,
        });
      }

      issues.push({
        line: lineNum,
        severity: 'WARN',
        code: 'LOCAL_SLOT_WRITE_LINKING',
        command: cmdToken,
        message:
          'Component gap: CommandRouter links /supercore_database_write writes to the device local slot rather than an explicit target slot.',
      });

      commands.push({
        line: lineNum,
        raw: trimmed,
        kind: 'DATABASE_WRITE',
        commandName: 'supercore_database_write',
        deviceSlotId: context.activeSlot ? normalizeDeviceSlot(context.activeSlot) : null,
        args: mergedArgs,
      });
      continue;
    }

    // 6. /supercore_database_<device_id>
    if (cmdToken.startsWith('/supercore_database_')) {
      const rawSlot = cmdToken.slice('/supercore_database_'.length);
      const slot = normalizeDeviceSlot(rawSlot);
      if (!slot) {
        issues.push({
          line: lineNum,
          severity: 'ERROR',
          code: 'INVALID_SLOT',
          command: cmdToken,
          message: `Invalid device slice slot "${rawSlot}" on ${cmdToken}.`,
        });
      }
      commands.push({
        line: lineNum,
        raw: trimmed,
        kind: 'DATABASE_SLICE',
        commandName: 'supercore_database_slice',
        deviceSlotId: slot || null,
        args: inlineArgs,
      });
      continue;
    }

    // 7. /supercore_update_upload[=[_]<device_id>]
    if (
      cmdToken === '/supercore_update_upload' ||
      cmdToken.startsWith('/supercore_update_upload=')
    ) {
      let targetSlot: string | null = null;
      if (cmdToken.startsWith('/supercore_update_upload=')) {
        const suffix = cmdToken.slice('/supercore_update_upload='.length);
        if (suffix.trim()) {
          targetSlot = normalizeDeviceSlot(suffix);
          if (!targetSlot) {
            issues.push({
              line: lineNum,
              severity: 'ERROR',
              code: 'INVALID_SLOT',
              command: cmdToken,
              message: `Invalid target slot "${suffix}" on ${cmdToken}.`,
            });
          }
        }
      }

      const mergedArgs: Record<string, string> = { ...inlineArgs };
      // Consume continuation lines with sha256= or versionCode=
      while (i + 1 < lines.length) {
        const nextTrimmed = lines[i + 1].trim();
        if (!nextTrimmed || nextTrimmed.startsWith('/')) break;
        const nextTokens = nextTrimmed.split(/\s+/);
        const nextArgs = parseKeyValueTokens(nextTokens);
        if (
          nextArgs.sha256 !== undefined ||
          nextArgs.versionCode !== undefined ||
          nextArgs.fileName !== undefined ||
          nextArgs.storagePath !== undefined
        ) {
          Object.assign(mergedArgs, nextArgs);
          i += 1;
        } else {
          break;
        }
      }

      const providedSha = mergedArgs.sha256?.trim();
      const stagedSha = context.stagedUpdate?.sha256?.trim().toLowerCase();

      if (providedSha) {
        if (!validateSha256Hex(providedSha)) {
          issues.push({
            line: lineNum,
            severity: 'ERROR',
            code: 'INVALID_SHA256_FORMAT',
            command: cmdToken,
            message: `sha256="${providedSha}" must match lowercase 64-char hex ^[a-f0-9]{64}$.`,
          });
        } else if (stagedSha && providedSha !== stagedSha) {
          issues.push({
            line: lineNum,
            severity: 'ERROR',
            code: 'CHECKSUM_MISMATCH',
            command: cmdToken,
            message: `Preflight CHECKSUM_MISMATCH: CLI sha256 (${providedSha.slice(0, 12)}…) differs from staged APK digest (${stagedSha.slice(0, 12)}…).`,
          });
        }
      } else if (stagedSha) {
        mergedArgs.sha256 = stagedSha;
        issues.push({
          line: lineNum,
          severity: 'INFO',
          code: 'STAGED_SHA256_ATTACHED',
          command: cmdToken,
          message: `Using staged APK SHA-256 (${stagedSha.slice(0, 12)}…) from local staging buffer.`,
        });
      } else {
        issues.push({
          line: lineNum,
          severity: 'WARN',
          code: 'MISSING_SHA256_AND_APK',
          command: cmdToken,
          message:
            'No sha256= argument or staged .apk file attached. Select an .apk in the staging inspector or supply sha256=<64-hex>.',
        });
      }

      if (mergedArgs.versionCode !== undefined || context.stagedUpdate?.versionCode) {
        if (
          mergedArgs.versionCode !== undefined &&
          !/^\d+$/.test(mergedArgs.versionCode.trim())
        ) {
          issues.push({
            line: lineNum,
            severity: 'ERROR',
            code: 'INVALID_VERSION_CODE',
            command: cmdToken,
            message: `versionCode="${mergedArgs.versionCode}" must be a positive integer.`,
          });
        }
        issues.push({
          line: lineNum,
          severity: 'WARN',
          code: 'VERSION_CODE_NOT_ENFORCED',
          command: cmdToken,
          message:
            'Component gap: CommandRouter currently parses versionCode without enforcing downgrade/monotonic checks on Android.',
        });
      }

      commands.push({
        line: lineNum,
        raw: trimmed,
        kind: 'UPDATE_UPLOAD',
        commandName: 'supercore_update_upload',
        deviceSlotId: targetSlot,
        args: mergedArgs,
      });
      continue;
    }

    // 8. /supercore_<device_id> -> opens a scoped block (excluding /supercore_device_level handled above)
    if (cmdToken.startsWith('/supercore_') && cmdToken.length > '/supercore_'.length) {
      const rawSlot = cmdToken.slice('/supercore_'.length);
      const normalizedSlot = normalizeDeviceSlot(rawSlot);
      if (!normalizedSlot) {
        issues.push({
          line: lineNum,
          severity: 'ERROR',
          code: 'INVALID_SLOT',
          command: cmdToken,
          message: `Cannot normalize device slot from "${cmdToken}".`,
        });
        continue;
      }

      const knownHw = context.hardwareInstallIdBySlot?.[normalizedSlot];
      if (knownHw && !validateSlotIdentityPair(normalizedSlot, knownHw)) {
        issues.push({
          line: lineNum,
          severity: 'ERROR',
          code: 'SLOT_HARDWARE_COLLISION',
          command: cmdToken,
          message: `Invariant violation: deviceSlotId (${normalizedSlot}) must never equal hardwareInstallId (${knownHw}).`,
        });
      }

      activeBlockSlot = normalizedSlot;
      activeBlockLine = lineNum;
      activeBlockCount = 0;
      continue;
    }

    // Fallback unknown command
    issues.push({
      line: lineNum,
      severity: 'ERROR',
      code: 'UNKNOWN_COMMAND',
      command: cmdToken,
      message: `Unrecognized SuperCore command "${cmdToken}".`,
    });
    commands.push({
      line: lineNum,
      raw: trimmed,
      kind: 'UNKNOWN',
      commandName: cmdToken.replace(/^\//, ''),
      deviceSlotId: null,
      args: inlineArgs,
    });
  }

  closeActiveBlock();

  return {
    commands,
    issues,
    hasErrors: issues.some((issue) => issue.severity === 'ERROR'),
  };
}
