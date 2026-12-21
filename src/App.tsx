/**
 * @license
 * SPDX-License-Identifier: Apache-2.0
 */

import {
  useEffect,
  useRef,
  useState,
  type ChangeEvent,
  type KeyboardEvent,
} from 'react';
import {
  applyGoogleLogout,
  applyGoogleSignIn,
  applyManualToken,
  createInitialAuthState,
  getActiveBearerToken,
  revertToGoogleToken,
  type AuthSessionState,
} from './core/authState.ts';
import { normalizeDeviceSlot, parseAndLintScript } from './core/cliParser.ts';
import { computeSha256Hex } from './core/crypto.ts';
import {
  fetchOwnerDeviceDoc,
  fetchOwnerDevices,
  fetchOwnerInstallEvents,
  FIREBASE_RUNTIME_INFO,
  refreshGoogleIdToken,
  signInWithGoogle,
  signOutGoogle,
  stageApkToFirebaseStorage,
  subscribeAuth,
  testFirestoreConnection,
} from './core/firebase.ts';
import {
  DEFAULT_RELAY_BASE_URL,
  SUPERCORE_APPLICATION_ID,
  SUPERCORE_NAMESPACE,
  SuperCoreLiveTransport,
  validateRelayUrl,
} from './core/transport.ts';
import type { HardwareTier, RpcResponse, StagedUpdateRecord } from './core/types.ts';

interface TerminalLogBlock {
  id: string;
  timestamp: string;
  prompt?: string;
  lines: string[];
  rawJson?: string | null;
}

const liveTransport = new SuperCoreLiveTransport();

function formatTime(ms = Date.now()): string {
  return new Date(ms).toISOString().slice(11, 23);
}

function formatRpcResponseLines(resp: RpcResponse): string[] {
  const lines: string[] = [];
  const tag = resp.ok
    ? '[OK]'
    : `[ERR: ${resp.errorCode ?? 'UPSTREAM_ERROR'}]`;

  lines.push(`${tag} ${resp.command}${resp.message ? ` - ${resp.message}` : ''}`);

  if (resp.deviceSlotId || resp.hardwareInstallId) {
    lines.push(
      `  deviceSlotId=${resp.deviceSlotId ?? 'null'} hardwareInstallId=${resp.hardwareInstallId ?? 'null'}`,
    );
    if (
      resp.deviceSlotId &&
      resp.hardwareInstallId &&
      resp.deviceSlotId === resp.hardwareInstallId
    ) {
      lines.push(
        `  [ERR: INVALID_SYNTAX] invariant violated: deviceSlotId == hardwareInstallId`,
      );
    }
  }

  const fleetEntries = Object.entries(resp.fleetDevices ?? {});
  if (fleetEntries.length > 0) {
    lines.push('  fleetDevices:');
    for (const [slot, hw] of fleetEntries) {
      const collision = slot === hw ? ' [ERR: slot == hardwareInstallId]' : '';
      lines.push(`    ${slot} -> ${hw}${collision}`);
    }
  }

  if (resp.deviceLevel) {
    const dl = resp.deviceLevel;
    lines.push('  deviceLevel:');
    lines.push(
      `    sdkInt=${dl.sdkInt} release=${dl.release} supportedAbis=[${dl.supportedAbis.join(', ')}]`,
    );
    lines.push(
      `    mediaPerformanceClass=${dl.mediaPerformanceClass} isLowRamDevice=${dl.isLowRamDevice} memoryClassMb=${dl.memoryClassMb}`,
    );
    lines.push(`    tier=${dl.tier}`);
  }

  if (resp.check) {
    const ch = resp.check;
    lines.push(
      `  check: reachable=${ch.reachable} sessionEpoch=${ch.sessionEpoch} lastHeartbeatAgeMs=${ch.lastHeartbeatAgeMs} checkedAtMs=${ch.checkedAtMs}`,
    );
  }

  const bindingGroups = Object.entries(resp.bindingsBySlot ?? {});
  if (bindingGroups.length > 0) {
    lines.push('  bindingsBySlot:');
    for (const [slot, records] of bindingGroups) {
      lines.push(`    [${slot}]`);
      for (const r of records) {
        lines.push(
          `      pkg=${r.packageName} uid=${r.uid} certMatchesSuite=${r.certMatchesSuite} boundAtElapsedMs=${r.boundAtElapsedMs} lastSeenElapsedMs=${r.lastSeenElapsedMs}`,
        );
      }
    }
  }

  if (resp.packages && resp.packages.length > 0) {
    lines.push(`  packages (${resp.packages.length}):`);
    for (const pkg of resp.packages) {
      lines.push(`    ${pkg}`);
    }
  }

  if (resp.installSessionId !== null) {
    lines.push(`  installSessionId=${resp.installSessionId}`);
  }

  return lines;
}

export default function App() {
  const [baseUrl, setBaseUrl] = useState<string>(DEFAULT_RELAY_BASE_URL);
  const [authState, setAuthState] = useState<AuthSessionState>(() =>
    createInitialAuthState(),
  );
  const [authReady, setAuthReady] = useState<boolean>(false);
  const [hmacSecret, setHmacSecret] = useState<string>('');
  const [activeSlot, setActiveSlot] = useState<string>('device_1');
  const [hardwareInstallId, setHardwareInstallId] = useState<string>('');
  const [rawMode, setRawMode] = useState<boolean>(false);
  const [stagedUpdate, setStagedUpdate] = useState<StagedUpdateRecord | null>(null);
  const [stagedFile, setStagedFile] = useState<File | null>(null);

  const [input, setInput] = useState<string>('');
  const [history, setHistory] = useState<string[]>([]);
  const [historyIndex, setHistoryIndex] = useState<number>(-1);
  const [isRunning, setIsRunning] = useState<boolean>(false);

  const [blocks, setBlocks] = useState<TerminalLogBlock[]>(() => [
    {
      id: 'boot',
      timestamp: formatTime(),
      lines: [
        `SuperCore v4 CLI [${SUPERCORE_APPLICATION_ID} / ${SUPERCORE_NAMESPACE}]`,
        `Firebase: ${FIREBASE_RUNTIME_INFO.projectId} | DB: ${FIREBASE_RUNTIME_INFO.firestoreDatabaseId} | Bucket: ${FIREBASE_RUNTIME_INFO.storageBucket}`,
        `Relay: ${DEFAULT_RELAY_BASE_URL} | Slot: device_1 | Raw JSON: off`,
        `Type "auth google" to sign in with Google, "help" for commands, or enter /supercore_* commands.`,
      ],
    },
  ]);

  const bottomRef = useRef<HTMLDivElement | null>(null);
  const textareaRef = useRef<HTMLTextAreaElement | null>(null);
  const fileInputRef = useRef<HTMLInputElement | null>(null);

  const appendBlock = (block: Omit<TerminalLogBlock, 'id' | 'timestamp'>) => {
    setBlocks((prev) => [
      ...prev,
      {
        id: `${Date.now()}-${Math.random().toString(16).slice(2, 8)}`,
        timestamp: formatTime(),
        ...block,
      },
    ]);
  };

  useEffect(() => {
    bottomRef.current?.scrollIntoView({ block: 'end' });
  }, [blocks]);

  useEffect(() => {
    let active = true;
    void testFirestoreConnection().then((res) => {
      if (active && res.offline) {
        appendBlock({
          lines: [`[ERR: UPSTREAM_ERROR] ${res.message}`],
        });
      }
    });

    const unsub = subscribeAuth((user) => {
      if (!active) return;
      setAuthReady(true);
      if (user) {
        void user
          .getIdToken(false)
          .then((idToken) => {
            if (!active) return;
            setAuthState((prev) =>
              applyGoogleSignIn(prev, {
                uid: user.uid,
                email: user.email,
                emailVerified: user.emailVerified,
                idToken,
              }),
            );
          })
          .catch((err) => {
            if (!active) return;
            appendBlock({
              lines: [
                `[ERR: UPSTREAM_ERROR] Firebase ID token fetch failed: ${
                  err instanceof Error ? err.message : String(err)
                }`,
              ],
            });
          });
      } else {
        setAuthState((prev) => applyGoogleLogout(prev));
      }
    });

    return () => {
      active = false;
      unsub();
    };
  }, []);

  const handleFileChange = async (e: ChangeEvent<HTMLInputElement>) => {
    const file = e.target.files?.[0];
    e.target.value = '';
    if (!file) return;

    try {
      const sha256 = await computeSha256Hex(file);
      const safeRaw = file.name.replace(/[^a-zA-Z0-9._-]/g, '_');
      const apkName = safeRaw.toLowerCase().endsWith('.apk')
        ? safeRaw
        : `${safeRaw}.apk`;
      const record: StagedUpdateRecord = {
        deviceId: activeSlot,
        fileName: apkName,
        sizeBytes: file.size,
        sha256,
        versionCode: 1,
        stagedPath: `updates/${activeSlot}/${apkName}`,
        installSessionId: null,
        status: 'STAGED_LOCAL',
        updatedAtMs: Date.now(),
      };
      setStagedFile(file);
      setStagedUpdate(record);
      appendBlock({
        lines: [
          `[OK] Local APK hashed (${apkName}, ${file.size} bytes)`,
          `sha256=${sha256}`,
          `Storage target: gs://${FIREBASE_RUNTIME_INFO.storageBucket}/updates/${activeSlot}/${apkName}`,
          `Run /supercore_update_upload=_${activeSlot.replace(/^device_/, '')} sha256=${sha256} versionCode=1 fileName=${apkName}`,
        ],
      });
    } catch (err) {
      appendBlock({
        lines: [
          `[ERR: INVALID_SYNTAX] Failed to compute SHA-256: ${
            err instanceof Error ? err.message : String(err)
          }`,
        ],
      });
    }
  };

  const resolveActiveToken = async (): Promise<string> => {
    let activeToken = getActiveBearerToken(authState);
    if (authState.tokenSource === 'google-auth') {
      try {
        const fresh = await refreshGoogleIdToken();
        if (fresh) {
          activeToken = fresh;
          setAuthState((prev) => ({ ...prev, googleIdToken: fresh }));
        }
      } catch {
        // Proceed with cached token or let relay return real 401
      }
    }
    return activeToken;
  };

  const handleAsyncBuiltin = async (trimmed: string): Promise<boolean> => {
    const parts = trimmed.split(/\s+/);
    const cmd = parts[0].toLowerCase();
    const sub = (parts[1] ?? '').toLowerCase();

    if (cmd === 'auth') {
      const promptLine = `SUPERCORE:\\${activeSlot}> ${trimmed}`;
      if (sub === 'google' || sub === 'login') {
        setIsRunning(true);
        try {
          const result = await signInWithGoogle();
          setAuthState((prev) => applyGoogleSignIn(prev, result));
          appendBlock({
            prompt: promptLine,
            lines: [
              `[OK] Google Sign-In succeeded`,
              `  uid=${result.uid}`,
              `  email=${result.email ?? 'null'} emailVerified=${result.emailVerified}`,
              `  authProvider=google.com tokenSource=google-auth`,
            ],
          });
        } catch (err) {
          appendBlock({
            prompt: promptLine,
            lines: [
              `[ERR: UPSTREAM_ERROR] Google Sign-In failed: ${
                err instanceof Error ? err.message : String(err)
              }`,
            ],
          });
        } finally {
          setIsRunning(false);
        }
        return true;
      }

      if (sub === 'logout' || sub === 'signout') {
        setIsRunning(true);
        try {
          await signOutGoogle();
          setAuthState((prev) => applyGoogleLogout(prev));
          appendBlock({
            prompt: promptLine,
            lines: ['[OK] Signed out of Google Auth; Google ID token cleared.'],
          });
        } catch (err) {
          appendBlock({
            prompt: promptLine,
            lines: [
              `[ERR: UPSTREAM_ERROR] Sign-out failed: ${
                err instanceof Error ? err.message : String(err)
              }`,
            ],
          });
        } finally {
          setIsRunning(false);
        }
        return true;
      }

      if (sub === 'refresh') {
        setIsRunning(true);
        try {
          const fresh = await refreshGoogleIdToken();
          if (!fresh) {
            appendBlock({
              prompt: promptLine,
              lines: ['[ERR: UPSTREAM_ERROR] Not signed in. Run "auth google" first.'],
            });
          } else {
            setAuthState((prev) => revertToGoogleToken({ ...prev, googleIdToken: fresh }));
            appendBlock({
              prompt: promptLine,
              lines: ['[OK] Refreshed Firebase ID token (tokenSource=google-auth).'],
            });
          }
        } catch (err) {
          appendBlock({
            prompt: promptLine,
            lines: [
              `[ERR: UPSTREAM_ERROR] Token refresh failed: ${
                err instanceof Error ? err.message : String(err)
              }`,
            ],
          });
        } finally {
          setIsRunning(false);
        }
        return true;
      }

      if (sub === 'status' || !sub) {
        appendBlock({
          prompt: promptLine,
          lines: [
            `authReady=${authReady}`,
            `uid=${authState.uid ?? '(signed out)'}`,
            `email=${authState.email ?? '(none)'} emailVerified=${authState.emailVerified}`,
            `authProvider=${authState.authProvider}`,
            `tokenSource=${authState.tokenSource}`,
          ],
        });
        return true;
      }

      appendBlock({
        prompt: promptLine,
        lines: ['[ERR: INVALID_SYNTAX] Usage: auth google | auth logout | auth status | auth refresh'],
      });
      return true;
    }

    if (cmd === 'whoami') {
      appendBlock({
        prompt: `SUPERCORE:\\${activeSlot}> ${trimmed}`,
        lines: [
          `uid=${authState.uid ?? '(signed out)'}`,
          `email=${authState.email ?? '(none)'} emailVerified=${authState.emailVerified}`,
          `authProvider=${authState.authProvider}`,
          `tokenSource=${authState.tokenSource}`,
          `projectId=${FIREBASE_RUNTIME_INFO.projectId}`,
          `firestoreDatabaseId=${FIREBASE_RUNTIME_INFO.firestoreDatabaseId}`,
        ],
      });
      return true;
    }

    if (cmd === 'verify') {
      const promptLine = `SUPERCORE:\\${activeSlot}> ${trimmed}`;
      setIsRunning(true);
      try {
        const activeToken = await resolveActiveToken();
        const res = await liveTransport.verifyEnvelope({
          baseUrl,
          authToken: activeToken,
          hmacSecret,
          deviceSlotId: activeSlot,
          hardwareInstallId,
        });
        appendBlock({
          prompt: promptLine,
          lines: [
            res.ok
              ? `[OK] POST ${res.url} (HTTP ${res.httpStatus})`
              : `[ERR: ${res.errorCode ?? 'UPSTREAM_ERROR'}] POST ${res.url ?? baseUrl} (HTTP ${res.httpStatus ?? 'network'})`,
            res.rawBody || '(empty response)',
          ],
          rawJson: rawMode && res.rawBody ? res.rawBody : null,
        });
      } finally {
        setIsRunning(false);
      }
      return true;
    }

    if (cmd === 'db') {
      const promptLine = `SUPERCORE:\\${activeSlot}> ${trimmed}`;
      if (!authState.uid) {
        appendBlock({
          prompt: promptLine,
          lines: ['[ERR: UPSTREAM_ERROR] Authentication required for Firestore reads. Run "auth google" first.'],
        });
        return true;
      }
      setIsRunning(true);
      try {
        if (sub === 'devices') {
          const docs = await fetchOwnerDevices(authState.uid);
          appendBlock({
            prompt: promptLine,
            lines: [
              `[OK] Firestore devices (${docs.length} ownerUid-scoped doc(s))`,
              ...docs.map((d) => `  ${JSON.stringify(d)}`),
            ],
            rawJson: rawMode ? JSON.stringify(docs, null, 2) : null,
          });
        } else if (sub === 'device') {
          const targetSlot = normalizeDeviceSlot(parts[2] ?? activeSlot);
          const docData = await fetchOwnerDeviceDoc(targetSlot);
          if (!docData) {
            appendBlock({
              prompt: promptLine,
              lines: [`[ERR: BINDING_UNAVAILABLE] devices/${targetSlot} not found in Firestore.`],
            });
          } else {
            const hw =
              typeof docData.hardwareInstallId === 'string'
                ? docData.hardwareInstallId
                : '';
            if (hw && hw !== targetSlot && targetSlot === activeSlot) {
              setHardwareInstallId(hw);
            }
            appendBlock({
              prompt: promptLine,
              lines: [
                `[OK] devices/${targetSlot}`,
                `  ${JSON.stringify(docData)}`,
              ],
              rawJson: rawMode ? JSON.stringify(docData, null, 2) : null,
            });
          }
        } else if (sub === 'events') {
          const docs = await fetchOwnerInstallEvents(authState.uid);
          appendBlock({
            prompt: promptLine,
            lines: [
              `[OK] Firestore installEvents (${docs.length} ownerUid-scoped doc(s))`,
              ...docs.map((d) => `  ${JSON.stringify(d)}`),
            ],
            rawJson: rawMode ? JSON.stringify(docs, null, 2) : null,
          });
        } else {
          appendBlock({
            prompt: promptLine,
            lines: ['[ERR: INVALID_SYNTAX] Usage: db devices | db device <slot> | db events'],
          });
        }
      } catch (err) {
        appendBlock({
          prompt: promptLine,
          lines: [
            `[ERR: UPSTREAM_ERROR] Firestore query error: ${
              err instanceof Error ? err.message : String(err)
            }`,
          ],
        });
      } finally {
        setIsRunning(false);
      }
      return true;
    }

    return false;
  };

  const handleSyncBuiltinCommand = (trimmed: string): boolean => {
    const parts = trimmed.split(/\s+/);
    const cmd = parts[0].toLowerCase();

    if (cmd === 'clear' || cmd === 'cls') {
      setBlocks([]);
      return true;
    }

    if (cmd === 'help') {
      appendBlock({
        prompt: `SUPERCORE:\\${activeSlot}> ${trimmed}`,
        lines: [
          'Built-in Auth, Firestore & Relay Commands:',
          '  auth google             Sign in via Google (Firebase Auth popup -> Bearer ID token)',
          '  auth logout             Sign out of Google Auth',
          '  auth status | whoami    Show uid, email, authProvider, and tokenSource',
          '  auth refresh            Force-refresh Firebase ID token and switch tokenSource=google-auth',
          '  db devices | db events  Read ownerUid-scoped Firestore devices / installEvents',
          '  db device <slot>        Read devices/{slot} and hydrate hardwareInstallId',
          '  verify                  Probe POST /api/rpc/verify with signed envelope headers',
          '  set url <https://...>   Set relay base URL (HTTPS required)',
          '  set token <bearer>      Manual Bearer override (or "set token clear" / "set token google")',
          '  set slot <device_1>     Set active deviceSlotId (normalized)',
          '  set hw <uuid>           Set hardwareInstallId (must != deviceSlotId)',
          '  set hmac <secret>       Set optional HMAC-SHA256 secret (or "clear")',
          '  raw on|off              Toggle raw JSON response blocks',
          '  apk                     Pick local .apk to compute SHA-256 (or "apk clear")',
          '  config | clear          Show active config / clear terminal output',
          'SuperCore v4 CLI Commands (POST /rpc):',
          '  /supercore_info_alldevices',
          '  /supercore_info_<device_id>',
          '  /supercore_<device_id> (block: supercore_info, supercore_devicesdk_get, supercore_device_level, supercore_check)',
          '  /supercore_connected_services_get[=_<device_id>]',
          '  /supercore_database_read | /supercore_database_<device_id>',
          '  /supercore_database_write package=<com.pkg.name>',
          '  /supercore_update_upload[=_<device_id>] [sha256=<64-hex>] [versionCode=<n>] [fileName=<name.apk>]',
        ],
      });
      return true;
    }

    if (cmd === 'config') {
      const activeToken = getActiveBearerToken(authState);
      appendBlock({
        prompt: `SUPERCORE:\\${activeSlot}> ${trimmed}`,
        lines: [
          `applicationId:       ${SUPERCORE_APPLICATION_ID}`,
          `namespace:           ${SUPERCORE_NAMESPACE}`,
          `firebaseProjectId:   ${FIREBASE_RUNTIME_INFO.projectId}`,
          `senderId:            ${FIREBASE_RUNTIME_INFO.messagingSenderId}`,
          `firestoreDatabaseId: ${FIREBASE_RUNTIME_INFO.firestoreDatabaseId}`,
          `storageBucket:       ${FIREBASE_RUNTIME_INFO.storageBucket}`,
          `uid:                 ${authState.uid ?? '(signed out)'}`,
          `email:               ${authState.email ?? '(none)'}`,
          `authProvider:        ${authState.authProvider}`,
          `tokenSource:         ${authState.tokenSource}`,
          `bearerToken:         ${activeToken ? `[set, ${activeToken.length} chars]` : '(unset)'}`,
          `url:                 ${baseUrl || '(unset)'}`,
          `slot:                ${activeSlot}`,
          `hw:                  ${hardwareInstallId || '(unset - resolved from devices/{slot} when signed in)'}`,
          `hmac:                ${hmacSecret ? `[set, ${hmacSecret.length} chars]` : '(unset)'}`,
          `raw:                 ${rawMode ? 'on' : 'off'}`,
          `apk:                 ${stagedUpdate ? `${stagedUpdate.fileName} (sha256=${stagedUpdate.sha256})` : '(none)'}`,
        ],
      });
      return true;
    }

    if (cmd === 'raw') {
      const arg = (parts[1] ?? '').toLowerCase();
      if (arg !== 'on' && arg !== 'off') {
        appendBlock({
          prompt: `SUPERCORE:\\${activeSlot}> ${trimmed}`,
          lines: ['[ERR: INVALID_SYNTAX] Usage: raw on | raw off'],
        });
        return true;
      }
      setRawMode(arg === 'on');
      appendBlock({
        prompt: `SUPERCORE:\\${activeSlot}> ${trimmed}`,
        lines: [`Raw JSON output: ${arg}`],
      });
      return true;
    }

    if (cmd === 'apk') {
      const arg = (parts[1] ?? '').toLowerCase();
      if (arg === 'clear') {
        setStagedUpdate(null);
        setStagedFile(null);
        appendBlock({
          prompt: `SUPERCORE:\\${activeSlot}> ${trimmed}`,
          lines: ['Cleared staged local APK file and digest.'],
        });
        return true;
      }
      appendBlock({
        prompt: `SUPERCORE:\\${activeSlot}> ${trimmed}`,
        lines: ['Opening local file selector for SHA-256 digest...'],
      });
      fileInputRef.current?.click();
      return true;
    }

    if (cmd === 'set' && parts.length >= 2) {
      const key = parts[1].toLowerCase();
      const val = trimmed.slice(trimmed.indexOf(parts[1]) + parts[1].length).trim();

      if (key === 'url') {
        if (!val || val === 'clear') {
          setBaseUrl('');
          appendBlock({
            prompt: `SUPERCORE:\\${activeSlot}> ${trimmed}`,
            lines: ['Relay URL cleared (unset).'],
          });
          return true;
        }
        const check = validateRelayUrl(val);
        if (!check.ok) {
          appendBlock({
            prompt: `SUPERCORE:\\${activeSlot}> ${trimmed}`,
            lines: [`[ERR: UPSTREAM_ERROR] ${check.error}`],
          });
          return true;
        }
        setBaseUrl(check.normalizedUrl);
        appendBlock({
          prompt: `SUPERCORE:\\${activeSlot}> ${trimmed}`,
          lines: [`Relay URL set to ${check.normalizedUrl}`],
        });
        return true;
      }

      if (key === 'token') {
        if (!val || val === 'clear' || val === 'google') {
          setAuthState((prev) => applyManualToken(prev, null));
          appendBlock({
            prompt: `SUPERCORE:\\${activeSlot}> set token (${val || 'clear'})`,
            lines: [
              authState.googleIdToken
                ? 'Manual token cleared; reverted to active google-auth ID token.'
                : 'Manual token cleared (tokenSource=none).',
            ],
          });
          return true;
        }
        setAuthState((prev) => applyManualToken(prev, val));
        appendBlock({
          prompt: `SUPERCORE:\\${activeSlot}> set token ********`,
          lines: [`Manual Bearer override set (${val.length} chars, tokenSource=manual).`],
        });
        return true;
      }

      if (key === 'hmac') {
        if (!val || val === 'clear') {
          setHmacSecret('');
          appendBlock({
            prompt: `SUPERCORE:\\${activeSlot}> set hmac (cleared)`,
            lines: ['HMAC-SHA256 secret cleared.'],
          });
          return true;
        }
        setHmacSecret(val);
        appendBlock({
          prompt: `SUPERCORE:\\${activeSlot}> set hmac ********`,
          lines: [`HMAC-SHA256 secret updated (${val.length} chars, in-memory).`],
        });
        return true;
      }

      if (key === 'slot') {
        const normalized = normalizeDeviceSlot(val);
        if (!normalized) {
          appendBlock({
            prompt: `SUPERCORE:\\${activeSlot}> ${trimmed}`,
            lines: ['[ERR: INVALID_SYNTAX] Usage: set slot <device_1>'],
          });
          return true;
        }
        if (hardwareInstallId && normalized === hardwareInstallId) {
          appendBlock({
            prompt: `SUPERCORE:\\${activeSlot}> ${trimmed}`,
            lines: [
              `[ERR: INVALID_SYNTAX] Invariant violated: deviceSlotId (${normalized}) must not equal hardwareInstallId (${hardwareInstallId}).`,
            ],
          });
          return true;
        }
        setActiveSlot(normalized);
        appendBlock({
          prompt: `SUPERCORE:\\${activeSlot}> ${trimmed}`,
          lines: [`Active deviceSlotId set to ${normalized}`],
        });
        return true;
      }

      if (key === 'hw') {
        if (!val || val === 'clear') {
          setHardwareInstallId('');
          appendBlock({
            prompt: `SUPERCORE:\\${activeSlot}> ${trimmed}`,
            lines: ['hardwareInstallId cleared.'],
          });
          return true;
        }
        if (val === activeSlot) {
          appendBlock({
            prompt: `SUPERCORE:\\${activeSlot}> ${trimmed}`,
            lines: [
              `[ERR: INVALID_SYNTAX] Invariant violated: hardwareInstallId (${val}) must not equal deviceSlotId (${activeSlot}).`,
            ],
          });
          return true;
        }
        setHardwareInstallId(val);
        appendBlock({
          prompt: `SUPERCORE:\\${activeSlot}> ${trimmed}`,
          lines: [`hardwareInstallId set to ${val}`],
        });
        return true;
      }

      appendBlock({
        prompt: `SUPERCORE:\\${activeSlot}> ${trimmed}`,
        lines: [`[ERR: INVALID_SYNTAX] Unknown config key "${key}". Use url, token, slot, hw, or hmac.`],
      });
      return true;
    }

    return false;
  };

  const runInput = async (rawText: string) => {
    const trimmed = rawText.trim();
    if (!trimmed || isRunning) return;

    setHistory((prev) =>
      prev[prev.length - 1] === rawText ? prev : [...prev, rawText],
    );
    setHistoryIndex(-1);
    setInput('');

    if (!trimmed.includes('\n')) {
      if (handleSyncBuiltinCommand(trimmed)) return;
      if (await handleAsyncBuiltin(trimmed)) return;
    }

    setIsRunning(true);
    const promptHeader = `SUPERCORE:\\${activeSlot}> ${trimmed}`;

    try {
      const activeToken = await resolveActiveToken();

      let resolvedHwId = hardwareInstallId;
      let resolvedTier: HardwareTier = 'UNKNOWN';

      // If hardwareInstallId is unset and operator is signed in, attempt live Firestore lookup on devices/{activeSlot}
      if (!resolvedHwId && authState.uid) {
        try {
          const devDoc = await fetchOwnerDeviceDoc(activeSlot);
          if (devDoc && typeof devDoc.hardwareInstallId === 'string') {
            resolvedHwId = devDoc.hardwareInstallId;
            setHardwareInstallId(resolvedHwId);
          }
          if (
            devDoc &&
            (devDoc.tier === 'LOW' ||
              devDoc.tier === 'MID' ||
              devDoc.tier === 'HIGH' ||
              devDoc.tier === 'UNKNOWN')
          ) {
            resolvedTier = devDoc.tier;
          }
        } catch {
          // Non-fatal; proceed to relay or surface real relay response
        }
      }

      const preParse = parseAndLintScript(trimmed, {
        activeSlot,
        hardwareInstallIdBySlot: resolvedHwId ? { [activeSlot]: resolvedHwId } : {},
        stagedUpdate,
      });

      const extraLogs: string[] = [];
      let storageStagingResult: {
        storagePath: string;
        fileName: string;
        downloadUrl: string;
      } | null = null;

      const uploadCmd = preParse.commands.find((c) => c.kind === 'UPDATE_UPLOAD');
      if (!preParse.hasErrors && uploadCmd && stagedFile && stagedUpdate) {
        if (!authState.uid) {
          appendBlock({
            prompt: promptHeader,
            lines: [
              '[ERR: UPSTREAM_ERROR] Firebase Auth sign-in ("auth google") required before staging .apk to Storage /updates/{deviceSlotId}/{fileName}.apk',
            ],
          });
          return;
        }
        try {
          const targetSlot = uploadCmd.deviceSlotId ?? activeSlot;
          const ver = Number.parseInt(
            uploadCmd.args.versionCode ?? String(stagedUpdate.versionCode),
            10,
          );
          const versionCode = Number.isFinite(ver) ? ver : 1;

          storageStagingResult = await stageApkToFirebaseStorage({
            deviceSlotId: targetSlot,
            file: stagedFile,
            sha256: stagedUpdate.sha256,
            versionCode,
            ownerUid: authState.uid,
          });
          extraLogs.push(
            `[OK] Staged APK to Storage: ${storageStagingResult.storagePath}`,
          );

          // Notify POST /api/updates/stage with UpdateManifest
          const stageRes = await liveTransport.stageUpdateManifest(
            {
              deviceId: targetSlot,
              sha256: stagedUpdate.sha256,
              versionCode,
              fileName: storageStagingResult.fileName,
              storagePath: storageStagingResult.storagePath,
            },
            {
              baseUrl,
              authToken: activeToken,
              hmacSecret,
            },
          );
          extraLogs.push(
            stageRes.ok
              ? `[OK] POST /api/updates/stage (HTTP ${stageRes.httpStatus})`
              : `[WARN] POST /api/updates/stage returned ${
                  stageRes.httpStatus ?? 'network error'
                }: ${stageRes.rawBody}`,
          );
        } catch (err) {
          appendBlock({
            prompt: promptHeader,
            lines: [
              `[ERR: UPSTREAM_ERROR] Firebase Storage upload failed: ${
                err instanceof Error ? err.message : String(err)
              }`,
            ],
          });
          return;
        }
      }

      const result = await liveTransport.executeScript(trimmed, {
        baseUrl,
        authToken: activeToken,
        hmacSecret,
        deviceSlotId: activeSlot,
        hardwareInstallId: resolvedHwId,
        tier: resolvedTier,
        stagedUpdate,
        storageStagingResult,
      });

      const outLines: string[] = [...extraLogs];

      for (const issue of result.lintIssues) {
        if (issue.severity === 'WARN' || issue.severity === 'INFO') {
          outLines.push(`[${issue.severity} L${issue.line}] ${issue.code}: ${issue.message}`);
        }
      }

      for (const resp of result.responses) {
        outLines.push(...formatRpcResponseLines(resp));
      }

      let rawJson: string | null = null;
      if (rawMode) {
        rawJson =
          result.rawResponseBodies.length > 0
            ? result.rawResponseBodies.join('\n')
            : JSON.stringify(result.responses, null, 2);
      }

      appendBlock({
        prompt: promptHeader,
        lines: outLines,
        rawJson,
      });
    } finally {
      setIsRunning(false);
    }
  };

  const handleKeyDown = (e: KeyboardEvent<HTMLTextAreaElement>) => {
    const isMultiline = input.includes('\n');

    if (e.key === 'Enter' && (e.ctrlKey || e.metaKey)) {
      e.preventDefault();
      void runInput(input);
      return;
    }

    if (e.key === 'Enter' && !e.shiftKey && !isMultiline) {
      e.preventDefault();
      void runInput(input);
      return;
    }

    if (e.key === 'ArrowUp' && !isMultiline && history.length > 0) {
      e.preventDefault();
      const nextIdx =
        historyIndex === -1 ? history.length - 1 : Math.max(0, historyIndex - 1);
      setHistoryIndex(nextIdx);
      setInput(history[nextIdx]);
      return;
    }

    if (e.key === 'ArrowDown' && !isMultiline && historyIndex !== -1) {
      e.preventDefault();
      if (historyIndex >= history.length - 1) {
        setHistoryIndex(-1);
        setInput('');
      } else {
        const nextIdx = historyIndex + 1;
        setHistoryIndex(nextIdx);
        setInput(history[nextIdx]);
      }
    }
  };

  const lineCount = Math.max(1, input.split('\n').length);

  return (
    <div
      className="min-h-screen bg-[#000000] text-[#FFFFFF] p-4 text-[13px] leading-[1.5] cursor-text"
      onClick={() => {
        const sel = window.getSelection();
        if (!sel || sel.toString().length === 0) {
          textareaRef.current?.focus();
        }
      }}
    >
      <input
        ref={fileInputRef}
        type="file"
        accept=".apk,.bin,.zip"
        onChange={handleFileChange}
        className="hidden"
      />

      <div className="space-y-3">
        {blocks.map((block) => (
          <div key={block.id} className="space-y-0.5">
            {block.prompt && (
              <div className="whitespace-pre-wrap break-all">
                <span className="text-[#A0A0A0] mr-2">[{block.timestamp}]</span>
                <span>{block.prompt}</span>
              </div>
            )}
            {block.lines.map((line, i) => (
              <div key={i} className="whitespace-pre-wrap break-all">
                {line}
              </div>
            ))}
            {block.rawJson && (
              <pre className="mt-1 border border-[#A0A0A0] bg-[#000000] p-2 text-[#FFFFFF] whitespace-pre-wrap break-all overflow-x-auto">
                {block.rawJson}
              </pre>
            )}
          </div>
        ))}
      </div>

      <div className="mt-3 flex items-start gap-2">
        <span className="whitespace-nowrap shrink-0 select-none">
          SUPERCORE:\{activeSlot}&gt;
        </span>
        <div className="flex-1 min-w-0">
          <textarea
            ref={textareaRef}
            aria-label="SuperCore CLI input"
            autoFocus
            rows={lineCount}
            value={input}
            onChange={(e) => setInput(e.target.value)}
            onKeyDown={handleKeyDown}
            disabled={isRunning}
            spellCheck={false}
            autoCapitalize="off"
            autoCorrect="off"
            placeholder={isRunning ? 'executing...' : ''}
            className="w-full resize-none bg-[#000000] text-[#FFFFFF] placeholder-[#A0A0A0] focus:outline-none p-0 m-0 border-0 leading-[1.5]"
          />
          {input.includes('\n') && (
            <div className="text-[#A0A0A0] text-[12px]">
              [multi-line buffer: press Ctrl+Enter to execute]
            </div>
          )}
        </div>
      </div>

      <div ref={bottomRef} />
    </div>
  );
}
