import assert from 'node:assert/strict';
import test from 'node:test';
import {
  applyGoogleLogout,
  applyGoogleSignIn,
  applyManualToken,
  createInitialAuthState,
  getActiveBearerToken,
  revertToGoogleToken,
} from '../src/core/authState.ts';
import {
  normalizeDeviceSlot,
  parseAndLintScript,
  validatePackageName,
  validateSha256Hex,
  validateSlotIdentityPair,
} from '../src/core/cliParser.ts';
import {
  computeSha256Hex,
  MAX_TIMESTAMP_SKEW_MS,
  NonceTracker,
  signHmacSha256,
  verifyHmacSha256,
} from '../src/core/crypto.ts';
import {
  buildRpcEnvelopes,
  resolveRelayRoute,
  SuperCoreLiveTransport,
  validateRelayUrl,
} from '../src/core/transport.ts';
import type { RpcResponse } from '../src/core/types.ts';

test('normalizeDeviceSlot normalizes bare, underscore, and plural tokens', () => {
  assert.equal(normalizeDeviceSlot('1'), 'device_1');
  assert.equal(normalizeDeviceSlot('_1'), 'device_1');
  assert.equal(normalizeDeviceSlot('devices_1'), 'device_1');
  assert.equal(normalizeDeviceSlot('device_1'), 'device_1');
  assert.equal(normalizeDeviceSlot('__devices_alpha'), 'device_alpha');
  assert.equal(normalizeDeviceSlot('   '), '');
});

test('Google Auth token attachment, manual override, refresh, and logout state transitions', () => {
  let state = createInitialAuthState();
  assert.equal(state.tokenSource, 'none');
  assert.equal(getActiveBearerToken(state), '');

  state = applyGoogleSignIn(state, {
    uid: 'uid-operator-1',
    email: 'operator@example.com',
    emailVerified: true,
    idToken: 'firebase-id-token-abc',
  });
  assert.equal(state.uid, 'uid-operator-1');
  assert.equal(state.email, 'operator@example.com');
  assert.equal(state.authProvider, 'google.com');
  assert.equal(state.tokenSource, 'google-auth');
  assert.equal(getActiveBearerToken(state), 'firebase-id-token-abc');

  state = applyManualToken(state, 'break-glass-token');
  assert.equal(state.tokenSource, 'manual');
  assert.equal(getActiveBearerToken(state), 'break-glass-token');

  state = revertToGoogleToken(state);
  assert.equal(state.tokenSource, 'google-auth');
  assert.equal(getActiveBearerToken(state), 'firebase-id-token-abc');

  state = applyGoogleLogout(state);
  assert.equal(state.uid, null);
  assert.equal(state.email, null);
  assert.equal(state.authProvider, 'none');
  assert.equal(state.tokenSource, 'none');
  assert.equal(getActiveBearerToken(state), '');
});

test('Command-to-RpcEnvelope mapping across all /supercore_* commands and update fileName/storagePath', () => {
  const tracker = new NonceTracker(MAX_TIMESTAMP_SKEW_MS);
  const sha = 'a'.repeat(64);
  const script = `/supercore_info_alldevices
/supercore_info_2
/supercore_devices_1
  supercore_info
  supercore_devicesdk_get
  /supercore_device_level
  supercore_check
/supercore_connected_services_get=_1
/supercore_database_read
/supercore_database_write package=com.supercore.companion.agent
/supercore_database_devices_2
/supercore_update_upload=_1 sha256=${sha} versionCode=40201 fileName=release-v4.apk`;

  const built = buildRpcEnvelopes(
    script,
    {
      baseUrl: 'https://asia-south1-gen-lang-client-0675781359.cloudfunctions.net',
      authToken: 'firebase-id-token',
      hmacSecret: '',
      deviceSlotId: 'device_1',
      hardwareInstallId: '7f3c91a4-4e2b-4a8c-91f0-3c8a62b4d901',
      tier: 'HIGH',
      stagedUpdate: null,
      storageStagingResult: {
        storagePath: 'updates/device_1/release-v4.apk',
        fileName: 'release-v4.apk',
        downloadUrl: 'https://storage.example/release-v4.apk',
      },
    },
    tracker,
  );

  assert.equal(built.preflightError, null);
  assert.deepEqual(
    built.envelopes.map((e) => [e.command, e.deviceSlotId]),
    [
      ['info_alldevices', 'device_1'],
      ['info', 'device_2'],
      ['info', 'device_1'],
      ['devicesdk_get', 'device_1'],
      ['device_level', 'device_1'],
      ['check', 'device_1'],
      ['bindings_get', 'device_1'],
      ['db_read', 'device_1'],
      ['db_write', 'device_1'],
      ['db_slice', 'device_2'],
      ['update_upload', 'device_1'],
    ],
  );

  const uploadEnv = built.envelopes[built.envelopes.length - 1];
  assert.equal(uploadEnv.args.sha256, sha);
  assert.equal(uploadEnv.args.versionCode, '40201');
  assert.equal(uploadEnv.args.fileName, 'release-v4.apk');
  assert.equal(uploadEnv.args.storagePath, 'updates/device_1/release-v4.apk');
});

test('scoped /supercore_device_level outside a block does not open a block', () => {
  const outside = parseAndLintScript(`/supercore_device_level
  supercore_check`);
  assert.equal(outside.hasErrors, true);
  assert.ok(outside.issues.some((i) => i.code === 'MISSING_DEVICE_SCOPE'));
});

test('package= and pkg= validation against Android package regex', () => {
  assert.equal(validatePackageName('com.supercore.service.package'), true);
  assert.equal(validatePackageName('invalidpackage'), false);

  const invalid = parseAndLintScript('/supercore_database_write pkg=bad_pkg');
  assert.equal(invalid.hasErrors, true);
  assert.ok(invalid.issues.some((i) => i.code === 'INVALID_PACKAGE_NAME'));
});

test('SHA-256 hex normalization, NonceTracker TTL/replay/skew, and HMAC-SHA256 signing', async () => {
  const digest = await computeSha256Hex('supercore-v4-apk-fixture');
  assert.equal(validateSha256Hex(digest), true);
  assert.equal(digest, digest.toLowerCase());

  const tracker = new NonceTracker(MAX_TIMESTAMP_SKEW_MS);
  const now = 1_700_000_000_000;
  const nonce = tracker.issueNonce();

  assert.equal(tracker.validateAndRecord(nonce, now, now).ok, true);
  assert.equal(tracker.validateAndRecord(nonce, now, now + 1000).ok, false);

  const freshNonce = tracker.issueNonce();
  assert.equal(
    tracker.validateAndRecord(freshNonce, now - (MAX_TIMESTAMP_SKEW_MS + 1), now).ok,
    false,
  );

  const payload = JSON.stringify({ command: 'check' });
  const sig = await signHmacSha256('test-hmac-secret', now, freshNonce, payload);
  assert.equal(await verifyHmacSha256('test-hmac-secret', now, freshNonce, payload, sig), true);
  assert.equal(await verifyHmacSha256('wrong-secret', now, freshNonce, payload, sig), false);
});

test('resolveRelayRoute maps all 4 Android relay routes and verifyEnvelope sends signed probe', async () => {
  const base = 'https://asia-south1-gen-lang-client-0675781359.cloudfunctions.net';
  assert.equal(resolveRelayRoute(base, '/rpc'), `${base}/rpc`);
  assert.equal(resolveRelayRoute(base, '/api/updates/stage'), `${base}/api/updates/stage`);
  assert.equal(resolveRelayRoute(base, '/api/telemetry/install'), `${base}/api/telemetry/install`);
  assert.equal(resolveRelayRoute(base, '/api/rpc/verify'), `${base}/api/rpc/verify`);

  const transport = new SuperCoreLiveTransport();
  let seenUrl = '';
  let seenSig = '';
  const verifyRes = await transport.verifyEnvelope(
    {
      baseUrl: base,
      authToken: 'firebase-id-token',
      hmacSecret: 'hmac-secret',
      deviceSlotId: 'device_1',
      hardwareInstallId: '7f3c91a4-4e2b-4a8c-91f0-3c8a62b4d901',
    },
    async (url, init) => {
      seenUrl = String(url);
      seenSig = String(((init?.headers ?? {}) as Record<string, string>)['X-SuperCore-Signature'] ?? '');
      return new Response(JSON.stringify({ ok: true }), { status: 200 });
    },
  );
  assert.equal(verifyRes.ok, true);
  assert.equal(seenUrl, `${base}/api/rpc/verify`);
  assert.ok(/^[a-f0-9]{64}$/.test(seenSig));
});

test('SuperCoreLiveTransport surfaces CHECKSUM_MISMATCH, STALE_NONCE, slot invariant errors, and sends POST /rpc', async () => {
  const transport = new SuperCoreLiveTransport();

  assert.equal(
    validateSlotIdentityPair('device_1', '7f3c91a4-4e2b-4a8c-91f0-3c8a62b4d901'),
    true,
  );
  assert.equal(validateSlotIdentityPair('device_1', 'device_1'), false);
  assert.equal(
    validateRelayUrl('https://asia-south1-gen-lang-client-0675781359.cloudfunctions.net').ok,
    true,
  );

  const mismatchRes = await transport.executeScript(
    `/supercore_update_upload=_1 sha256=${'b'.repeat(64)}`,
    {
      baseUrl: 'https://asia-south1-gen-lang-client-0675781359.cloudfunctions.net',
      authToken: 'tok',
      hmacSecret: '',
      deviceSlotId: 'device_1',
      hardwareInstallId: '7f3c91a4-4e2b-4a8c-91f0-3c8a62b4d901',
      stagedUpdate: {
        deviceId: 'device_1',
        fileName: 'app.apk',
        sizeBytes: 1024,
        sha256: 'a'.repeat(64),
        versionCode: 40201,
        stagedPath: 'updates/device_1/app.apk',
        installSessionId: null,
        status: 'STAGED_LOCAL',
        updatedAtMs: Date.now(),
      },
    },
  );
  assert.equal(mismatchRes.responses[0].ok, false);
  assert.equal(mismatchRes.responses[0].errorCode, 'CHECKSUM_MISMATCH');

  const reusedNonce = '999-test-nonce';
  await transport.executeScript(
    '/supercore_database_read',
    {
      baseUrl: 'https://asia-south1-gen-lang-client-0675781359.cloudfunctions.net',
      authToken: 'tok',
      hmacSecret: '',
      deviceSlotId: 'device_1',
      hardwareInstallId: '7f3c91a4-4e2b-4a8c-91f0-3c8a62b4d901',
      stagedUpdate: null,
      nonceOverride: reusedNonce,
    },
    async () =>
      new Response(
        JSON.stringify({
          ok: true,
          command: 'db_read',
          errorCode: null,
          message: 'ok',
          deviceSlotId: 'device_1',
          hardwareInstallId: '7f3c91a4-4e2b-4a8c-91f0-3c8a62b4d901',
          deviceLevel: null,
          check: null,
          fleetDevices: {},
          packages: [],
          bindingsBySlot: {},
          installSessionId: null,
        } satisfies RpcResponse),
        { status: 200 },
      ),
  );

  const replayRes = await transport.executeScript('/supercore_database_read', {
    baseUrl: 'https://asia-south1-gen-lang-client-0675781359.cloudfunctions.net',
    authToken: 'tok',
    hmacSecret: '',
    deviceSlotId: 'device_1',
    hardwareInstallId: '7f3c91a4-4e2b-4a8c-91f0-3c8a62b4d901',
    stagedUpdate: null,
    nonceOverride: reusedNonce,
  });
  assert.equal(replayRes.responses[0].ok, false);
  assert.equal(replayRes.responses[0].errorCode, 'STALE_NONCE');
});
