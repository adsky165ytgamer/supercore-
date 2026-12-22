import * as crypto from 'node:crypto';
import express, { Request, Response } from 'express';
import { onRequest } from 'firebase-functions/v2/https';
import { setGlobalOptions } from 'firebase-functions/v2/options';
import { initializeApp } from 'firebase-admin/app';
import { getAuth } from 'firebase-admin/auth';
import { getFirestore, FieldValue, Timestamp } from 'firebase-admin/firestore';
import { getMessaging } from 'firebase-admin/messaging';

initializeApp();
setGlobalOptions({ region: 'asia-south1', maxInstances: 10 });

const db = getFirestore();
const auth = getAuth();
const app = express();
app.use(express.json({ limit: '1mb' }));

const MAX_SKEW_MS = 300_000;
const DEVICE_RE = /^device_[A-Za-z0-9_-]+$/;
const HARDWARE_RE = /^[A-Za-z0-9_-]+$/;

type RpcResponse = {
  ok: boolean; command: string; errorCode: string | null; message: string;
  deviceSlotId: string | null; hardwareInstallId: string | null;
  deviceLevel: unknown; check: unknown; fleetDevices: Record<string, string>;
  packages: string[]; bindingsBySlot: Record<string, unknown[]>; installSessionId: number | null;
};

function response(command: string, ok: boolean, message: string, extra: Partial<RpcResponse> = {}): RpcResponse {
  return { ok, command, errorCode: ok ? null : (extra.errorCode ?? 'UPSTREAM_ERROR'), message,
    deviceSlotId: extra.deviceSlotId ?? null, hardwareInstallId: extra.hardwareInstallId ?? null,
    deviceLevel: extra.deviceLevel ?? null, check: extra.check ?? null,
    fleetDevices: extra.fleetDevices ?? {}, packages: extra.packages ?? [],
    bindingsBySlot: extra.bindingsBySlot ?? {}, installSessionId: extra.installSessionId ?? null };
}

function header(req: Request, name: string): string {
  const value = req.header(name);
  return typeof value === 'string' ? value : '';
}

async function verifyAuth(req: Request, envelope?: any) {
  const raw = header(req, 'Authorization').replace(/^Bearer\s+/i, '').trim() ||
    (typeof envelope?.authToken === 'string' ? envelope.authToken.trim() : '');
  if (!raw) throw Object.assign(new Error('Missing Firebase ID token.'), { code: 401 });
  const decoded = await auth.verifyIdToken(raw, true);
  if (decoded.email_verified !== true) throw Object.assign(new Error('A verified email account is required.'), { code: 403 });
  return decoded;
}

function validateFresh(req: Request, payload: any) {
  const timestamp = Number(payload?.timestampMs ?? header(req, 'X-SuperCore-Timestamp'));
  const nonce = String(payload?.nonce ?? header(req, 'X-SuperCore-Nonce'));
  if (!Number.isFinite(timestamp) || !nonce || Math.abs(Date.now() - timestamp) > MAX_SKEW_MS) {
    throw Object.assign(new Error('Request timestamp or nonce is stale.'), { code: 400, errorCode: 'STALE_NONCE' });
  }
  return { timestamp, nonce };
}

async function consumeNonce(uid: string, nonce: string, timestamp: number) {
  const ref = db.collection('relayNonces').doc(`${uid}_${nonce}`.replace(/[^A-Za-z0-9_-]/g, '_').slice(0, 150));
  await db.runTransaction(async (tx) => {
    const snap = await tx.get(ref);
    if (snap.exists) throw Object.assign(new Error('Nonce has already been used.'), { code: 400, errorCode: 'STALE_NONCE' });
    tx.create(ref, { ownerUid: uid, nonce, timestampMs: timestamp, createdAt: FieldValue.serverTimestamp() });
  });
}

function verifyHmac(req: Request, payload: unknown) {
  const secret = process.env.SUPERCORE_HMAC_SECRET;
  const supplied = header(req, 'X-SuperCore-Signature');
  if (!secret || !supplied) return;
  const ts = header(req, 'X-SuperCore-Timestamp');
  const nonce = header(req, 'X-SuperCore-Nonce');
  const raw = JSON.stringify(payload);
  const expected = crypto.createHmac('sha256', secret).update(`${ts}.${nonce}.${raw}`).digest('hex');
  if (supplied.length !== expected.length || !crypto.timingSafeEqual(Buffer.from(supplied), Buffer.from(expected))) {
    throw Object.assign(new Error('Invalid request signature.'), { code: 401, errorCode: 'UPSTREAM_ERROR' });
  }
}

async function ownedDevice(uid: string, slot: string, hardware?: string) {
  if (!DEVICE_RE.test(slot)) throw Object.assign(new Error('Invalid deviceSlotId.'), { code: 400, errorCode: 'INVALID_SYNTAX' });
  if (hardware !== undefined && (!HARDWARE_RE.test(hardware) || hardware === slot)) {
    throw Object.assign(new Error('Invalid hardwareInstallId.'), { code: 400, errorCode: 'INVALID_SYNTAX' });
  }
  const snap = await db.collection('devices').doc(slot).get();
  if (!snap.exists || snap.data()?.ownerUid !== uid) {
    throw Object.assign(new Error('Device is not registered for this account.'), { code: 404, errorCode: 'BINDING_UNAVAILABLE' });
  }
  const device = snap.data()!;
  if (hardware && device.hardwareInstallId !== hardware) {
    throw Object.assign(new Error('Hardware identity does not match the registered device.'), { code: 403, errorCode: 'BINDING_UNAVAILABLE' });
  }
  return device;
}

async function authenticatedRequest(req: Request, payload: any) {
  const user = await verifyAuth(req, payload);
  const fresh = validateFresh(req, payload);
  verifyHmac(req, payload);
  await consumeNonce(user.uid, fresh.nonce, fresh.timestamp);
  return user;
}

async function rpcHandler(req: Request, res: Response) {
  if (req.method !== 'POST') return res.status(405).json({ errorCode: 'INVALID_SYNTAX', message: 'POST required.' });
  const p = req.body ?? {};
  try {
    const user = await authenticatedRequest(req, p);
    const device = await ownedDevice(user.uid, String(p.deviceSlotId ?? ''), String(p.hardwareInstallId ?? ''));
    const command = String(p.command ?? '');
    if (!command || typeof p.args !== 'object') return res.status(400).json(response(command, false, 'Invalid RPC envelope.', { errorCode: 'INVALID_SYNTAX' }));
    const requestRef = db.collection('commandRequests').doc();
    await requestRef.set({ ownerUid: user.uid, deviceSlotId: p.deviceSlotId, hardwareInstallId: p.hardwareInstallId,
      command, args: p.args, nonce: p.nonce, status: 'DISPATCHED', createdAt: FieldValue.serverTimestamp() });
    if (!device.fcmToken) return res.status(409).json(response(command, false, 'Device has no FCM registration.', { errorCode: 'BINDING_UNAVAILABLE', deviceSlotId: p.deviceSlotId, hardwareInstallId: p.hardwareInstallId }));
    await getMessaging().send({ token: device.fcmToken, data: {
      type: 'supercore_rpc', script: String(p.args?.script ?? p.args?.command ?? ''), command,
      requestId: requestRef.id, requestNonce: String(p.nonce), deviceSlotId: String(p.deviceSlotId),
      hardwareInstallId: String(p.hardwareInstallId), timestampMs: String(p.timestampMs), nonce: String(p.nonce),
      tier: String(p.tier ?? 'UNKNOWN'), authToken: String(p.authToken ?? ''),
    } });
    return res.status(202).json(response(command, true, 'Command dispatched to Android; awaiting device result.', {
      deviceSlotId: p.deviceSlotId, hardwareInstallId: p.hardwareInstallId,
    }));
  } catch (e: any) {
    const status = Number(e?.code) || 500;
    return res.status(status).json(response(String(p.command ?? 'rpc'), false, e?.message ?? 'Relay failure.', { errorCode: e?.errorCode ?? 'UPSTREAM_ERROR' }));
  }
}

async function verifyHandler(req: Request, res: Response) {
  const p = req.body ?? {};
  try {
    const user = await authenticatedRequest(req, p);
    await ownedDevice(user.uid, String(p.deviceSlotId ?? ''), String(p.hardwareInstallId ?? ''));
    return res.json(response('rpc_verify', true, 'Relay identity verified.', { deviceSlotId: p.deviceSlotId, hardwareInstallId: p.hardwareInstallId }));
  } catch (e: any) { return res.status(Number(e?.code) || 500).json({ errorCode: e?.errorCode ?? 'UPSTREAM_ERROR', message: e?.message ?? 'Verification failed.' }); }
}

async function stageHandler(req: Request, res: Response) {
  const p = req.body ?? {};
  try {
    const user = await verifyAuth(req, p);
    const slot = String(p.deviceSlotId ?? p.deviceId ?? '');
    await ownedDevice(user.uid, slot);
    if (!/^[a-f0-9]{64}$/i.test(String(p.sha256 ?? '')) || !Number.isInteger(p.versionCode)) return res.status(400).json({ errorCode: 'INVALID_SYNTAX', message: 'Invalid update manifest.' });
    const record = { ownerUid: user.uid, deviceSlotId: slot, fileName: String(p.fileName ?? ''), storagePath: String(p.storagePath ?? `updates/${slot}/${p.fileName ?? ''}`), sha256: String(p.sha256).toLowerCase(), versionCode: p.versionCode, updatedAt: FieldValue.serverTimestamp() };
    const ref = db.collection('stagedUpdates').doc(`${user.uid}_${slot}`);
    await ref.set(record, { merge: true });
    return res.json({ ok: true, ...record, updatedAt: new Date().toISOString() });
  } catch (e: any) { return res.status(Number(e?.code) || 500).json({ errorCode: e?.errorCode ?? 'UPSTREAM_ERROR', message: e?.message ?? 'Staging failed.' }); }
}

async function telemetryHandler(req: Request, res: Response) {
  const p = req.body ?? {};
  try {
    const user = await verifyAuth(req, p);
    const slot = String(p.deviceSlotId ?? '');
    await ownedDevice(user.uid, slot, String(p.hardwareInstallId ?? ''));
    const ref = db.collection('installEvents').doc();
    await ref.set({ ownerUid: user.uid, deviceSlotId: slot, hardwareInstallId: String(p.hardwareInstallId ?? ''), installSessionId: Number(p.installSessionId ?? 0), sha256: String(p.sha256 ?? '').toLowerCase(), versionCode: Number(p.versionCode ?? 0), status: String(p.status ?? 'STATUS_FAILURE'), message: String(p.message ?? '').slice(0, 512), createdAt: FieldValue.serverTimestamp() });
    return res.json({ ok: true, eventId: ref.id });
  } catch (e: any) { return res.status(Number(e?.code) || 500).json({ errorCode: e?.errorCode ?? 'UPSTREAM_ERROR', message: e?.message ?? 'Telemetry failed.' }); }
}

app.post('/rpc/verify', verifyHandler);
app.post('/updates/stage', stageHandler);
app.post('/telemetry/install', telemetryHandler);

export const rpc = onRequest({ cors: true }, async (req, res) => {
  await rpcHandler(req as unknown as Request, res as unknown as Response);
});
export const api = onRequest({ cors: true }, app);
