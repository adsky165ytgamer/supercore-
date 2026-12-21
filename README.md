# SuperCore v4 CLI <-> Android & Shared Firebase Backend

Pure `#000000` / `#FFFFFF` monospace CLI web terminal wired end-to-end to the shared Android Firebase backend (`projectId = gen-lang-client-0675781359`, sender ID `125767896320`, Storage bucket `gen-lang-client-0675781359.firebasestorage.app`, named Firestore database `ai-studio-android-supercor-c55820a3-5a99-4b56-b7a0-c8a46bf45794`, and `VITE_SUPERCORE_RELAY_URL = https://asia-south1-gen-lang-client-0675781359.cloudfunctions.net`).

## Built-In CLI Commands

- `auth google` / `auth logout` / `auth status` / `auth refresh` / `whoami`
- `db devices` / `db device <slot>` / `db events` (reads `ownerUid`-scoped Firestore documents from `ai-studio-android-supercor-c55820a3-5a99-4b56-b7a0-c8a46bf45794`)
- `verify` (probes `POST /api/rpc/verify` with signed envelope headers)
- `set url <https://...>` (default: `https://asia-south1-gen-lang-client-0675781359.cloudfunctions.net`)
- `set token <bearer|clear|google>` (manual break-glass override vs. `google-auth`)
- `set slot <device_1>` / `set hw <uuid>` (enforces `deviceSlotId != hardwareInstallId`)
- `set hmac <secret|clear>` (optional `X-SuperCore-Signature` over `${timestampMs}.${nonce}.${rawJsonBody}`)
- `raw on|off`, `apk`, `config`, `clear`, `help`

## Relay HTTP Endpoints Expected on `${VITE_SUPERCORE_RELAY_URL}`

1. `POST /rpc` — command dispatch and `supercore_fcm_register` / `supercore_rpc_result` / `supercore_install_status` delivery
2. `POST /api/updates/stage` — `UpdateManifest` staging
3. `POST /api/telemetry/install` — `InstallTelemetryEvent` delivery (including `postRestartSessionEpoch`)
4. `POST /api/rpc/verify` — envelope & HMAC verification

### Request Headers

- `Authorization: Bearer <firebaseIdTokenOrOverride>`
- `X-SuperCore-Timestamp: <epochMs>` (`|nowMs - timestampMs| <= 300_000`)
- `X-SuperCore-Nonce: <seq>-<uuid>`
- `X-SuperCore-Signature: <lowercaseHexHmacSha256>` *(when HMAC is enabled)*

## Firestore & Storage Layout (`ownerUid == request.auth.uid`)

- `devices/{deviceSlotId}`: `ownerUid`, `deviceSlotId`, `hardwareInstallId`, `fcmToken`, `tier`, `sessionEpoch`, `reachable`, `sdkInt`, `release`, `createdAt`, `updatedAt`
- `installEvents/{eventId}`: `ownerUid`, `deviceSlotId`, `hardwareInstallId`, `installSessionId`, `sha256`, `versionCode`, `postRestartSessionEpoch`, `status`, `message`, `createdAt`
- Storage APK path: `/updates/{deviceSlotId}/{fileName}.apk`

## Verification & Firebase Hosting (GitHub Actions)

```bash
npm test
npx eslint firestore.rules
npm run build
```

- `firebase.json`, `.firebaserc`, `storage.rules`, and `.github/workflows/firebase-hosting.yml` are included for direct deployment to `https://gen-lang-client-0675781359.web.app`.
- Add your Firebase Hosting service account JSON as GitHub repository secret `FIREBASE_SERVICE_ACCOUNT_GEN_LANG_CLIENT_0675781359` (or run `npx firebase-tools init hosting:github` locally), and ensure `gen-lang-client-0675781359.web.app` is added to **Firebase Console -> Authentication -> Settings -> Authorized domains**.
