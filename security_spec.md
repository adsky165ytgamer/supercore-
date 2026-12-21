# SuperCore v4 Firestore Security Specification

## 1. Data Invariants
1. Every document in `devices/{deviceSlotId}` and `installEvents/{eventId}` belongs strictly to a single verified operator (`ownerUid == request.auth.uid` and `request.auth.token.email_verified == true`).
2. `deviceSlotId` must match `^device_[a-zA-Z0-9_\-]+$` and must never equal `hardwareInstallId`.
3. `installEvents` documents are append-only (`allow update: if false`), must contain a 64-char lowercase hex `sha256`, and must record `createdAt == request.time`.
4. `devices` documents enforce immutable `ownerUid`, `deviceSlotId`, and `createdAt`, while `updatedAt` must equal `request.time`.

## 2. Adversarial "Dirty Dozen" Payloads (Expected: PERMISSION_DENIED)
1. Unauthenticated read on `/devices/device_1`.
2. Verified user A reading user B's `/devices/device_1` (`ownerUid != request.auth.uid`).
3. Unverified email token (`email_verified == false`) creating `/devices/device_1`.
4. Creating `/devices/device_1` with `deviceSlotId == hardwareInstallId` (`device_1 == device_1`).
5. Creating `/devices/device_1` with shadow field (`isAdmin: true`).
6. Creating `/devices/device_1` with client-forged `createdAt` (`!= request.time`).
7. Updating `/devices/device_1` to reassign `ownerUid` to another UID.
8. Updating `/devices/device_1` with path mismatch (`deviceSlotId != path`).
9. Creating `/installEvents/ev_1` with uppercase or malformed `sha256`.
10. Updating an existing `/installEvents/ev_1` document (violates append-only lock).
11. Unbounded `list` query without `ownerUid == request.auth.uid` constraint.
12. Path traversal / oversized document ID (> 128 chars or invalid characters).
