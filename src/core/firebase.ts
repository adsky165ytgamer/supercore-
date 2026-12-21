import { getApps, initializeApp } from 'firebase/app';
import {
  getAuth,
  GoogleAuthProvider,
  onAuthStateChanged,
  signInWithPopup,
  signOut,
  type User,
} from 'firebase/auth';
import {
  collection,
  doc,
  getDoc,
  getDocFromServer,
  getDocs,
  getFirestore,
  limit,
  query,
  where,
} from 'firebase/firestore';
import { getDownloadURL, getStorage, ref, uploadBytes } from 'firebase/storage';
import firebaseConfig from '../../firebase-applet-config.json';

export const SHARED_FIRESTORE_DATABASE_ID =
  (typeof import.meta !== 'undefined' &&
    (import.meta as { env?: Record<string, string | undefined> }).env
      ?.VITE_FIRESTORE_DATABASE_ID) ||
  'ai-studio-android-supercor-c55820a3-5a99-4b56-b7a0-c8a46bf45794';

const app = getApps().length > 0 ? getApps()[0] : initializeApp(firebaseConfig);

export const auth = getAuth(app);
export const db = getFirestore(app, SHARED_FIRESTORE_DATABASE_ID);
export const storage = getStorage(app);

export const FIREBASE_RUNTIME_INFO = {
  projectId: firebaseConfig.projectId,
  messagingSenderId: firebaseConfig.messagingSenderId,
  authDomain: firebaseConfig.authDomain,
  firestoreDatabaseId: SHARED_FIRESTORE_DATABASE_ID,
  storageBucket: firebaseConfig.storageBucket,
};

export enum OperationType {
  CREATE = 'create',
  UPDATE = 'update',
  DELETE = 'delete',
  LIST = 'list',
  GET = 'get',
  WRITE = 'write',
}

export interface FirestoreErrorInfo {
  error: string;
  operationType: OperationType;
  path: string | null;
  authInfo: {
    userId?: string | null;
    email?: string | null;
    emailVerified?: boolean | null;
    isAnonymous?: boolean | null;
    tenantId?: string | null;
    providerInfo?: {
      providerId?: string | null;
      email?: string | null;
    }[];
  };
}

export function handleFirestoreError(
  error: unknown,
  operationType: OperationType,
  path: string | null,
): never {
  const errInfo: FirestoreErrorInfo = {
    error: error instanceof Error ? error.message : String(error),
    authInfo: {
      userId: auth.currentUser?.uid,
      email: auth.currentUser?.email,
      emailVerified: auth.currentUser?.emailVerified,
      isAnonymous: auth.currentUser?.isAnonymous,
      tenantId: auth.currentUser?.tenantId,
      providerInfo:
        auth.currentUser?.providerData?.map((provider) => ({
          providerId: provider.providerId,
          email: provider.email,
        })) || [],
    },
    operationType,
    path,
  };
  console.error('Firestore Error: ', JSON.stringify(errInfo));
  throw new Error(JSON.stringify(errInfo));
}

export async function testFirestoreConnection(): Promise<{
  ok: boolean;
  offline: boolean;
  message: string;
}> {
  try {
    await getDocFromServer(doc(db, 'test', 'connection'));
    return { ok: true, offline: false, message: 'Firestore reachable' };
  } catch (error) {
    const msg = error instanceof Error ? error.message : String(error);
    if (msg.includes('the client is offline')) {
      console.error('Please check your Firebase configuration.');
      return {
        ok: false,
        offline: true,
        message: 'Firestore client is offline. Verify Firebase configuration.',
      };
    }
    return { ok: true, offline: false, message: msg };
  }
}

export async function signInWithGoogle(): Promise<{
  uid: string;
  email: string | null;
  emailVerified: boolean;
  idToken: string;
}> {
  const provider = new GoogleAuthProvider();
  provider.setCustomParameters({ prompt: 'select_account' });
  const cred = await signInWithPopup(auth, provider);
  const idToken = await cred.user.getIdToken(true);
  return {
    uid: cred.user.uid,
    email: cred.user.email,
    emailVerified: cred.user.emailVerified,
    idToken,
  };
}

export async function refreshGoogleIdToken(): Promise<string | null> {
  const user = auth.currentUser;
  if (!user) return null;
  return user.getIdToken(true);
}

export async function signOutGoogle(): Promise<void> {
  await signOut(auth);
}

export function subscribeAuth(
  callback: (user: User | null) => void,
): () => void {
  return onAuthStateChanged(auth, callback);
}

export async function stageApkToFirebaseStorage(params: {
  deviceSlotId: string;
  file: File;
  sha256: string;
  versionCode: number;
  ownerUid: string;
}): Promise<{ storagePath: string; fileName: string; downloadUrl: string }> {
  const rawSafe = params.file.name.replace(/[^a-zA-Z0-9._-]/g, '_');
  const fileName = rawSafe.toLowerCase().endsWith('.apk')
    ? rawSafe
    : `${rawSafe}.apk`;
  const storagePath = `updates/${params.deviceSlotId}/${fileName}`;
  const storageRef = ref(storage, storagePath);

  await uploadBytes(storageRef, params.file, {
    contentType: 'application/vnd.android.package-archive',
    customMetadata: {
      ownerUid: params.ownerUid,
      deviceSlotId: params.deviceSlotId,
      sha256: params.sha256,
      versionCode: String(params.versionCode),
    },
  });

  const downloadUrl = await getDownloadURL(storageRef);
  return { storagePath, fileName, downloadUrl };
}

export async function fetchOwnerDevices(
  uid: string,
): Promise<Record<string, unknown>[]> {
  const path = 'devices';
  try {
    const q = query(
      collection(db, path),
      where('ownerUid', '==', uid),
      limit(25),
    );
    const snap = await getDocs(q);
    return snap.docs.map((d) => ({ id: d.id, ...d.data() }));
  } catch (error) {
    handleFirestoreError(error, OperationType.LIST, path);
  }
}

export async function fetchOwnerDeviceDoc(
  slotId: string,
): Promise<Record<string, unknown> | null> {
  const path = `devices/${slotId}`;
  try {
    const snap = await getDoc(doc(db, 'devices', slotId));
    if (!snap.exists()) return null;
    return { id: snap.id, ...snap.data() };
  } catch (error) {
    handleFirestoreError(error, OperationType.GET, path);
  }
}

export async function fetchOwnerInstallEvents(
  uid: string,
): Promise<Record<string, unknown>[]> {
  const path = 'installEvents';
  try {
    const q = query(
      collection(db, path),
      where('ownerUid', '==', uid),
      limit(25),
    );
    const snap = await getDocs(q);
    return snap.docs.map((d) => ({ id: d.id, ...d.data() }));
  } catch (error) {
    handleFirestoreError(error, OperationType.LIST, path);
  }
}
