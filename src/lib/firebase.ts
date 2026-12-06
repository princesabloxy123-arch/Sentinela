import { initializeApp, type FirebaseApp } from 'firebase/app';
import {
  getAuth,
  GoogleAuthProvider,
  onAuthStateChanged,
  signInWithPopup,
  signOut,
  type Auth,
  type User,
} from 'firebase/auth';
import {
  collection,
  doc,
  getDocFromServer,
  getDocs,
  getFirestore,
  limit,
  orderBy,
  query,
  serverTimestamp,
  setDoc,
  where,
  writeBatch,
  type Firestore,
} from 'firebase/firestore';
import rawFirebaseConfig from '../../firebase-applet-config.json';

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
    providerInfo?: Array<{
      providerId?: string | null;
      email?: string | null;
    }>;
  };
}

const env = import.meta.env as Record<string, string | undefined>;
const activeFirebaseConfig = {
  apiKey: env.VITE_FIREBASE_API_KEY || rawFirebaseConfig.apiKey,
  authDomain: env.VITE_FIREBASE_AUTH_DOMAIN || rawFirebaseConfig.authDomain,
  projectId: env.VITE_FIREBASE_PROJECT_ID || rawFirebaseConfig.projectId,
  storageBucket: env.VITE_FIREBASE_STORAGE_BUCKET || rawFirebaseConfig.storageBucket,
  messagingSenderId: env.VITE_FIREBASE_MESSAGING_SENDER_ID || rawFirebaseConfig.messagingSenderId,
  appId: env.VITE_FIREBASE_APP_ID || rawFirebaseConfig.appId,
  firestoreDatabaseId: env.VITE_FIREBASE_DB_ID || rawFirebaseConfig.firestoreDatabaseId,
};

export const FIREBASE_PROJECT_ID = activeFirebaseConfig.projectId;
export const FIREBASE_DATABASE_ID = activeFirebaseConfig.firestoreDatabaseId;

const app: FirebaseApp = initializeApp(activeFirebaseConfig);
export const db: Firestore = getFirestore(app, activeFirebaseConfig.firestoreDatabaseId);
export const auth: Auth = getAuth(app);
const googleProvider = new GoogleAuthProvider();
googleProvider.setCustomParameters({ prompt: 'select_account' });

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

async function testConnection(): Promise<void> {
  try {
    await getDocFromServer(doc(db, 'test', 'connection'));
  } catch (error) {
    if (error instanceof Error && error.message.includes('the client is offline')) {
      console.error('Verifique a configuração do Firebase (cliente offline).');
    }
  }
}

void testConnection();

export function subscribeFirebaseAuth(
  callback: (state: { ready: boolean; user: User | null }) => void,
): () => void {
  return onAuthStateChanged(auth, (user) => {
    callback({ ready: true, user });
  });
}

export async function signInAdminWithGoogle(): Promise<User> {
  const result = await signInWithPopup(auth, googleProvider);
  const user = result.user;
  if (!user.emailVerified) {
    throw new Error('Sua conta Google precisa estar com e-mail verificado.');
  }

  const adminPath = `admins/${user.uid}`;
  try {
    await setDoc(
      doc(db, 'admins', user.uid),
      {
        uid: user.uid,
        email: (user.email || '').slice(0, 160),
        displayName: (user.displayName || 'Administrador SentinelaWeb').slice(0, 120),
        createdAt: serverTimestamp(),
        updatedAt: serverTimestamp(),
      },
      { merge: false },
    ).catch(async () => {
      // If admin doc already exists, update displayName & updatedAt
      await setDoc(
        doc(db, 'admins', user.uid),
        {
          uid: user.uid,
          email: (user.email || '').slice(0, 160),
          displayName: (user.displayName || 'Administrador SentinelaWeb').slice(0, 120),
          updatedAt: serverTimestamp(),
        },
        { merge: true },
      );
    });
  } catch (error) {
    handleFirestoreError(error, OperationType.WRITE, adminPath);
  }
  return user;
}

export async function signOutFirebaseAdmin(): Promise<void> {
  await signOut(auth);
}

function cleanFirestoreId(raw: string): string {
  const cleaned = raw.replace(/[^a-zA-Z0-9_-]/g, '_').slice(0, 120);
  return cleaned || `id_${Date.now()}`;
}

export interface VisitorSyncInput {
  sessionId: string;
  deviceLabel: string;
  os: string;
  browser: string;
  screenResolution: string;
  timezone?: string;
  language?: string;
  detectedIp: string;
  currentTab: string;
  actionCount: number;
  status: 'ativo' | 'inativo' | 'bloqueado';
  events: Array<{
    id: string;
    eventType: 'pageview' | 'click' | 'tab_change' | 'scan' | 'scroll' | 'input' | 'device_connect';
    targetLabel: string;
    activeTab: string;
    xPct: number;
    yPct: number;
    scrollPct: number;
    viewportWidth: number;
    viewportHeight: number;
  }>;
}

export async function syncVisitorSessionToFirestore(
  visitor: VisitorSyncInput,
): Promise<void> {
  const uid = auth.currentUser?.uid;
  if (!uid) {
    throw new Error('Faça login com sua conta Google administrativa para salvar no Firestore.');
  }
  const safeSessionId = cleanFirestoreId(visitor.sessionId).slice(0, 64);
  const sessionPath = `visitorSessions/${safeSessionId}`;

  try {
    const batch = writeBatch(db);
    const sessionRef = doc(db, 'visitorSessions', safeSessionId);
    batch.set(sessionRef, {
      ownerUid: uid,
      sessionId: safeSessionId,
      deviceLabel: visitor.deviceLabel.slice(0, 120),
      os: visitor.os.slice(0, 80),
      browser: visitor.browser.slice(0, 80),
      screenResolution: visitor.screenResolution.slice(0, 40),
      timezone: (visitor.timezone || 'America/Sao_Paulo').slice(0, 64),
      language: (visitor.language || 'pt-BR').slice(0, 32),
      detectedIp: visitor.detectedIp.slice(0, 64),
      currentTab: visitor.currentTab.slice(0, 40),
      actionCount: Math.max(0, Math.min(100000, Math.round(visitor.actionCount))),
      status: visitor.status,
      createdAt: serverTimestamp(),
      updatedAt: serverTimestamp(),
    });

    for (const ev of visitor.events.slice(-15)) {
      const safeEvId = cleanFirestoreId(ev.id).slice(0, 64);
      const evRef = doc(db, 'visitorSessions', safeSessionId, 'events', safeEvId);
      batch.set(evRef, {
        ownerUid: uid,
        sessionId: safeSessionId,
        eventType: ev.eventType,
        targetLabel: ev.targetLabel.slice(0, 160),
        activeTab: ev.activeTab.slice(0, 40),
        xPct: Math.max(0, Math.min(100, Number(ev.xPct) || 50)),
        yPct: Math.max(0, Math.min(100, Number(ev.yPct) || 50)),
        scrollPct: Math.max(0, Math.min(100, Number(ev.scrollPct) || 0)),
        viewportWidth: Math.max(100, Math.min(8000, Math.round(ev.viewportWidth) || 1280)),
        viewportHeight: Math.max(100, Math.min(8000, Math.round(ev.viewportHeight) || 720)),
        createdAt: serverTimestamp(),
      });
    }

    await batch.commit();
  } catch (error) {
    handleFirestoreError(error, OperationType.WRITE, sessionPath);
  }
}

export async function syncMonitoredTargetToFirestore(target: {
  id: string;
  name: string;
  url: string;
  type: 'website' | 'app_api' | 'mobile_device';
  riskLabel?: string;
}): Promise<void> {
  const uid = auth.currentUser?.uid;
  if (!uid) {
    throw new Error('Faça login com sua conta Google administrativa para sincronizar com o Firestore.');
  }
  const safeId = cleanFirestoreId(target.id);
  const docPath = `monitoredTargets/${safeId}`;
  try {
    await setDoc(doc(db, 'monitoredTargets', safeId), {
      ownerUid: uid,
      name: target.name.slice(0, 120),
      url: target.url.slice(0, 512),
      targetType: target.type,
      riskLabel: (target.riskLabel || 'Monitorado').slice(0, 32),
      createdAt: serverTimestamp(),
      updatedAt: serverTimestamp(),
    });
  } catch (error) {
    handleFirestoreError(error, OperationType.WRITE, docPath);
  }
}

export async function listSavedFirestoreCounts(): Promise<{
  visitorCount: number;
  targetCount: number;
}> {
  const uid = auth.currentUser?.uid;
  if (!uid) return { visitorCount: 0, targetCount: 0 };

  let visitorCount = 0;
  let targetCount = 0;
  try {
    const vSnap = await getDocs(
      query(
        collection(db, 'visitorSessions'),
        where('ownerUid', '==', uid),
        orderBy('updatedAt', 'desc'),
        limit(25),
      ),
    );
    visitorCount = vSnap.size;
  } catch (error) {
    handleFirestoreError(error, OperationType.LIST, 'visitorSessions');
  }

  try {
    const tSnap = await getDocs(
      query(
        collection(db, 'monitoredTargets'),
        where('ownerUid', '==', uid),
        orderBy('updatedAt', 'desc'),
        limit(25),
      ),
    );
    targetCount = tSnap.size;
  } catch (error) {
    handleFirestoreError(error, OperationType.LIST, 'monitoredTargets');
  }

  return { visitorCount, targetCount };
}
