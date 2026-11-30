import { getApps, initializeApp } from 'firebase-admin/app';
import { getFirestore } from 'firebase-admin/firestore';
import { onRequest, onCall, HttpsError } from 'firebase-functions/v2/https';
import {
  HandlerError,
  handleIngestReading,
  handlePairWatch,
  handleRecoverWatch,
} from './handlers';

if (getApps().length === 0) {
  initializeApp();
}

const db = getFirestore();

function toHttpsError(err: unknown): never {
  if (err instanceof HandlerError) {
    const code = err.errorCode === 'conflict' ? 'failed-precondition' : err.errorCode;
    throw new HttpsError(code, err.message);
  }
  throw err;
}

export const pairWatch = onCall(async (request) => {
  const uid = request.auth?.uid;
  if (!uid) {
    throw new HttpsError('unauthenticated', 'Authentication session is required.');
  }
  try {
    return await handlePairWatch(db, uid, (request.data ?? {}) as Record<string, unknown>);
  } catch (err) {
    toHttpsError(err);
  }
});

export const recoverWatch = onCall(async (request) => {
  const newUid = request.auth?.uid;
  if (!newUid) {
    throw new HttpsError('unauthenticated', 'Authentication session is required.');
  }
  try {
    return await handleRecoverWatch(db, newUid, (request.data ?? {}) as Record<string, unknown>);
  } catch (err) {
    toHttpsError(err);
  }
});

export const ingestReading = onRequest(async (req, res) => {
  if (req.method !== 'POST') {
    res.status(405).json({ error: 'Method not allowed. Use POST.' });
    return;
  }
  const authHeader = req.header('authorization') ?? '';
  const bearerToken = authHeader.toLowerCase().startsWith('bearer ') ? authHeader.slice(7).trim() : '';
  const deviceToken = bearerToken || (req.header('x-device-token')?.trim() ?? '');

  try {
    const result = await handleIngestReading(db, {
      headerDeviceId: req.header('x-device-id'),
      deviceToken,
      body: (typeof req.body === 'object' && req.body !== null ? req.body : {}) as Record<string, unknown>,
    });
    res.status(200).json(result);
  } catch (err) {
    if (err instanceof HandlerError) {
      res.status(err.statusCode).json({ error: err.message });
      return;
    }
    res.status(500).json({ error: 'Internal server error.' });
  }
});
