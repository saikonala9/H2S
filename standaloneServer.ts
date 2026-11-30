import * as http from 'http';
import { cert, getApps, initializeApp } from 'firebase-admin/app';
import { getAuth } from 'firebase-admin/auth';
import { getFirestore } from 'firebase-admin/firestore';
import {
  HandlerError,
  handleIngestReading,
  handlePairWatch,
  handleRecoverWatch,
} from './handlers';

/**
 * Standalone Node.js HTTPS/HTTP backend for running on free no-card hosting
 * (e.g. Render, Koyeb, Railway, Fly.io) connected to a free Spark-plan Firebase project.
 *
 * Required env vars in production:
 *   FIREBASE_PROJECT_ID=h2sapp-eb2fb
 *   FIREBASE_SERVICE_ACCOUNT_JSON=<raw JSON of service account key> (or GOOGLE_APPLICATION_CREDENTIALS)
 *   PORT=8080 (optional)
 */
function initAdmin() {
  if (getApps().length > 0) return;
  const projectId = process.env.FIREBASE_PROJECT_ID || process.env.GCLOUD_PROJECT || 'h2sapp-eb2fb';
  const saJson = process.env.FIREBASE_SERVICE_ACCOUNT_JSON;
  if (saJson && saJson.trim().startsWith('{')) {
    initializeApp({
      credential: cert(JSON.parse(saJson)),
      projectId,
    });
  } else {
    initializeApp({ projectId });
  }
}

initAdmin();
const db = getFirestore();
const auth = getAuth();

async function readJsonBody(req: http.IncomingMessage): Promise<Record<string, unknown>> {
  const chunks: Buffer[] = [];
  let total = 0;
  for await (const chunk of req) {
    const buf = Buffer.isBuffer(chunk) ? chunk : Buffer.from(chunk);
    total += buf.length;
    if (total > 64 * 1024) {
      throw new HandlerError(400, 'invalid-argument', 'Request payload too large.');
    }
    chunks.push(buf);
  }
  const raw = Buffer.concat(chunks).toString('utf8').trim();
  if (!raw) return {};
  try {
    const parsed = JSON.parse(raw);
    return typeof parsed === 'object' && parsed !== null ? (parsed as Record<string, unknown>) : {};
  } catch {
    throw new HandlerError(400, 'invalid-argument', 'Malformed JSON body.');
  }
}

function sendJson(res: http.ServerResponse, status: number, payload: unknown) {
  res.writeHead(status, {
    'Content-Type': 'application/json; charset=utf-8',
    'Access-Control-Allow-Origin': '*',
    'Access-Control-Allow-Headers': 'Content-Type, Authorization, x-device-id, x-device-token',
    'Access-Control-Allow-Methods': 'GET, POST, OPTIONS',
  });
  res.end(JSON.stringify(payload));
}

async function verifyBearerUid(req: http.IncomingMessage): Promise<string> {
  const authHeader = req.headers.authorization ?? '';
  const token = authHeader.toLowerCase().startsWith('bearer ') ? authHeader.slice(7).trim() : '';
  if (!token) {
    throw new HandlerError(401, 'unauthenticated', 'Missing Firebase ID token.');
  }
  try {
    const decoded = await auth.verifyIdToken(token);
    return decoded.uid;
  } catch {
    throw new HandlerError(401, 'unauthenticated', 'Invalid Firebase ID token.');
  }
}

const server = http.createServer(async (req, res) => {
  if (req.method === 'OPTIONS') {
    sendJson(res, 204, {});
    return;
  }

  const path = (req.url ?? '/').split('?')[0];

  if (req.method === 'GET' && (path === '/' || path === '/health')) {
    sendJson(res, 200, { ok: true, service: 'h2s-watch-backend' });
    return;
  }

  if (req.method !== 'POST') {
    sendJson(res, 405, { error: 'Method not allowed. Use POST.' });
    return;
  }

  try {
    const body = await readJsonBody(req);

    if (path === '/ingestReading') {
      const authHeader = String(req.headers.authorization ?? '');
      const bearerToken = authHeader.toLowerCase().startsWith('bearer ') ? authHeader.slice(7).trim() : '';
      const deviceToken = bearerToken || String(req.headers['x-device-token'] ?? '').trim();
      const result = await handleIngestReading(db, {
        headerDeviceId: typeof req.headers['x-device-id'] === 'string' ? req.headers['x-device-id'] : undefined,
        deviceToken,
        body,
      });
      sendJson(res, 200, result);
      return;
    }

    if (path === '/pairWatch') {
      const uid = await verifyBearerUid(req);
      const data = typeof body.data === 'object' && body.data !== null ? (body.data as Record<string, unknown>) : body;
      const result = await handlePairWatch(db, uid, data);
      sendJson(res, 200, { result });
      return;
    }

    if (path === '/recoverWatch') {
      const uid = await verifyBearerUid(req);
      const data = typeof body.data === 'object' && body.data !== null ? (body.data as Record<string, unknown>) : body;
      const result = await handleRecoverWatch(db, uid, data);
      sendJson(res, 200, { result });
      return;
    }

    sendJson(res, 404, { error: 'Endpoint not found.' });
  } catch (err) {
    if (err instanceof HandlerError) {
      sendJson(res, err.statusCode, { error: { status: err.errorCode, message: err.message } });
      return;
    }
    sendJson(res, 500, { error: { status: 'internal', message: 'Internal server error.' } });
  }
});

const PORT = Number(process.env.PORT || 8081);
server.listen(PORT, '0.0.0.0', () => {
  console.log(`H2S Watch standalone backend listening on port ${PORT}`);
});
