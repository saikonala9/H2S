import * as http from 'http';
import {
  cert,
  getApps,
  initializeApp
} from 'firebase-admin/app';
import { getAuth } from 'firebase-admin/auth';
import { getFirestore } from 'firebase-admin/firestore';

import {
  HandlerError,
  handleIngestReading,
  handlePairWatch,
  handleRecoverWatch,
} from './handlers';

// Extract safe error information

function extractSafeErrorInfo(
  err: unknown
): { code: string; message: string } {

  if (err && typeof err === 'object') {

    const rec = err as Record<string, unknown>;

    const rawCode =
      rec.code ??
      rec.errorCode ??
      rec.statusCode ??
      rec.name;

    const code =
      rawCode !== undefined &&
      rawCode !== null &&
      String(rawCode).trim() !== ''
        ? String(rawCode).trim()
        : 'unknown';

    const rawMessage =
      rec.message ??
      (err instanceof Error
        ? err.message
        : String(err));

    const singleLine = String(
      rawMessage ?? 'Unknown error'
    )
      .replace(/[\r\n]+/g, ' ')
      .trim();

    const message =
      singleLine.length > 300
        ? `${singleLine.slice(0, 300)}...`
        : singleLine;

    return { code, message };
  }

  const msg = String(err ?? 'Unknown error')
    .replace(/[\r\n]+/g, ' ')
    .trim();

  return {
    code: 'unknown',
    message:
      msg.length > 300
        ? `${msg.slice(0, 300)}...`
        : msg
  };
}

// Initialize Firebase Admin

function initAdmin() {

  if (getApps().length > 0) return;

  const projectId =
    process.env.FIREBASE_PROJECT_ID ||
    process.env.GCLOUD_PROJECT ||
    'h2sapp-eb2fb';

  const saJson = (
    process.env.FIREBASE_SERVICE_ACCOUNT_JSON ?? ''
  ).trim();

  if (saJson.startsWith('{')) {

    try {

      const parsed = JSON.parse(saJson);

      initializeApp({
        credential: cert(parsed),
        projectId
      });

      console.log(
        `[standaloneServer] Firebase Admin initialized (project=${projectId}, mode=service_account)`
      );

    } catch (err) {

      const info = extractSafeErrorInfo(err);

      console.error(
        `[standaloneServer] operation=initAdmin code=${info.code} message=${info.message}`
      );

      throw err;
    }

  } else {

    console.warn(
      `[standaloneServer] operation=initAdmin mode=default_credentials project=${projectId} hasServiceAccountJson=${saJson.length > 0}`
    );

    initializeApp({ projectId });
  }
}

initAdmin();

const db = getFirestore();
const auth = getAuth();

// Read JSON request body

async function readJsonBody(
  req: http.IncomingMessage
): Promise<Record<string, unknown>> {

  const chunks: Buffer[] = [];

  let total = 0;

  for await (const chunk of req) {

    const buf = Buffer.isBuffer(chunk)
      ? chunk
      : Buffer.from(chunk);

    total += buf.length;

    if (total > 64 * 1024) {

      throw new HandlerError(
        400,
        'invalid-argument',
        'Request payload too large.'
      );
    }

    chunks.push(buf);
  }

  const raw = Buffer.concat(chunks)
    .toString('utf8')
    .trim();

  if (!raw) return {};

  try {

    const parsed = JSON.parse(raw);

    return typeof parsed === 'object' &&
      parsed !== null
      ? (parsed as Record<string, unknown>)
      : {};

  } catch {

    throw new HandlerError(
      400,
      'invalid-argument',
      'Malformed JSON body.'
    );
  }
}

// Send JSON response

function sendJson(
  res: http.ServerResponse,
  status: number,
  payload: unknown
) {

  res.writeHead(status, {

    'Content-Type':
      'application/json; charset=utf-8',

    'Access-Control-Allow-Origin': '*',

    'Access-Control-Allow-Headers':
      'Content-Type, Authorization, x-device-id, x-device-token',

    'Access-Control-Allow-Methods':
      'GET, POST, OPTIONS',

    'Cache-Control': 'no-store',

    'X-Content-Type-Options': 'nosniff'
  });

  res.end(
    status === 204
      ? undefined
      : JSON.stringify(payload)
  );
}

// Verify Firebase authentication

async function verifyBearerUid(
  req: http.IncomingMessage
): Promise<string> {

  const authHeader =
    req.headers.authorization ?? '';

  const token = authHeader
    .toLowerCase()
    .startsWith('bearer ')
      ? authHeader.slice(7).trim()
      : '';

  if (!token) {

    throw new HandlerError(
      401,
      'unauthenticated',
      'Missing Firebase ID token.'
    );
  }

  try {

    const decoded =
      await auth.verifyIdToken(token);

    return decoded.uid;

  } catch (err) {

    const info = extractSafeErrorInfo(err);

    console.error(
      `[standaloneServer] operation=verifyBearerUid code=${info.code} message=${info.message}`
    );

    throw new HandlerError(
      401,
      'unauthenticated',
      'Invalid Firebase ID token.'
    );
  }
}

// Public live monitoring cache

let publicLiveCache: {
  expiresAt: number;
  payload: unknown;
} | null = null;

let publicLivePending: Promise<unknown> | null = null;

const PUBLIC_CACHE_MS = 10000;

// Read approved monitoring data

async function getPublicLiveData(): Promise<unknown> {

  const assignmentId = (
    process.env.PUBLIC_ASSIGNMENT_ID ?? ''
  ).trim();

  if (
    !assignmentId ||
    !/^[A-Za-z0-9_-]{1,128}$/.test(assignmentId)
  ) {
    throw new Error(
      'Public assignment not configured.'
    );
  }

  const assignmentRef = db
    .collection('assignments')
    .doc(assignmentId);

  const assignmentSnapshot =
    await assignmentRef.get();

  const assignment =
    assignmentSnapshot.data();

  if (
    !assignment ||
    assignment.effectiveTo != null
  ) {
    throw new Error(
      'Public assignment is unavailable.'
    );
  }

  const snapshot = await assignmentRef
    .collection('live')
    .doc('current')
    .get();

  const data = snapshot.data();

  if (!data) {

    return {
      ok: true,
      status: 'waiting',
      reading: null
    };
  }

  const rawAdc = data.rawAdc;
  const baseline = data.baseline;
  const level = data.level;

  if (
    !Number.isInteger(rawAdc) ||
    rawAdc < 0 ||
    rawAdc > 4095 ||
    !Number.isInteger(baseline) ||
    baseline < 0 ||
    baseline > 4095 ||
    !Number.isInteger(level) ||
    level < 0 ||
    level > 3
  ) {
    throw new Error(
      'Invalid stored sensor reading.'
    );
  }

  const measuredAtMs =
    data.measuredAt?.toMillis() ?? null;

  if (
    typeof measuredAtMs !== 'number' ||
    !Number.isFinite(measuredAtMs)
  ) {
    throw new Error(
      'Invalid measurement timestamp.'
    );
  }

  const freshnessSec =
    typeof data.freshnessIntervalSec === 'number' &&
    Number.isFinite(data.freshnessIntervalSec) &&
    data.freshnessIntervalSec > 0
      ? data.freshnessIntervalSec
      : 120;

  return {

    ok: true,

    status: 'offline',

    reading: {

      rawAdc,

      baseline,

      delta: Math.max(
        0,
        rawAdc - baseline
      ),

      level,

      measuredAtMs,

      freshnessIntervalSec: freshnessSec
    }
  };
}

// Cache public requests

async function getCachedPublicLiveData(): Promise<unknown> {

  if (
    publicLiveCache &&
    publicLiveCache.expiresAt > Date.now()
  ) {
    return publicLiveCache.payload;
  }

  if (publicLivePending) {
    return publicLivePending;
  }

  publicLivePending = getPublicLiveData()
    .then((payload) => {

      publicLiveCache = {
        expiresAt: Date.now() + PUBLIC_CACHE_MS,
        payload
      };

      return payload;
    })
    .finally(() => {
      publicLivePending = null;
    });

  return publicLivePending;
}

// Calculate online or offline status

function refreshPublicStatus(
  payload: unknown
): unknown {

  const result = payload as {
    ok: boolean;
    status: string;
    reading: {
      measuredAtMs: number;
      freshnessIntervalSec: number;
    } | null;
  };

  if (!result.reading) {
    return result;
  }

  const ageMs =
    Date.now() - result.reading.measuredAtMs;

  const online =
    ageMs >= 0 &&
    ageMs <= result.reading.freshnessIntervalSec * 1000;

  return {
    ...result,
    status: online ? 'online' : 'offline'
  };
}

// Create HTTP server

const server = http.createServer(
  async (req, res) => {

    if (req.method === 'OPTIONS') {

      sendJson(res, 204, {});
      return;
    }

    const path =
      (req.url ?? '/').split('?')[0];

    // Existing health endpoint

    if (
      req.method === 'GET' &&
      (path === '/' || path === '/health')
    ) {

      sendJson(res, 200, {

        ok: true,

        service: 'h2s-watch-backend'
      });

      return;
    }

    // Existing public live monitoring endpoint

    if (
      req.method === 'GET' &&
      path === '/api/public/live'
    ) {

      try {

        const payload =
          await getCachedPublicLiveData();

        sendJson(
          res,
          200,
          refreshPublicStatus(payload)
        );

      } catch (err) {

        const info =
          extractSafeErrorInfo(err);

        console.error(
          `[standaloneServer] operation=publicLive code=${info.code} message=${info.message}`
        );

        sendJson(res, 503, {

          ok: false,

          status: 'unavailable',

          reading: null,

          error: 'Monitoring data unavailable.'
        });
      }

      return;
    }

    // ========================================
    // NEW SECURE MANAGER AUTHENTICATION
    // ========================================

    if (
      req.method === 'GET' &&
      path === '/api/manager/session'
    ) {

      const token = (
        req.headers.authorization ?? ''
      ).match(/^Bearer\s+(\S+)$/i)?.[1];

      if (!token) {

        sendJson(res, 401, {
          error: 'Manager authentication required.',
          code: 'AUTH_REQUIRED'
        });

        return;
      }

      try {

        const decoded =
          await auth.verifyIdToken(token, true);

        const allowed = new Set(
          (process.env.AUTHORIZED_MANAGER_UIDS ?? '')
            .split(',')
            .map(uid => uid.trim())
            .filter(Boolean)
        );

        if (!allowed.has(decoded.uid)) {

          sendJson(res, 403, {
            error: 'Manager access denied.',
            code: 'MANAGER_ROLE_REQUIRED'
          });

          return;
        }

        sendJson(res, 200, {

          manager: {

            uid: decoded.uid,

            email: decoded.email ?? '',

            displayName:
              decoded.name ??
              decoded.email ??
              'Company Manager',

            role: 'manager',

            authorizationSource:
              'server_allowlist',

            projectId:
              process.env.FIREBASE_PROJECT_ID ||
              process.env.GCLOUD_PROJECT ||
              'h2sapp-eb2fb'
          }
        });

      } catch {

        sendJson(res, 401, {

          error:
            'Unable to verify Firebase ID token.',

          code: 'INVALID_TOKEN'
        });
      }

      return;
    }

    // ========================================
    // EXISTING WATCH POST ROUTES
    // ========================================

    if (req.method !== 'POST') {

      sendJson(res, 405, {

        error: 'Method not allowed.'
      });

      return;
    }

    let operation = `POST ${path}`;

    try {

      operation =
        `POST ${path} (readJsonBody)`;

      const body =
        await readJsonBody(req);

      // Existing watch ingestion endpoint

      if (path === '/ingestReading') {

        const authHeader = String(
          req.headers.authorization ?? ''
        );

        const bearerToken = authHeader
          .toLowerCase()
          .startsWith('bearer ')
            ? authHeader.slice(7).trim()
            : '';

        const deviceToken =
          bearerToken ||
          String(
            req.headers['x-device-token'] ?? ''
          ).trim();

        operation =
          'POST /ingestReading (handleIngestReading)';

        const result = await handleIngestReading(
          db,
          {

            headerDeviceId:
              typeof req.headers['x-device-id'] === 'string'
                ? req.headers['x-device-id']
                : undefined,

            deviceToken,

            body
          }
        );

        sendJson(res, 200, result);
        return;
      }

      // Existing watch pairing endpoint

      if (path === '/pairWatch') {

        operation =
          'POST /pairWatch (verifyBearerUid)';

        const uid =
          await verifyBearerUid(req);

        const data =
          typeof body.data === 'object' &&
          body.data !== null
            ? body.data as Record<string, unknown>
            : body;

        operation =
          'POST /pairWatch (handlePairWatch)';

        const result =
          await handlePairWatch(db, uid, data);

        sendJson(res, 200, { result });
        return;
      }

      // Existing watch recovery endpoint

      if (path === '/recoverWatch') {

        operation =
          'POST /recoverWatch (verifyBearerUid)';

        const uid =
          await verifyBearerUid(req);

        const data =
          typeof body.data === 'object' &&
          body.data !== null
            ? body.data as Record<string, unknown>
            : body;

        operation =
          'POST /recoverWatch (handleRecoverWatch)';

        const result =
          await handleRecoverWatch(db, uid, data);

        sendJson(res, 200, { result });
        return;
      }

      sendJson(res, 404, {

        error: 'Endpoint not found.'
      });

    } catch (err) {

      if (err instanceof HandlerError) {

        sendJson(res, err.statusCode, {

          error: {

            status: err.errorCode,

            message: err.message
          }
        });

        return;
      }

      const info =
        extractSafeErrorInfo(err);

      console.error(
        `[standaloneServer] operation="${operation}" code=${info.code} message=${info.message}`
      );

      sendJson(res, 500, {

        error: {

          status: 'internal',

          message: 'Internal server error.'
        }
      });
    }
  }
);

// Start server

const PORT = Number(
  process.env.PORT || 8081
);

server.listen(PORT, '0.0.0.0', () => {

  console.log(
    `H2S Watch standalone backend listening on port ${PORT}`
  );

  console.log(
    'Public live monitoring: /api/public/live'
  );
});
