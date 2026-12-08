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
  handleRecoverWatch
} from './handlers';

import {
  requireManager,
  registerWorker,
  listWorkers
} from './managerRoutes';

import {
  loginWorker,
  getWorkerProfile,
  getWorkerAssignment,
  getWorkerLive,
  getWorkerHistory,
  getWorkerAlerts
} from './workerRoutes';

// ========================================
// SAFE ERROR INFORMATION
// ========================================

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

// ========================================
// INITIALIZE FIREBASE ADMIN
// ========================================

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
        `[standaloneServer] operation=initAdmin code=${info.code}`
      );

      throw err;
    }

  } else {

    console.warn(
      `[standaloneServer] operation=initAdmin mode=default_credentials project=${projectId}`
    );

    initializeApp({ projectId });
  }
}

initAdmin();

const db = getFirestore();
const auth = getAuth();

// ========================================
// READ JSON REQUEST BODY
// ========================================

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
      parsed !== null &&
      !Array.isArray(parsed)
      ? parsed as Record<string, unknown>
      : {};

  } catch {

    throw new HandlerError(
      400,
      'invalid-argument',
      'Malformed JSON body.'
    );
  }
}

// ========================================
// SEND JSON RESPONSE
// ========================================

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

// ========================================
// HANDLE API ERRORS
// ========================================

function sendApiError(

  res: http.ServerResponse,

  err: unknown,

  operation: string

) {

  if (err instanceof HandlerError) {

    sendJson(res, err.statusCode, {

      ok: false,

      error: {

        status: err.errorCode,

        message: err.message
      }
    });

    return;
  }

  const info = extractSafeErrorInfo(err);

  console.error(
    `[standaloneServer] operation=${operation} code=${info.code}`
  );

  sendJson(res, 500, {

    ok: false,

    error: {

      status: 'internal',

      message: 'Internal server error.'
    }
  });
}

// ========================================
// VERIFY FIREBASE AUTHENTICATION
// ========================================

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
      `[standaloneServer] operation=verifyBearerUid code=${info.code}`
    );

    throw new HandlerError(
      401,
      'unauthenticated',
      'Invalid Firebase ID token.'
    );
  }
}

// ========================================
// PUBLIC LIVE MONITORING CACHE
// ========================================

let publicLiveCache: {

  expiresAt: number;

  payload: unknown;

} | null = null;

let publicLivePending:
  Promise<unknown> | null = null;

const PUBLIC_CACHE_MS = 10000;

// ========================================
// READ PUBLIC MONITORING DATA
// ========================================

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

// ========================================
// CACHE PUBLIC REQUESTS
// ========================================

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

        expiresAt:
          Date.now() + PUBLIC_CACHE_MS,

        payload
      };

      return payload;
    })

    .finally(() => {

      publicLivePending = null;
    });

  return publicLivePending;
}

// ========================================
// CALCULATE WATCH CONNECTIVITY
// ========================================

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

    ageMs <=
      result.reading.freshnessIntervalSec * 1000;

  return {

    ...result,

    status: online ? 'online' : 'offline'
  };
}

// ========================================
// CREATE HTTP SERVER
// ========================================

const server = http.createServer(

  async (req, res) => {

    if (req.method === 'OPTIONS') {

      sendJson(res, 204, {});

      return;
    }

    const path =
      (req.url ?? '/').split('?')[0];

    // ====================================
    // HEALTH CHECK
    // ====================================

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

    // ====================================
    // EXISTING PUBLIC LIVE API
    // ====================================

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
          `[standaloneServer] operation=publicLive code=${info.code}`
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

    // ====================================
    // MANAGER AUTHENTICATION
    // ====================================

    if (
      req.method === 'GET' &&
      path === '/api/manager/session'
    ) {

      try {

        const uid = await requireManager(

          auth,

          req.headers.authorization ?? ''
        );

        const user =
          await auth.getUser(uid);

        sendJson(res, 200, {

          ok: true,

          manager: {

            uid: user.uid,

            email: user.email ?? '',

            displayName:

              user.displayName ??

              user.email ??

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

      } catch (err) {

        if (err instanceof HandlerError) {

          sendJson(res, err.statusCode, {

            ok: false,

            error: err.message,

            code: err.errorCode
          });

          return;
        }

        console.error(
          'Manager session verification failed.'
        );

        sendJson(res, 500, {

          ok: false,

          error: 'Manager session unavailable.',

          code: 'INTERNAL_ERROR'
        });
      }

      return;
    }

    // ====================================
    // MANAGER WORKER MANAGEMENT APIs
    // ====================================

    if (path === '/api/manager/workers') {

      try {

        const authorization =
          req.headers.authorization ?? '';

        // LIST ALL REGISTERED WORKERS

        if (req.method === 'GET') {

          const result = await listWorkers(

            db,

            auth,

            authorization
          );

          sendJson(res, 200, result);

          return;
        }

        // REGISTER NEW WORKER

        if (req.method === 'POST') {

          const body =
            await readJsonBody(req);

          const result = await registerWorker(

            db,

            auth,

            authorization,

            body
          );

          sendJson(res, 201, result);

          return;
        }

        sendJson(res, 405, {

          error: 'Method not allowed.'
        });

      } catch (err) {

        sendApiError(

          res,

          err,

          'managerWorkers'
        );
      }

      return;
    }

    // ====================================
    // WORKER MONITORING APIs
    // ====================================

    if (path.startsWith('/api/worker/')) {

      try {

        const authorization =
          req.headers.authorization ?? '';

        const url = new URL(

          req.url ?? '/',

          'http://localhost'
        );

        // ==================================
        // WORKER LOGIN
        // ==================================

        if (
          req.method === 'POST' &&
          path === '/api/worker/login'
        ) {

          const body =
            await readJsonBody(req);

          const result = await loginWorker(

            db,

            auth,

            body
          );

          sendJson(res, 200, result);

          return;
        }

        // ==================================
        // WORKER SESSION AND PROFILE
        // ==================================

        if (
          req.method === 'GET' &&
          (
            path === '/api/worker/session' ||
            path === '/api/worker/profile'
          )
        ) {

          const result = await getWorkerProfile(

            db,

            auth,

            authorization
          );

          sendJson(res, 200, result);

          return;
        }

        // ==================================
        // WORKER WATCH ASSIGNMENT
        // ==================================

        if (
          req.method === 'GET' &&
          path === '/api/worker/assignment'
        ) {

          const result = await getWorkerAssignment(

            db,

            auth,

            authorization
          );

          sendJson(res, 200, result);

          return;
        }

        // ==================================
        // WORKER LIVE MONITORING
        // ==================================

        if (
          req.method === 'GET' &&
          path === '/api/worker/live'
        ) {

          const result = await getWorkerLive(

            db,

            auth,

            authorization
          );

          sendJson(res, 200, result);

          return;
        }

        // ==================================
        // WORKER HISTORICAL MEASUREMENTS
        // ==================================

        if (
          req.method === 'GET' &&
          path === '/api/worker/history'
        ) {

          const fromDate =

            url.searchParams.get('fromDate') ??

            url.searchParams.get('from') ??

            '';

          const toDate =

            url.searchParams.get('toDate') ??

            url.searchParams.get('to') ??

            '';

          const result = await getWorkerHistory(

            db,

            auth,

            authorization,

            fromDate,

            toDate
          );

          sendJson(res, 200, result);

          return;
        }

        // ==================================
        // WORKER ALERT HISTORY
        // ==================================

        if (
          req.method === 'GET' &&
          path === '/api/worker/alerts'
        ) {

          const result = await getWorkerAlerts(

            db,

            auth,

            authorization
          );

          sendJson(res, 200, result);

          return;
        }

        // ==================================
        // UNKNOWN WORKER ENDPOINT
        // ==================================

        sendJson(res, 404, {

          ok: false,

          error: 'Worker endpoint not found.'
        });

      } catch (err) {

        sendApiError(

          res,

          err,

          'workerAPI'
        );
      }

      return;
    }

    // ====================================
    // EXISTING WATCH POST ROUTES
    // ====================================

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

      // ==================================
      // EXISTING WATCH INGESTION
      // ==================================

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

        const result =
          await handleIngestReading(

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

      // ==================================
      // EXISTING WATCH PAIRING
      // ==================================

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
          await handlePairWatch(

            db,

            uid,

            data
          );

        sendJson(res, 200, { result });

        return;
      }

      // ==================================
      // EXISTING WATCH RECOVERY
      // ==================================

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
          await handleRecoverWatch(

            db,

            uid,

            data
          );

        sendJson(res, 200, { result });

        return;
      }

      // ==================================
      // UNKNOWN ENDPOINT
      // ==================================

      sendJson(res, 404, {

        error: 'Endpoint not found.'
      });

    } catch (err) {

      sendApiError(

        res,

        err,

        operation
      );
    }
  }
);

// ========================================
// START SERVER
// ========================================

const PORT = Number(

  process.env.PORT || 8081
);

server.listen(

  PORT,

  '0.0.0.0',

  () => {

    console.log(
      `H2S Watch standalone backend listening on port ${PORT}`
    );

    console.log(
      'Firebase project: h2sapp-eb2fb'
    );

    console.log(
      'Public live monitoring: /api/public/live'
    );

    console.log(
      'Manager authentication: /api/manager/session'
    );

    console.log(
      'Manager worker management: /api/manager/workers'
    );

    console.log(
      'Worker login: /api/worker/login'
    );

    console.log(
      'Worker session: /api/worker/session'
    );

    console.log(
      'Worker profile: /api/worker/profile'
    );

    console.log(
      'Worker assignment: /api/worker/assignment'
    );

    console.log(
      'Worker live monitoring: /api/worker/live'
    );

    console.log(
      'Worker history: /api/worker/history'
    );

    console.log(
      'Worker alerts: /api/worker/alerts'
    );
  }
);
