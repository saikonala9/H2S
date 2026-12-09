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
  listWorkers,
  updateWorker,
  deactivateWorker,
  reactivateWorker
} from './managerRoutes';

import {
  loginWorker,
  getWorkerProfile,
  getWorkerAssignment,
  getWorkerLive,
  getWorkerHistory,
  getWorkerAlerts,
  getManagerAlerts,
  getManagerWorkerHistory
} from './workerRoutes';

import {
  registerWatch,
  listWatches,
  createAssignment,
  listAssignments,
  endAssignment,
  rotateWatchCredential
} from './watchRoutes';

import {
  getWorkerAnalytics,
  getManagerAnalytics
} from './analyticsRoutes';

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

    initializeApp({
      credential: cert(JSON.parse(saJson)),
      projectId
    });

    console.log(
      'Firebase Admin initialized: ' + projectId
    );

  } else {

    initializeApp({ projectId });
  }
}

initAdmin();

const db = getFirestore();
const auth = getAuth();

// ========================================
// READ JSON REQUEST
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

    if (
      typeof parsed !== 'object' ||
      parsed === null ||
      Array.isArray(parsed)
    ) {

      throw new Error('Invalid request body');
    }

    return parsed as Record<string, unknown>;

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
      'GET, POST, PATCH, OPTIONS',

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
// SECURE ERROR CODE EXTRACTION
// ========================================

function getSafeErrorCode(
  err: unknown
): string {

  if (
    typeof err !== 'object' ||
    err === null
  ) {
    return 'unknown';
  }

  const error = err as {
    code?: unknown;
    errorInfo?: {
      code?: unknown;
    };
  };

  const code =
    error.code ??
    error.errorInfo?.code;

  if (
    typeof code === 'number' &&
    Number.isFinite(code)
  ) {
    return String(code);
  }

  if (
    typeof code === 'string' &&
    /^[a-zA-Z0-9_/-]{1,100}$/.test(code)
  ) {
    return code;
  }

  return 'unknown';
}

// ========================================
// API ERROR HANDLING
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

  const safeCode =
    getSafeErrorCode(err);

  const errorType =
    err instanceof Error &&
    /^[a-zA-Z0-9_]{1,80}$/.test(err.name)
      ? err.name
      : 'Unknown';

  console.error(
    'Backend operation failed:',
    operation,
    'Error code:',
    safeCode,
    'Error type:',
    errorType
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
// VERIFY FIREBASE USER
// ========================================

async function verifyBearerUid(
  req: http.IncomingMessage
): Promise<string> {

  const token = (
    req.headers.authorization ?? ''
  ).match(/^Bearer\s+(\S+)$/i)?.[1];

  if (!token) {

    throw new HandlerError(
      401,
      'unauthenticated',
      'Missing Firebase ID token.'
    );
  }

  try {

    const decoded =
      await auth.verifyIdToken(token, true);

    return decoded.uid;

  } catch {

    throw new HandlerError(
      401,
      'unauthenticated',
      'Invalid Firebase ID token.'
    );
  }
}

// ========================================
// PUBLIC LIVE MONITORING TYPE
// ========================================

type PublicLivePayload = {

  ok: boolean;

  status: string;

  reading: {

    rawAdc: number;

    baseline: number;

    delta: number;

    level: number;

    measuredAtMs: number;

    freshnessIntervalSec: number;

  } | null;
};

// ========================================
// PUBLIC LIVE MONITORING
// ========================================

async function getPublicLiveData():
  Promise<PublicLivePayload> {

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
      'Public assignment unavailable.'
    );
  }

  // Never expose private worker measurements.

  if (
    typeof assignment.workerId === 'string' &&
    assignment.workerId.length > 0
  ) {

    throw new Error(
      'Private worker assignment.'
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
    !Number.isInteger(baseline) ||
    !Number.isInteger(level) ||
    rawAdc < 0 ||
    rawAdc > 4095 ||
    baseline < 0 ||
    baseline > 4095 ||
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

  const freshnessIntervalSec =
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

      freshnessIntervalSec
    }
  };
}

// ========================================
// PUBLIC LIVE CACHE
// ========================================

let publicLiveCache: {

  expiresAt: number;

  payload: PublicLivePayload;

} | null = null;

let publicLivePending:
  Promise<PublicLivePayload> | null = null;

async function getCachedPublicLiveData():
  Promise<PublicLivePayload> {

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

    .then(payload => {

      publicLiveCache = {

        expiresAt:
          Date.now() + 10000,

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
// WATCH CONNECTIVITY STATUS
// ========================================

function refreshPublicStatus(
  result: PublicLivePayload
): PublicLivePayload {

  if (!result.reading) {
    return result;
  }

  const ageMs =
    Date.now() -
    result.reading.measuredAtMs;

  const online =
    ageMs >= 0 &&
    ageMs <=
      result.reading.freshnessIntervalSec *
      1000;

  return {

    ...result,

    status:
      online
        ? 'online'
        : 'offline'
  };
}

// ========================================
// CREATE MAIN HTTP SERVER
// ========================================

const server = http.createServer(
  async (req, res) => {

    if (req.method === 'OPTIONS') {

      sendJson(res, 204, {});

      return;
    }

    let operation =
      req.method ?? 'unknown';

    try {

      const url = new URL(
        req.url ?? '/',
        'http://localhost'
      );

      const path = url.pathname;

      const method = req.method;

      const authorization =
        req.headers.authorization ?? '';

      // ==================================
      // HEALTH CHECK
      // ==================================

      if (
        method === 'GET' &&
        (
          path === '/' ||
          path === '/health'
        )
      ) {

        sendJson(res, 200, {

          ok: true,

          service: 'h2s-watch-backend'
        });

        return;
      }

      // ==================================
      // PUBLIC LIVE API
      // ==================================

      if (
        method === 'GET' &&
        path === '/api/public/live'
      ) {

        operation = 'GET /api/public/live';

        try {

          const payload =
            await getCachedPublicLiveData();

          sendJson(
            res,
            200,
            refreshPublicStatus(payload)
          );

        } catch {

          sendJson(res, 503, {

            ok: false,

            status: 'unavailable',

            reading: null,

            error:
              'Monitoring data unavailable.'
          });
        }

        return;
      }

      // ==================================
      // MANAGER AUTHENTICATION
      // ==================================

      if (
        method === 'GET' &&
        path === '/api/manager/session'
      ) {

        operation = 'GET /api/manager/session';

        const manager =
          await requireManager(
            auth,
            authorization
          );

        sendJson(res, 200, {

          ok: true,

          manager
        });

        return;
      }

      // ==================================
      // MANAGER INDIVIDUAL WORKER ROUTES
      // ==================================

      const workerMatch = path.match(
        /^\/api\/manager\/workers\/([A-Za-z0-9_-]{1,64})(?:\/(deactivate|reactivate|history))?$/
      );

      if (workerMatch) {

        const workerId = workerMatch[1];

        const action = workerMatch[2];

        // EDIT WORKER PROFILE

        if (
          method === 'PATCH' &&
          !action
        ) {

          operation =
            'PATCH /api/manager/workers/:workerId';

          await requireManager(
            auth,
            authorization
          );

          const body =
            await readJsonBody(req);

          const result = await updateWorker(

            db,

            auth,

            authorization,

            workerId,

            body
          );

          sendJson(res, 200, result);

          return;
        }

        // DEACTIVATE WORKER

        if (
          method === 'POST' &&
          action === 'deactivate'
        ) {

          operation =
            'POST /api/manager/workers/:workerId/deactivate';

          const result =
            await deactivateWorker(

              db,

              auth,

              authorization,

              workerId
            );

          sendJson(res, 200, result);

          return;
        }

        // REACTIVATE WORKER

        if (
          method === 'POST' &&
          action === 'reactivate'
        ) {

          operation =
            'POST /api/manager/workers/:workerId/reactivate';

          const result =
            await reactivateWorker(

              db,

              auth,

              authorization,

              workerId
            );

          sendJson(res, 200, result);

          return;
        }

        // MANAGER DETAILED WORKER HISTORY

        if (
          method === 'GET' &&
          action === 'history'
        ) {

          operation =
            'GET /api/manager/workers/:workerId/history';

          const fromDate =
            url.searchParams.get('fromDate') ??
            url.searchParams.get('from') ??
            '';

          const toDate =
            url.searchParams.get('toDate') ??
            url.searchParams.get('to') ??
            '';

          const result =
            await getManagerWorkerHistory(

              db,

              auth,

              authorization,

              workerId,

              fromDate,

              toDate
            );

          sendJson(res, 200, result);

          return;
        }
      }

      // ==================================
      // MANAGER COMPANY-WIDE ALERTS
      // ==================================

      if (
        method === 'GET' &&
        path === '/api/manager/alerts'
      ) {

        operation = 'GET /api/manager/alerts';

        const input = {

          workerId:
            url.searchParams.get('workerId') ??
            '',

          fromDate:
            url.searchParams.get('fromDate') ??
            url.searchParams.get('from') ??
            '',

          toDate:
            url.searchParams.get('toDate') ??
            url.searchParams.get('to') ??
            ''
        };

        const result = await getManagerAlerts(

          db,

          auth,

          authorization,

          input
        );

        sendJson(res, 200, result);

        return;
      }

      // ==================================
      // ROTATE WATCH UPLOAD CREDENTIAL
      // ==================================

      const rotateMatch = path.match(
        /^\/api\/manager\/watches\/([A-Za-z0-9_-]{1,64})\/rotate-credential$/
      );

      if (
        method === 'POST' &&
        rotateMatch
      ) {

        operation =
          'POST /api/manager/watches/:watchId/rotate-credential';

        const watchId =
          rotateMatch[1];

        const result =
          await rotateWatchCredential(

            db,

            auth,

            authorization,

            watchId
          );

        sendJson(res, 200, result);

        return;
      }

      // ==================================
      // MANAGER: LIST WORKERS
      // ==================================

      if (
        method === 'GET' &&
        path === '/api/manager/workers'
      ) {

        operation = 'GET /api/manager/workers';

        const result = await listWorkers(

          db,

          auth,

          authorization
        );

        sendJson(res, 200, result);

        return;
      }

      // ==================================
      // MANAGER: REGISTER WORKER
      // ==================================

      if (
        method === 'POST' &&
        path === '/api/manager/workers'
      ) {

        operation = 'POST /api/manager/workers';

        await requireManager(
          auth,
          authorization
        );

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

      // ==================================
      // MANAGER: LIST WATCHES
      // ==================================

      if (
        method === 'GET' &&
        path === '/api/manager/watches'
      ) {

        operation = 'GET /api/manager/watches';

        const result = await listWatches(

          db,

          auth,

          authorization
        );

        sendJson(res, 200, result);

        return;
      }

      // ==================================
      // MANAGER: REGISTER WATCH
      // ==================================

      if (
        method === 'POST' &&
        path === '/api/manager/watches'
      ) {

        operation = 'POST /api/manager/watches';

        await requireManager(
          auth,
          authorization
        );

        const body =
          await readJsonBody(req);

        const result = await registerWatch(

          db,

          auth,

          authorization,

          body
        );

        sendJson(res, 201, result);

        return;
      }

      // ==================================
      // MANAGER: LIST ASSIGNMENTS
      // ==================================

      if (
        method === 'GET' &&
        path === '/api/manager/assignments'
      ) {

        operation = 'GET /api/manager/assignments';

        const result = await listAssignments(

          db,

          auth,

          authorization
        );

        sendJson(res, 200, result);

        return;
      }

      // ==================================
      // MANAGER: CREATE ASSIGNMENT
      // ==================================

      if (
        method === 'POST' &&
        path === '/api/manager/assignments'
      ) {

        operation = 'POST /api/manager/assignments';

        await requireManager(
          auth,
          authorization
        );

        const body =
          await readJsonBody(req);

        const result = await createAssignment(

          db,

          auth,

          authorization,

          body
        );

        publicLiveCache = null;

        sendJson(res, 201, result);

        return;
      }

      // ==================================
      // MANAGER: END ASSIGNMENT
      // ==================================

      const endAssignmentMatch = path.match(
        /^\/api\/manager\/assignments\/([A-Za-z0-9_-]{1,128})\/end$/
      );

      if (
        method === 'POST' &&
        endAssignmentMatch
      ) {

        operation =
          'POST /api/manager/assignments/:id/end';

        const assignmentId =
          endAssignmentMatch[1];

        const result = await endAssignment(

          db,

          auth,

          authorization,

          assignmentId
        );

        publicLiveCache = null;

        sendJson(res, 200, result);

        return;
      }

      // ==================================
      // SHARED ANALYTICS APIs
      // ==================================

      if (
        method === 'GET' &&
        (
          path === '/api/worker/analytics' ||
          path === '/api/manager/analytics'
        )
      ) {

        operation =
          path === '/api/worker/analytics'
            ? 'GET /api/worker/analytics'
            : 'GET /api/manager/analytics';

        const input = {

          workerId:
            url.searchParams.get('workerId') ??
            '',

          fromDate:
            url.searchParams.get('fromDate') ??
            url.searchParams.get('from') ??
            '',

          toDate:
            url.searchParams.get('toDate') ??
            url.searchParams.get('to') ??
            '',

          groupBy:
            url.searchParams.get('groupBy') ??
            'day',

          shift:
            url.searchParams.get('shift') ??
            'all'
        };

        // WORKER PERSONAL ANALYTICS

        if (path === '/api/worker/analytics') {

          const result = await getWorkerAnalytics(

            db,

            auth,

            authorization,

            input
          );

          sendJson(res, 200, result);

          return;
        }

        // MANAGER WORKER ANALYTICS

        const result = await getManagerAnalytics(

          db,

          auth,

          authorization,

          input
        );

        sendJson(res, 200, result);

        return;
      }

      // ==================================
      // WORKER LOGIN
      // ==================================

      if (
        method === 'POST' &&
        path === '/api/worker/login'
      ) {

        operation = 'POST /api/worker/login';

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
        method === 'GET' &&
        (
          path === '/api/worker/session' ||
          path === '/api/worker/profile'
        )
      ) {

        operation = 'GET /api/worker/profile';

        const result = await getWorkerProfile(

          db,

          auth,

          authorization
        );

        sendJson(res, 200, result);

        return;
      }

      // ==================================
      // WORKER ASSIGNED WATCH
      // ==================================

      if (
        method === 'GET' &&
        path === '/api/worker/assignment'
      ) {

        operation = 'GET /api/worker/assignment';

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
        method === 'GET' &&
        path === '/api/worker/live'
      ) {

        operation = 'GET /api/worker/live';

        const result = await getWorkerLive(

          db,

          auth,

          authorization
        );

        sendJson(res, 200, result);

        return;
      }

      // ==================================
      // WORKER HISTORY
      // ==================================

      if (
        method === 'GET' &&
        path === '/api/worker/history'
      ) {

        operation = 'GET /api/worker/history';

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
      // WORKER PERSONAL ALERTS
      // ==================================

      if (
        method === 'GET' &&
        path === '/api/worker/alerts'
      ) {

        operation = 'GET /api/worker/alerts';

        const result = await getWorkerAlerts(

          db,

          auth,

          authorization
        );

        sendJson(res, 200, result);

        return;
      }

      // ==================================
      // WORKER LOGOUT
      // ==================================

      if (
        method === 'POST' &&
        path === '/api/worker/logout'
      ) {

        operation = 'POST /api/worker/logout';

        await getWorkerProfile(

          db,

          auth,

          authorization
        );

        sendJson(res, 200, {

          ok: true,

          message: 'Clear local session.'
        });

        return;
      }

      // ==================================
      // PHYSICAL WATCH MEASUREMENT INGESTION
      // ==================================

      if (
        method === 'POST' &&
        path === '/ingestReading'
      ) {

        operation = 'POST /ingestReading';

        const body =
          await readJsonBody(req);

        const bearerToken = authorization

          .toLowerCase()

          .startsWith('bearer ')

            ? authorization.slice(7).trim()

            : '';

        const deviceToken =

          bearerToken ||

          String(
            req.headers['x-device-token'] ?? ''
          ).trim();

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

      // ==================================
      // LEGACY WATCH PAIRING
      // ==================================

      if (
        method === 'POST' &&
        path === '/pairWatch'
      ) {

        operation = 'POST /pairWatch';

        if (
          process.env.ENABLE_LEGACY_PAIRING !== 'true'
        ) {

          throw new HandlerError(
            403,
            'permission-denied',
            'Use manager watch assignment.'
          );
        }

        const uid =
          await verifyBearerUid(req);

        const body =
          await readJsonBody(req);

        const data =

          typeof body.data === 'object' &&

          body.data !== null

            ? body.data as Record<string, unknown>

            : body;

        const result = await handlePairWatch(

          db,

          uid,

          data
        );

        publicLiveCache = null;

        sendJson(res, 200, { result });

        return;
      }

      // ==================================
      // LEGACY WATCH RECOVERY
      // ==================================

      if (
        method === 'POST' &&
        path === '/recoverWatch'
      ) {

        operation = 'POST /recoverWatch';

        if (
          process.env.ENABLE_LEGACY_PAIRING !== 'true'
        ) {

          throw new HandlerError(
            403,
            'permission-denied',
            'Contact the watch manager.'
          );
        }

        const uid =
          await verifyBearerUid(req);

        const body =
          await readJsonBody(req);

        const data =

          typeof body.data === 'object' &&

          body.data !== null

            ? body.data as Record<string, unknown>

            : body;

        const result = await handleRecoverWatch(

          db,

          uid,

          data
        );

        publicLiveCache = null;

        sendJson(res, 200, { result });

        return;
      }

      // ==================================
      // UNKNOWN ENDPOINT
      // ==================================

      sendJson(res, 404, {

        ok: false,

        error: {

          status: 'not-found',

          message: 'Endpoint not found.'
        }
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
// START BACKEND SERVER
// ========================================

const PORT = Number(
  process.env.PORT || 8081
);

server.listen(

  PORT,

  '0.0.0.0',

  () => {

    console.log(
      `H2S Watch backend running on port ${PORT}`
    );

    console.log(
      'Firebase project: h2sapp-eb2fb'
    );

    console.log(
      'Manager authentication enabled'
    );

    console.log(
      'Worker registration enabled'
    );

    console.log(
      'Watch registration enabled'
    );

    console.log(
      'Watch assignment enabled'
    );

    console.log(
      'Worker live monitoring enabled'
    );

    console.log(
      'Worker history enabled'
    );

    console.log(
      'Worker alerts enabled'
    );

    console.log(
      'Shared analytics enabled'
    );

    console.log(
      'Manager analytics: /api/manager/analytics'
    );

    console.log(
      'Worker analytics: /api/worker/analytics'
    );

    console.log(
      'Secure backend error diagnostics enabled'
    );

    console.log(

      'Legacy pairing enabled: ' +

      (
        process.env.ENABLE_LEGACY_PAIRING === 'true'
      )
    );
  }
);
