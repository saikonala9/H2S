import { Auth } from 'firebase-admin/auth';

import {
  Firestore,
  Timestamp
} from 'firebase-admin/firestore';

import { HandlerError } from './handlers';

import { requireManager } from './managerRoutes';

import {
  calculateAnalytics,
  GroupBy,
  Shift
} from './analytics';

// ========================================
// CONFIGURATION
// ========================================

const IST_OFFSET_MS = 19800000;
const DAY_MS = 86400000;

const MAX_RECORDS = 10000;

// ========================================
// HELPER FUNCTIONS
// ========================================

function textValue(value: unknown): string {

  return typeof value === 'string'
    ? value.trim()
    : '';
}

function todayIst(): string {

  return new Date(
    Date.now() + IST_OFFSET_MS
  ).toISOString().slice(0, 10);
}

function toMs(value: unknown): number | null {

  if (value instanceof Timestamp) {
    return value.toMillis();
  }

  return null;
}

// ========================================
// VALIDATE REPORT DATE
// ========================================

function parseDate(date: string): number {

  const ms = Date.parse(
    date + 'T00:00:00+05:30'
  );

  if (

    !/^\d{4}-\d{2}-\d{2}$/.test(date) ||

    !Number.isFinite(ms) ||

    new Date(ms + IST_OFFSET_MS)
      .toISOString()
      .slice(0, 10) !== date

  ) {

    throw new HandlerError(
      400,
      'invalid-argument',
      'Invalid date. Use YYYY-MM-DD.'
    );
  }

  return ms;
}

// ========================================
// REPORT OPTIONS
// ========================================

function parseOptions(
  input: Record<string, unknown>
) {

  const fromDate =

    textValue(input.fromDate) ||
    todayIst();

  const toDate =

    textValue(input.toDate) ||
    fromDate;

  const groupBy =

    textValue(input.groupBy) ||
    'day';

  const shift =

    textValue(input.shift) ||
    'all';

  const startMs = parseDate(fromDate);

  const endMs =
    parseDate(toDate) + DAY_MS;

  if (

    endMs <= startMs ||

    endMs - startMs > 3660 * DAY_MS

  ) {

    throw new HandlerError(
      400,
      'invalid-argument',
      'Invalid report date range.'
    );
  }

  if (
    !['hour', 'day', 'week', 'month']
      .includes(groupBy)
  ) {

    throw new HandlerError(
      400,
      'invalid-argument',
      'Invalid report grouping.'
    );
  }

  if (
    !['all', 'morning', 'afternoon', 'offShift']
      .includes(shift)
  ) {

    throw new HandlerError(
      400,
      'invalid-argument',
      'Invalid shift selection.'
    );
  }

  if (

    groupBy === 'hour' &&

    endMs - startMs > 31 * DAY_MS

  ) {

    throw new HandlerError(
      400,
      'invalid-argument',
      'Hourly reports support up to 31 days.'
    );
  }

  return {

    fromDate,

    toDate,

    startMs,

    endMs,

    groupBy: groupBy as GroupBy,

    shift: shift as Shift
  };
}

// ========================================
// VERIFY WORKER AUTHENTICATION
// ========================================

async function requireAnalyticsWorker(

  db: Firestore,

  auth: Auth,

  authorization: string

) {

  const token = authorization.match(

    /^Bearer\s+(\S+)$/i

  )?.[1];

  if (!token) {

    throw new HandlerError(
      401,
      'unauthenticated',
      'Worker login required.'
    );
  }

  let uid: string;

  try {

    const decoded =
      await auth.verifyIdToken(token, true);

    uid = decoded.uid;

  } catch {

    throw new HandlerError(
      401,
      'unauthenticated',
      'Invalid or expired login.'
    );
  }

  const snapshot = await db

    .collection('workers')

    .where('firebaseUid', '==', uid)

    .limit(2)

    .get();

  if (snapshot.size !== 1) {

    throw new HandlerError(
      403,
      'permission-denied',
      'Worker account not available.'
    );
  }

  const doc = snapshot.docs[0];

  const worker = doc.data();

  if (

    worker.active === false ||

    worker.status === 'inactive' ||

    worker.status === 'disabled'

  ) {

    throw new HandlerError(
      403,
      'permission-denied',
      'Worker account is inactive.'
    );
  }

  return {

    workerId: doc.id,

    uid,

    name: worker.name ?? ''
  };
}

// ========================================
// LOAD ACTUAL WORKER MEASUREMENTS
// ========================================

async function loadWorkerMeasurements(

  db: Firestore,

  workerUid: string,

  workerId: string,

  startMs: number,

  endMs: number

) {

  const readings:
    Record<string, unknown>[] = [];

  let scannedRecords = 0;

  const assignments = await db

    .collection('assignments')

    .where('activeUid', '==', workerUid)

    .get();

  const actualEndMs = Math.min(

    endMs,

    Date.now() + 1
  );

  if (actualEndMs <= startMs) {

    return readings;
  }

  for (const assignmentDoc of assignments.docs) {

    const assignment =
      assignmentDoc.data();

    // Confirm worker ownership.

    if (

      typeof assignment.workerId === 'string' &&

      assignment.workerId !== workerId

    ) {

      continue;
    }

    const effectiveFrom =
      toMs(assignment.effectiveFrom);

    const effectiveTo =
      toMs(assignment.effectiveTo);

    if (effectiveFrom === null) {

      continue;
    }

    if (

      assignment.effectiveTo != null &&

      effectiveTo === null

    ) {

      continue;
    }

    // Include only the assignment period.

    const queryStart = Math.max(

      startMs,

      effectiveFrom
    );

    const queryEnd = Math.min(

      actualEndMs,

      effectiveTo ??
      Number.POSITIVE_INFINITY
    );

    if (queryEnd <= queryStart) {

      continue;
    }

    const remaining =
      MAX_RECORDS - scannedRecords;

    const measurements = await assignmentDoc.ref

      .collection('measurements')

      .where(

        'measuredAt',

        '>=',

        Timestamp.fromMillis(queryStart)
      )

      .where(

        'measuredAt',

        '<',

        Timestamp.fromMillis(queryEnd)
      )

      .orderBy('measuredAt', 'asc')

      .limit(remaining + 1)

      .get();

    if (measurements.size > remaining) {

      throw new HandlerError(
        413,
        'failed-precondition',
        'Report contains too many readings. Select a shorter date range.'
      );
    }

    scannedRecords += measurements.size;

    for (const doc of measurements.docs) {

      const data = doc.data();

      const measuredAtMs =
        toMs(data.measuredAt);

      if (measuredAtMs === null) {

        continue;
      }

      // Reject records explicitly linked
      // to a different worker.

      if (

        typeof data.workerUid === 'string' &&

        data.workerUid !== workerUid

      ) {

        continue;
      }

      if (

        typeof data.workerId === 'string' &&

        data.workerId !== workerId

      ) {

        continue;
      }

      readings.push({

        readingId: doc.id,

        assignmentId: assignmentDoc.id,

        deviceId: assignment.deviceId,

        workerId,

        measuredAtMs,

        rawAdc: data.rawAdc,

        baseline: data.baseline,

        level: data.level,

        delta:

          typeof data.rawAdc === 'number' &&

          typeof data.baseline === 'number'

            ? Math.max(

                0,

                data.rawAdc - data.baseline
              )

            : null
      });
    }
  }

  return readings;
}

// ========================================
// SHARED REPORT GENERATOR
// ========================================

async function generateWorkerReport(

  db: Firestore,

  worker: {

    workerId: string;

    uid: string;

    name: string;
  },

  input: Record<string, unknown>

) {

  const options = parseOptions(input);

  const measurements =
    await loadWorkerMeasurements(

      db,

      worker.uid,

      worker.workerId,

      options.startMs,

      options.endMs
    );

  const analytics = calculateAnalytics(

    measurements,

    options.fromDate,

    options.toDate,

    options.groupBy,

    options.shift
  );

  return {

    ok: true,

    workerId: worker.workerId,

    workerName: worker.name,

    generatedAt:
      new Date().toISOString(),

    source: 'firebase',

    ...analytics
  };
}

// ========================================
// WORKER PERSONAL ANALYTICS
// ========================================

export async function getWorkerAnalytics(

  db: Firestore,

  auth: Auth,

  authorization: string,

  input: Record<string, unknown>

) {

  const worker =
    await requireAnalyticsWorker(

      db,

      auth,

      authorization
    );

  return generateWorkerReport(

    db,

    worker,

    input
  );
}

// ========================================
// MANAGER WORKER ANALYTICS
// ========================================

export async function getManagerAnalytics(

  db: Firestore,

  auth: Auth,

  authorization: string,

  input: Record<string, unknown>

) {

  await requireManager(

    auth,

    authorization
  );

  const workerId =
    textValue(input.workerId);

  if (
    !/^[A-Za-z0-9_-]{1,64}$/.test(workerId)
  ) {

    throw new HandlerError(
      400,
      'invalid-argument',
      'Valid Worker ID is required.'
    );
  }

  const snapshot = await db

    .collection('workers')

    .doc(workerId)

    .get();

  const worker = snapshot.data();

  if (!worker) {

    throw new HandlerError(
      404,
      'not-found',
      'Worker not found.'
    );
  }

  const uid =
    textValue(worker.firebaseUid);

  if (!uid) {

    throw new HandlerError(
      409,
      'failed-precondition',
      'Worker has no linked Firebase account.'
    );
  }

  return generateWorkerReport(

    db,

    {

      workerId,

      uid,

      name: worker.name ?? ''
    },

    input
  );
}
