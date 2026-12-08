import { Auth } from 'firebase-admin/auth';

import {
  Firestore,
  Timestamp
} from 'firebase-admin/firestore';

import { HandlerError } from './handlers';

// ========================================
// TIME CONFIGURATION
// ========================================

const IST_OFFSET_MS = 19800000;
const DAY_MS = 86400000;

// ========================================
// HELPER FUNCTIONS
// ========================================

function textValue(value: unknown): string {

  return typeof value === 'string'
    ? value.trim()
    : '';
}

function toMs(value: any): number | null {

  if (value == null) return null;

  if (typeof value.toMillis === 'function') {
    return value.toMillis();
  }

  if (
    typeof value === 'number' &&
    Number.isFinite(value)
  ) {
    return value;
  }

  if (typeof value === 'string') {

    const parsed = Date.parse(value);

    return Number.isFinite(parsed)
      ? parsed
      : null;
  }

  return null;
}

function toIso(value: any): string | null {

  const ms = toMs(value);

  return ms === null
    ? null
    : new Date(ms).toISOString();
}

function getIstDate(ms: number): string {

  return new Date(ms + IST_OFFSET_MS)
    .toISOString()
    .slice(0, 10);
}

function parseIstDate(value: string): number {

  if (!/^\d{4}-\d{2}-\d{2}$/.test(value)) {

    throw new HandlerError(
      400,
      'invalid-argument',
      'Invalid calendar date.'
    );
  }

  const ms = Date.parse(
    value + 'T00:00:00+05:30'
  );

  if (
    !Number.isFinite(ms) ||
    getIstDate(ms) !== value
  ) {

    throw new HandlerError(
      400,
      'invalid-argument',
      'Invalid calendar date.'
    );
  }

  return ms;
}

// ========================================
// RESOLVE WORKER ACCOUNT
// ========================================

async function resolveWorker(
  db: Firestore,
  uid: string
) {

  const snapshot = await db
    .collection('workers')
    .where('firebaseUid', '==', uid)
    .limit(2)
    .get();

  if (snapshot.size !== 1) {

    throw new HandlerError(
      403,
      'permission-denied',
      'No unique worker profile linked to this account.'
    );
  }

  const doc = snapshot.docs[0];

  const data = doc.data();

  if (
    data.active === false ||
    data.status === 'inactive' ||
    data.status === 'disabled'
  ) {

    throw new HandlerError(
      403,
      'permission-denied',
      'Worker account is inactive.'
    );
  }

  return {

    workerId: doc.id,

    firebaseUid: uid,

    name: data.name ?? '',

    email: data.email ?? '',

    department: data.department ?? '',

    jobTitle: data.jobTitle ?? '',

    employeeCode:
      data.employeeCode ?? doc.id,

    active: true
  };
}

// ========================================
// VERIFY WORKER AUTHENTICATION
// ========================================

export async function requireWorker(
  db: Firestore,
  auth: Auth,
  authorization: string
) {

  const token = authorization
    .match(/^Bearer\s+(\S+)$/i)?.[1];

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
      'Invalid or expired worker session.'
    );
  }

  return resolveWorker(db, uid);
}

// ========================================
// GET WORKER ASSIGNMENTS
// ========================================

async function getWorkerAssignments(
  db: Firestore,
  uid: string
) {

  const snapshot = await db
    .collection('assignments')
    .where('activeUid', '==', uid)
    .get();

  return snapshot.docs;
}

// ========================================
// CURRENT WATCH ASSIGNMENT
// ========================================

async function resolveActiveAssignment(
  db: Firestore,
  worker: Awaited<
    ReturnType<typeof resolveWorker>
  >
) {

  const assignments =
    await getWorkerAssignments(
      db,
      worker.firebaseUid
    );

  const activeAssignments =
    assignments.filter(doc => {

      const data = doc.data();

      return (
        data.effectiveTo == null &&
        data.effectiveFrom != null
      );
    });

  if (activeAssignments.length === 0) {

    return {
      assignment: null,
      watch: null
    };
  }

  if (activeAssignments.length > 1) {

    throw new HandlerError(
      409,
      'failed-precondition',
      'Multiple active watch assignments.'
    );
  }

  const doc = activeAssignments[0];

  const data = doc.data();

  const deviceId = textValue(data.deviceId);

  if (!deviceId) {

    throw new HandlerError(
      409,
      'failed-precondition',
      'Invalid watch assignment.'
    );
  }

  const deviceDoc = await db
    .collection('devices')
    .doc(deviceId)
    .get();

  const device = deviceDoc.data();

  if (
    !device ||
    device.currentAssignmentId !== doc.id
  ) {

    return {
      assignment: null,
      watch: null
    };
  }

  const assignment = {

    assignmentId: doc.id,

    deviceId,

    workerId: worker.workerId,

    workerName: worker.name,

    startedAt: toIso(data.effectiveFrom),

    endedAt: null,

    active: true,

    shift: data.shift ?? 'morning'
  };

  const watch = {

    deviceId,

    label:
      device.label ?? deviceId,

    hardwareModel:
      device.hardwareModel ??
      'ESP32-C3 Super Mini',

    sensorModel: 'MQ136',

    freshnessIntervalSec:
      Number(device.freshnessIntervalSec) ||
      120,

    activeShift:
      data.shift ?? 'morning'
  };

  return {
    assignment,
    watch
  };
}

// ========================================
// WORKER LOGIN
// ========================================

export async function loginWorker(
  db: Firestore,
  auth: Auth,
  body: Record<string, unknown>
) {

  const email = textValue(body.email)
    .toLowerCase();

  const password =
    typeof body.password === 'string'
      ? body.password
      : '';

  const apiKey = (
    process.env.FIREBASE_WEB_API_KEY ?? ''
  ).trim();

  if (!apiKey) {

    throw new HandlerError(
      503,
      'failed-precondition',
      'Firebase authentication is not configured.'
    );
  }

  if (
    !email ||
    !password ||
    email.length > 254 ||
    password.length > 128
  ) {

    throw new HandlerError(
      400,
      'invalid-argument',
      'Valid email and password are required.'
    );
  }

  const response = await fetch(

    'https://identitytoolkit.googleapis.com/v1/accounts:signInWithPassword?key=' +
    encodeURIComponent(apiKey),

    {

      method: 'POST',

      headers: {
        'Content-Type': 'application/json'
      },

      body: JSON.stringify({

        email,

        password,

        returnSecureToken: true
      }),

      signal: AbortSignal.timeout(15000)
    }
  );

  const result: any =
    await response.json();

  if (!response.ok || !result.idToken) {

    throw new HandlerError(
      401,
      'unauthenticated',
      'Invalid worker email or password.'
    );
  }

  const worker = await requireWorker(

    db,

    auth,

    `Bearer ${result.idToken}`
  );

  const { assignment, watch } =
    await resolveActiveAssignment(
      db,
      worker
    );

  return {

    ok: true,

    token: result.idToken,

    worker,

    assignment,

    watch,

    expiresAt: new Date(
      Date.now() +
      Number(result.expiresIn || 3600) * 1000
    ).toISOString()
  };
}

// ========================================
// WORKER PROFILE AND SESSION
// ========================================

export async function getWorkerProfile(

  db: Firestore,

  auth: Auth,

  authorization: string
) {

  const worker = await requireWorker(
    db,
    auth,
    authorization
  );

  const { assignment, watch } =
    await resolveActiveAssignment(
      db,
      worker
    );

  return {

    ok: true,

    worker,

    assignment,

    watch
  };
}

// ========================================
// WORKER WATCH ASSIGNMENT
// ========================================

export async function getWorkerAssignment(

  db: Firestore,

  auth: Auth,

  authorization: string
) {

  const worker = await requireWorker(
    db,
    auth,
    authorization
  );

  const { assignment, watch } =
    await resolveActiveAssignment(
      db,
      worker
    );

  return {

    ok: true,

    assignment,

    watch
  };
}

// ========================================
// WORKER LIVE SENSOR DATA
// ========================================

export async function getWorkerLive(

  db: Firestore,

  auth: Auth,

  authorization: string
) {

  const worker = await requireWorker(
    db,
    auth,
    authorization
  );

  const { assignment, watch } =
    await resolveActiveAssignment(
      db,
      worker
    );

  const offline = {

    ok: true,

    status: 'offline',

    reading: null,

    assignment,

    watch
  };

  if (!assignment) {

    return offline;
  }

  const snapshot = await db

    .collection('assignments')

    .doc(assignment.assignmentId)

    .collection('live')

    .doc('current')

    .get();

  const data = snapshot.data();

  if (!data) {

    return offline;
  }

  const measuredAtMs =
    toMs(data.measuredAt);

  const startedAtMs =
    toMs(assignment.startedAt);

  const freshnessIntervalSec =

    Number(data.freshnessIntervalSec) ||

    watch?.freshnessIntervalSec ||

    120;

  if (
    measuredAtMs === null ||
    startedAtMs === null ||
    measuredAtMs < startedAtMs
  ) {

    return offline;
  }

  const ageMs =
    Date.now() - measuredAtMs;

  if (
    ageMs < 0 ||
    ageMs > freshnessIntervalSec * 1000
  ) {

    return offline;
  }

  const rawAdc = Number(data.rawAdc);

  const baseline = Number(data.baseline);

  const level = Number(data.level);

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

    return offline;
  }

  return {

    ok: true,

    status: 'online',

    assignment,

    watch,

    reading: {

      deviceId: assignment.deviceId,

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
// WORKER HISTORICAL MEASUREMENTS
// ========================================

export async function getWorkerHistory(

  db: Firestore,

  auth: Auth,

  authorization: string,

  fromDate: string,

  toDate: string
) {

  const worker = await requireWorker(
    db,
    auth,
    authorization
  );

  const today = getIstDate(Date.now());

  const startMs = parseIstDate(
    fromDate || today
  );

  const endMs = Math.min(

    parseIstDate(toDate || today) +
      DAY_MS,

    Date.now() + 1
  );

  if (startMs >= endMs) {

    throw new HandlerError(
      400,
      'invalid-argument',
      'Invalid historical date range.'
    );
  }

  const assignments =
    await getWorkerAssignments(
      db,
      worker.firebaseUid
    );

  const measurements:
    Record<string, unknown>[] = [];

  // Fail explicitly instead of silently
  // truncating long historical reports.

  const MAX_RECORDS = 100000;

  for (const assignmentDoc of assignments) {

    const assignment =
      assignmentDoc.data();

    const assignmentStart =
      toMs(assignment.effectiveFrom);

    const assignmentEnd =
      toMs(assignment.effectiveTo);

    if (assignmentStart === null) {
      continue;
    }

    const queryStart = Math.max(
      startMs,
      assignmentStart
    );

    const queryEnd = Math.min(
      endMs,
      assignmentEnd ?? endMs
    );

    if (queryStart >= queryEnd) {
      continue;
    }

    const remaining =
      MAX_RECORDS - measurements.length;

    const snapshot = await assignmentDoc.ref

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

    if (snapshot.size > remaining) {

      throw new HandlerError(
        413,
        'failed-precondition',
        'Large report requires historical aggregation.'
      );
    }

    for (const doc of snapshot.docs) {

      const data = doc.data();

      const measuredAtMs =
        toMs(data.measuredAt);

      if (measuredAtMs === null) {
        continue;
      }

      const rawAdc =
        Number(data.rawAdc);

      const baseline =
        Number(data.baseline);

      const level =
        Number(data.level);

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

        continue;
      }

      const delta = Math.max(
        0,
        rawAdc - baseline
      );

      measurements.push({

        readingId:
          data.readingId ?? doc.id,

        assignmentId:
          assignmentDoc.id,

        deviceId:
          assignment.deviceId,

        workerId:
          worker.workerId,

        workerName:
          worker.name,

        measuredAt:
          new Date(measuredAtMs)
            .toISOString(),

        measuredAtMs,

        rawAdc,

        baseline,

        delta,

        level,

        shiftDateIst:
          getIstDate(measuredAtMs),

        freshnessIntervalSec:
          Number(
            assignment.freshnessIntervalSec
          ) || 120
      });
    }
  }

  measurements.sort(

    (a, b) =>

      Number(b.measuredAtMs) -
      Number(a.measuredAtMs)
  );

  return {

    ok: true,

    workerId: worker.workerId,

    fromDate: fromDate || today,

    toDate: toDate || today,

    totalMeasurements:
      measurements.length,

    measurements,

    hourlyRecords: []
  };
}

// ========================================
// WORKER ALERT HISTORY
// ========================================

export async function getWorkerAlerts(

  db: Firestore,

  auth: Auth,

  authorization: string
) {

  const worker = await requireWorker(
    db,
    auth,
    authorization
  );

  const assignments =
    await getWorkerAssignments(
      db,
      worker.firebaseUid
    );

  const alerts:
    Record<string, unknown>[] = [];

  for (const assignmentDoc of assignments) {

    const assignment =
      assignmentDoc.data();

    const assignmentStart =
      toMs(assignment.effectiveFrom);

    const assignmentEnd =
      toMs(assignment.effectiveTo);

    if (assignmentStart === null) {
      continue;
    }

    const snapshot = await assignmentDoc.ref

      .collection('alerts')

      .orderBy('startedAt', 'desc')

      .get();

    for (const doc of snapshot.docs) {

      const data = doc.data();

      const startedAtMs =
        toMs(data.startedAt);

      const endedAtMs =
        toMs(data.endedAt);

      if (
        startedAtMs === null ||
        startedAtMs < assignmentStart ||
        (
          assignmentEnd !== null &&
          startedAtMs >= assignmentEnd
        )
      ) {

        continue;
      }

      alerts.push({

        alertId:
          data.alertId ?? doc.id,

        assignmentId:
          assignmentDoc.id,

        deviceId:
          assignment.deviceId,

        workerId:
          worker.workerId,

        workerName:
          worker.name,

        startedAt:
          toIso(data.startedAt),

        endedAt:
          endedAtMs !== null
            ? new Date(
                Math.min(
                  endedAtMs,
                  assignmentEnd ?? endedAtMs
                )
              ).toISOString()
            : null,

        peakAt:
          toIso(data.peakAt),

        highestLevel:
          data.highestLevel ?? null,

        peakReading:
          data.peakDelta ?? null,

        triggerReading:
          data.triggerDelta ?? null,

        peakAdc:
          data.peakAdc ?? null,

        sampleCount:
          data.sampleCount ?? null,

        status:
          data.status ?? null
      });
    }
  }

  alerts.sort(

    (a, b) =>

      Date.parse(String(b.startedAt)) -

      Date.parse(String(a.startedAt))
  );

  return {

    ok: true,

    workerId: worker.workerId,

    alerts
  };
}
