import { Auth } from 'firebase-admin/auth';

import {
  Firestore,
  Timestamp
} from 'firebase-admin/firestore';

import { HandlerError } from './handlers';
import { requireManager } from './managerRoutes';
import { calculateAnalytics } from './analytics';

// ========================================
// CONFIGURATION
// ========================================

const IST_OFFSET_MS = 19800000;
const DAY_MS = 86400000;

const MAX_HISTORY_RECORDS = 10000;
const MAX_ALERT_RECORDS = 5000;
const MAX_HISTORY_DAYS = 31;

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

    const ms = value.toMillis();

    return Number.isFinite(ms) ? ms : null;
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

function validSensorValues(
  rawAdc: number,
  baseline: number,
  level: number
): boolean {

  return (

    Number.isInteger(rawAdc) &&
    rawAdc >= 0 &&
    rawAdc <= 4095 &&

    Number.isInteger(baseline) &&
    baseline >= 0 &&
    baseline <= 4095 &&

    Number.isInteger(level) &&
    level >= 0 &&
    level <= 3
  );
}

// ========================================
// WORKER PROFILE TYPE
// ========================================

interface WorkerProfile {

  workerId: string;

  firebaseUid: string;

  name: string;

  email: string;

  department: string;

  jobTitle: string;

  employeeCode: string;

  active: boolean;
}

// ========================================
// FORMAT WORKER PROFILE
// ========================================

function formatWorker(
  workerId: string,
  data: Record<string, unknown>
): WorkerProfile {

  return {

    workerId,

    firebaseUid:
      textValue(data.firebaseUid),

    name:
      textValue(data.name),

    email:
      textValue(data.email),

    department:
      textValue(data.department),

    jobTitle:
      textValue(data.jobTitle),

    employeeCode:
      textValue(data.employeeCode) ||
      workerId,

    active:
      data.active !== false &&
      data.status !== 'inactive' &&
      data.status !== 'disabled'
  };
}

// ========================================
// RESOLVE WORKER ACCOUNT
// ========================================

async function resolveWorker(
  db: Firestore,
  uid: string
): Promise<WorkerProfile> {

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

  const worker = formatWorker(
    doc.id,
    doc.data()
  );

  if (!worker.active) {

    throw new HandlerError(
      403,
      'permission-denied',
      'Worker account is inactive.'
    );
  }

  return worker;
}

// ========================================
// VERIFY WORKER AUTHENTICATION
// ========================================

export async function requireWorker(

  db: Firestore,

  auth: Auth,

  authorization: string

): Promise<WorkerProfile> {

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
// VERIFY HISTORICAL OWNERSHIP
// ========================================

function belongsToWorker(

  data: Record<string, unknown>,

  worker: WorkerProfile

): boolean {

  if (
    data.workerId != null &&
    data.workerId !== worker.workerId
  ) {
    return false;
  }

  if (
    data.workerUid != null &&
    data.workerUid !== worker.firebaseUid
  ) {
    return false;
  }

  return true;
}

// ========================================
// GET WORKER ASSIGNMENTS
// ========================================

async function getWorkerAssignments(

  db: Firestore,

  worker: WorkerProfile

) {

  const snapshot = await db

    .collection('assignments')

    .where(
      'activeUid',
      '==',
      worker.firebaseUid
    )

    .get();

  return snapshot.docs.filter(doc => {

    const data = doc.data();

    return belongsToWorker(
      data,
      worker
    );
  });
}

// ========================================
// CURRENT WATCH ASSIGNMENT
// ========================================

async function resolveActiveAssignment(

  db: Firestore,

  worker: WorkerProfile

) {

  const assignments =
    await getWorkerAssignments(
      db,
      worker
    );

  const activeAssignments =
    assignments.filter(doc => {

      const data = doc.data();

      const startedAt =
        toMs(data.effectiveFrom);

      return (

        data.effectiveTo == null &&

        startedAt !== null &&

        startedAt <= Date.now()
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

  const deviceId =
    textValue(data.deviceId);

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

  const device =
    deviceDoc.data();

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

    startedAt:
      toIso(data.effectiveFrom),

    endedAt: null,

    active: true,

    shift:
      data.shift ?? 'morning'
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
      data.shift ?? 'morning',

    active:
      device.active !== false &&
      device.tokenRevoked !== true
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

  const email =
    textValue(body.email).toLowerCase();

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

      Number(result.expiresIn || 3600) *
      1000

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

  if (
    !assignment ||
    !watch ||
    !watch.active
  ) {
    return offline;
  }

  const snapshot = await db

    .collection('assignments')

    .doc(assignment.assignmentId)

    .collection('live')

    .doc('current')

    .get();

  const data = snapshot.data();

  if (
    !data ||
    !belongsToWorker(data, worker)
  ) {
    return offline;
  }

  const measuredAtMs =
    toMs(data.measuredAt);

  const startedAtMs =
    toMs(assignment.startedAt);

  const freshnessIntervalSec =

    Number(data.freshnessIntervalSec) ||

    watch.freshnessIntervalSec ||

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

  const rawAdc = data.rawAdc;

  const baseline = data.baseline;

  const level = data.level;

  if (
    !validSensorValues(
      rawAdc,
      baseline,
      level
    )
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

      delta:
        Math.max(0, rawAdc - baseline),

      level,

      measuredAtMs,

      freshnessIntervalSec
    }
  };
}

// ========================================
// VALIDATE HISTORICAL DATE RANGE
// ========================================

function historyRange(

  fromDate: string,

  toDate: string

) {

  const today =
    getIstDate(Date.now());

  const from =
    fromDate || today;

  const to =
    toDate || from;

  const startMs =
    parseIstDate(from);

  const requestedEnd =
    parseIstDate(to) + DAY_MS;

  if (
    requestedEnd <= startMs ||
    requestedEnd - startMs >
      MAX_HISTORY_DAYS * DAY_MS
  ) {

    throw new HandlerError(
      400,
      'invalid-argument',
      'Detailed history supports up to 31 days. Use Reports for longer periods.'
    );
  }

  return {

    fromDate: from,

    toDate: to,

    startMs,

    endMs: Math.min(
      requestedEnd,
      Date.now() + 1
    )
  };
}

// ========================================
// SHARED HISTORICAL MEASUREMENTS
// ========================================

async function loadWorkerHistory(

  db: Firestore,

  worker: WorkerProfile,

  fromDate: string,

  toDate: string

) {

  const range = historyRange(
    fromDate,
    toDate
  );

  const assignments =
    await getWorkerAssignments(
      db,
      worker
    );

  const measurements:
    Record<string, unknown>[] = [];

  let scanned = 0;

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

    if (
      assignment.effectiveTo != null &&
      assignmentEnd === null
    ) {
      continue;
    }

    const queryStart = Math.max(

      range.startMs,

      assignmentStart
    );

    const queryEnd = Math.min(

      range.endMs,

      assignmentEnd ?? range.endMs
    );

    if (queryStart >= queryEnd) {
      continue;
    }

    const remaining =
      MAX_HISTORY_RECORDS - scanned;

    const snapshot =
      await assignmentDoc.ref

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
        'Too many individual readings. Select a shorter date range or use Reports.'
      );
    }

    scanned += snapshot.size;

    for (const doc of snapshot.docs) {

      const data = doc.data();

      if (!belongsToWorker(data, worker)) {
        continue;
      }

      const measuredAtMs =
        toMs(data.measuredAt);

      if (
        measuredAtMs === null ||
        measuredAtMs < queryStart ||
        measuredAtMs >= queryEnd
      ) {
        continue;
      }

      const rawAdc = data.rawAdc;

      const baseline = data.baseline;

      const level = data.level;

      if (
        !validSensorValues(
          rawAdc,
          baseline,
          level
        )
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
          assignment.workerName ??
          worker.name,

        measuredAt:
          new Date(measuredAtMs)
            .toISOString(),

        measuredAtMs,

        rawAdc,

        baseline,

        delta,

        relativeDiff: delta,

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

  // Use the existing shared analytics engine
  // for consistent hourly calculations.

  const report = calculateAnalytics(

    measurements,

    range.fromDate,

    range.toDate,

    'hour',

    'all'
  );

  const hourlyRecords = report.rows

    .map(row => {

      const istHour = new Date(

        row.startMs + IST_OFFSET_MS

      ).getUTCHours();

      const shift =

        istHour >= 8 && istHour < 12

          ? 'morning'

          : istHour >= 15 && istHour < 18

            ? 'afternoon'

            : 'offShift';

      return {

        ...row,

        ...row.stats,

        date:
          getIstDate(row.startMs),

        hour: istHour,

        hourKey:
          String(istHour)
            .padStart(2, '0'),

        shift,

        averageReading:
          row.stats.average,

        highestReading:
          row.stats.maxReading,

        recordedSamples:
          row.stats.measurementCount,

        highAlertSamples:
          row.stats.highSampleCount,

        status:
          row.stats.hasData

            ? 'recorded'

            : row.scheduledHoliday

              ? 'holiday'

              : 'no-data'
      };
    });

  return {

    ok: true,

    workerId: worker.workerId,

    fromDate: range.fromDate,

    toDate: range.toDate,

    totalMeasurements:
      measurements.length,

    measurements,

    hourlyRecords
  };
}

// ========================================
// WORKER PERSONAL HISTORY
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

  return loadWorkerHistory(

    db,

    worker,

    fromDate,

    toDate
  );
}

// ========================================
// LOAD WORKER FOR MANAGER ACCESS
// ========================================

async function loadManagedWorker(

  db: Firestore,

  workerId: string

): Promise<WorkerProfile> {

  if (
    !/^[A-Za-z0-9_-]{1,64}$/
      .test(workerId)
  ) {

    throw new HandlerError(
      400,
      'invalid-argument',
      'Invalid Worker ID.'
    );
  }

  const snapshot = await db

    .collection('workers')

    .doc(workerId)

    .get();

  const data = snapshot.data();

  if (!data) {

    throw new HandlerError(
      404,
      'not-found',
      'Worker not found.'
    );
  }

  const worker = formatWorker(
    snapshot.id,
    data
  );

  if (!worker.firebaseUid) {

    throw new HandlerError(
      409,
      'failed-precondition',
      'Worker authentication account is missing.'
    );
  }

  // Managers may inspect historical records
  // belonging to inactive workers.

  return worker;
}

// ========================================
// MANAGER ACCESS TO WORKER HISTORY
// ========================================

export async function getManagerWorkerHistory(

  db: Firestore,

  auth: Auth,

  authorization: string,

  workerId: string,

  fromDate: string,

  toDate: string

) {

  await requireManager(
    auth,
    authorization
  );

  const worker =
    await loadManagedWorker(
      db,
      workerId
    );

  const history =
    await loadWorkerHistory(

      db,

      worker,

      fromDate,

      toDate
    );

  return {

    ...history,

    workerName: worker.name,

    worker
  };
}

// ========================================
// ALERT DATE FILTERING
// ========================================

function alertRange(

  fromDate: string,

  toDate: string

) {

  const startMs = fromDate

    ? parseIstDate(fromDate)

    : Date.UTC(2024, 0, 1);

  const endMs = toDate

    ? Math.min(

        parseIstDate(toDate) + DAY_MS,

        Date.now() + 1
      )

    : Date.now() + 1;

  if (startMs >= endMs) {

    throw new HandlerError(
      400,
      'invalid-argument',
      'Invalid alert date range.'
    );
  }

  return {

    startMs,

    endMs
  };
}

// ========================================
// SHARED ALERT HISTORY
// ========================================

async function loadWorkerAlerts(

  db: Firestore,

  worker: WorkerProfile,

  fromDate = '',

  toDate = '',

  budget = { remaining: MAX_ALERT_RECORDS }

) {

  const range = alertRange(
    fromDate,
    toDate
  );

  const assignments =
    await getWorkerAssignments(
      db,
      worker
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

    if (
      assignment.effectiveTo != null &&
      assignmentEnd === null
    ) {
      continue;
    }

    const queryStart = Math.max(

      range.startMs,

      assignmentStart
    );

    const queryEnd = Math.min(

      range.endMs,

      assignmentEnd ?? range.endMs
    );

    if (queryStart >= queryEnd) {
      continue;
    }

    const snapshot =
      await assignmentDoc.ref

        .collection('alerts')

        .where(
          'startedAt',
          '>=',
          Timestamp.fromMillis(queryStart)
        )

        .where(
          'startedAt',
          '<',
          Timestamp.fromMillis(queryEnd)
        )

        .orderBy('startedAt', 'desc')

        .limit(budget.remaining + 1)

        .get();

    if (snapshot.size > budget.remaining) {

      throw new HandlerError(
        413,
        'failed-precondition',
        'Too many alert records. Select a shorter date range.'
      );
    }

    budget.remaining -= snapshot.size;

    for (const doc of snapshot.docs) {

      const data = doc.data();

      if (!belongsToWorker(data, worker)) {
        continue;
      }

      const startedAtMs =
        toMs(data.startedAt);

      const endedAtMs =
        toMs(data.endedAt);

      const lastElevatedAtMs =
        toMs(data.lastElevatedAt);

      if (
        startedAtMs === null ||
        startedAtMs < queryStart ||
        startedAtMs >= queryEnd
      ) {
        continue;
      }

      let status =
        textValue(data.status) ||
        'active_or_unknown';

      let effectiveEnd = endedAtMs;

      // An ended assignment is not a
      // currently monitored alert.

      if (assignmentEnd !== null) {

        if (effectiveEnd !== null) {

          effectiveEnd = Math.min(
            effectiveEnd,
            assignmentEnd
          );
        }

        status = 'ended';
      }

      const freshnessIntervalSec =
        Number(
          assignment.freshnessIntervalSec
        ) || 120;

      const ageMs =
        lastElevatedAtMs === null

          ? Number.POSITIVE_INFINITY

          : Date.now() - lastElevatedAtMs;

      const isCurrent =

        assignmentEnd === null &&

        endedAtMs === null &&

        status === 'active_or_unknown' &&

        ageMs >= 0 &&

        ageMs <=
          freshnessIntervalSec * 1000;

      alerts.push({

        alertId:
          data.alertId ?? doc.id,

        assignmentId:
          assignmentDoc.id,

        deviceId:
          assignment.deviceId,

        watchId:
          assignment.deviceId,

        workerId:
          worker.workerId,

        workerName:
          assignment.workerName ??
          worker.name,

        startedAt:
          new Date(startedAtMs)
            .toISOString(),

        endedAt:
          effectiveEnd !== null

            ? new Date(effectiveEnd)
                .toISOString()

            : null,

        peakAt:
          toIso(data.peakAt),

        lastElevatedAt:
          toIso(data.lastElevatedAt),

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

        status,

        isCurrent,

        monitoringStatus:

          isCurrent

            ? 'current'

            : status === 'ended'

              ? 'ended'

              : 'unknown'
      });
    }
  }

  alerts.sort(

    (a, b) =>

      Date.parse(String(b.startedAt)) -

      Date.parse(String(a.startedAt))
  );

  return alerts;
}

// ========================================
// WORKER PERSONAL ALERT HISTORY
// ========================================

export async function getWorkerAlerts(

  db: Firestore,

  auth: Auth,

  authorization: string,

  fromDate = '',

  toDate = ''

) {

  const worker =
    await requireWorker(

      db,

      auth,

      authorization
    );

  const alerts =
    await loadWorkerAlerts(

      db,

      worker,

      fromDate,

      toDate
    );

  return {

    ok: true,

    workerId: worker.workerId,

    totalAlerts:
      alerts.length,

    alerts,

    currentAlerts:
      alerts.filter(
        alert => alert.isCurrent === true
      ),

    historicalAlerts:
      alerts.filter(
        alert => alert.isCurrent !== true
      )
  };
}

// ========================================
// MANAGER COMPANY-WIDE ALERT HISTORY
// ========================================

export async function getManagerAlerts(

  db: Firestore,

  auth: Auth,

  authorization: string,

  input: Record<string, unknown> = {}

) {

  await requireManager(
    auth,
    authorization
  );

  const workerId =
    textValue(input.workerId);

  const fromDate =
    textValue(input.fromDate);

  const toDate =
    textValue(input.toDate);

  alertRange(
    fromDate,
    toDate
  );

  let workers: WorkerProfile[];

  if (workerId) {

    workers = [

      await loadManagedWorker(
        db,
        workerId
      )
    ];

  } else {

    const snapshot =
      await db.collection('workers').get();

    workers = snapshot.docs

      .map(doc =>

        formatWorker(
          doc.id,
          doc.data()
        )
      )

      .filter(worker =>

        worker.firebaseUid.length > 0
      );
  }

  const budget = {
    remaining: MAX_ALERT_RECORDS
  };

  const alerts:
    Record<string, unknown>[] = [];

  for (const worker of workers) {

    const workerAlerts =
      await loadWorkerAlerts(

        db,

        worker,

        fromDate,

        toDate,

        budget
      );

    alerts.push(...workerAlerts);
  }

  alerts.sort(

    (a, b) =>

      Date.parse(String(b.startedAt)) -

      Date.parse(String(a.startedAt))
  );

  const currentAlerts =
    alerts.filter(
      alert => alert.isCurrent === true
    );

  const historicalAlerts =
    alerts.filter(
      alert => alert.isCurrent !== true
    );

  return {

    ok: true,

    workerId:
      workerId || null,

    fromDate:
      fromDate || null,

    toDate:
      toDate || null,

    totalAlerts:
      alerts.length,

    activeAlertCount:
      currentAlerts.length,

    alerts,

    currentAlerts,

    historicalAlerts
  };
}
