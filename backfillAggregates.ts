import {
  initializeApp,
  getApps,
  cert
} from 'firebase-admin/app';

import {
  getFirestore,
  Timestamp
} from 'firebase-admin/firestore';

import {
  backfillDailyAggregate,
  aggregateDateIst
} from './hourlyAggregates';

// ========================================
// CONFIGURATION
// ========================================

const DAY_MS = 86400000;

const MAX_DAYS_PER_RUN = 31;

const PAUSE_BETWEEN_DAYS_MS = 500;

// ========================================
// FIREBASE INITIALIZATION
// ========================================

function initializeFirebase() {

  if (getApps().length > 0) {
    return getApps()[0];
  }

  const projectId =
    process.env.FIREBASE_PROJECT_ID;

  const serviceAccountJson =
    process.env.FIREBASE_SERVICE_ACCOUNT_JSON;

  if (!projectId || !serviceAccountJson) {

    throw new Error(
      'Missing Firebase environment variables.'
    );
  }

  const serviceAccount =
    JSON.parse(serviceAccountJson);

  if (serviceAccount.project_id !== projectId) {

    throw new Error(
      'Firebase project ID mismatch.'
    );
  }

  return initializeApp({

    projectId,

    credential: cert(serviceAccount)
  });
}

// ========================================
// DATE VALIDATION
// ========================================

function parseDate(date: string): number {

  const ms = Date.parse(
    date + 'T00:00:00+05:30'
  );

  if (
    !/^\d{4}-\d{2}-\d{2}$/.test(date) ||
    !Number.isFinite(ms) ||
    aggregateDateIst(ms) !== date
  ) {

    throw new Error(
      'Invalid date. Use YYYY-MM-DD.'
    );
  }

  return ms;
}

// ========================================
// CONTROL DATABASE REQUEST FREQUENCY
// ========================================

function pause(ms: number): Promise<void> {

  return new Promise(resolve =>
    setTimeout(resolve, ms)
  );
}

// ========================================
// HISTORICAL AGGREGATION
// ========================================

async function runBackfill(): Promise<void> {

  const assignmentId =
    process.env.BACKFILL_ASSIGNMENT_ID?.trim();

  const fromDate =
    process.env.BACKFILL_FROM_DATE?.trim();

  const toDate =
    process.env.BACKFILL_TO_DATE?.trim();

  const execute =
    process.env.BACKFILL_EXECUTE === 'true';

  if (!assignmentId || !fromDate || !toDate) {

    throw new Error(
      'Set BACKFILL_ASSIGNMENT_ID, ' +
      'BACKFILL_FROM_DATE and BACKFILL_TO_DATE.'
    );
  }

  if (
    !/^[A-Za-z0-9_-]{1,128}$/
      .test(assignmentId)
  ) {

    throw new Error(
      'Invalid assignment ID.'
    );
  }

  const startMs = parseDate(fromDate);

  const endMs = parseDate(toDate) + DAY_MS;

  const requestedDays =
    (endMs - startMs) / DAY_MS;

  if (
    requestedDays <= 0 ||
    requestedDays > MAX_DAYS_PER_RUN
  ) {

    throw new Error(
      'Backfill supports 1 to 31 days per run.'
    );
  }

  const app = initializeFirebase();

  const db = getFirestore(app);

  const assignmentRef = db

    .collection('assignments')

    .doc(assignmentId);

  const snapshot =
    await assignmentRef.get();

  if (!snapshot.exists) {

    throw new Error(
      'Assignment not found.'
    );
  }

  const assignment = snapshot.data()!;

  const workerId =
    typeof assignment.workerId === 'string'
      ? assignment.workerId
      : null;

  const workerUid =
    typeof assignment.activeUid === 'string'
      ? assignment.activeUid
      : null;

  if (
    !(assignment.effectiveFrom instanceof Timestamp)
  ) {

    throw new Error(
      'Assignment start time is invalid.'
    );
  }

  if (
    assignment.effectiveTo != null &&
    !(assignment.effectiveTo instanceof Timestamp)
  ) {

    throw new Error(
      'Assignment end time is invalid.'
    );
  }

  const assignmentStart =
    assignment.effectiveFrom.toMillis();

  const assignmentEnd =
    assignment.effectiveTo instanceof Timestamp
      ? assignment.effectiveTo.toMillis()
      : Number.POSITIVE_INFINITY;

  const effectiveStart =
    Math.max(startMs, assignmentStart);

  const effectiveEnd =
    Math.min(
      endMs,
      assignmentEnd,
      Date.now() + 1
    );

  if (effectiveEnd <= effectiveStart) {

    console.log(
      'No overlapping assignment dates.'
    );

    return;
  }

  // ======================================
  // BACKFILL SUMMARY
  // ======================================

  console.log(
    '===================================='
  );

  console.log(
    'H2S HISTORICAL AGGREGATE BACKFILL'
  );

  console.log(
    '===================================='
  );

  console.log(
    'Assignment:', assignmentId
  );

  console.log(
    'Worker:', workerId ?? 'Legacy assignment'
  );

  console.log(
    'From:', fromDate
  );

  console.log(
    'To:', toDate
  );

  console.log(
    'Mode:', execute ? 'EXECUTE' : 'PREVIEW'
  );

  let completedDays = 0;

  let skippedDays = 0;

  let failedDays = 0;

  let totalMeasurements = 0;

  // ======================================
  // PROCESS EACH CALENDAR DATE
  // ======================================

  for (
    let dayStart = startMs;
    dayStart < endMs;
    dayStart += DAY_MS
  ) {

    const date =
      aggregateDateIst(dayStart);

    const dayEnd =
      dayStart + DAY_MS;

    if (
      dayEnd <= effectiveStart ||
      dayStart >= effectiveEnd
    ) {

      skippedDays++;

      continue;
    }

    const aggregateRef = assignmentRef

      .collection('dailyAggregates')

      .doc(date);

    try {

      const existing =
        await aggregateRef.get();

      const data = existing.data();

      // Skip verified complete aggregates.

      if (
        data &&
        data.schemaVersion === 1 &&
        data.coverageComplete === true &&
        data.assignmentId === assignmentId &&
        data.workerId === workerId &&
        data.workerUid === workerUid &&
        data.date === date
      ) {

        skippedDays++;

        console.log(
          date,
          'Already complete.'
        );

        continue;
      }

      // Preview mode does not write data.

      if (!execute) {

        console.log(
          date,
          'Requires backfill.'
        );

        continue;
      }

      // Reconstruct from real measurements.

      const result =
        await backfillDailyAggregate(

          assignmentRef,

          date,

          workerId,

          workerUid
        );

      const count =
        result.overall.measurementCount;

      completedDays++;

      totalMeasurements += count;

      console.log(

        date,

        'Completed.',

        'Measurements:', count,

        'Average:', result.overall.average,

        'Peak:', result.overall.maxReading
      );

      await pause(
        PAUSE_BETWEEN_DAYS_MS
      );

    } catch (error) {

      failedDays++;

      console.error(

        'Backfill failed:',

        date,

        error instanceof Error
          ? error.message
          : String(error)
      );

      // Stop instead of repeatedly consuming
      // resources after a database failure.

      break;
    }
  }

  // ======================================
  // FINAL RESULT
  // ======================================

  console.log(
    '===================================='
  );

  console.log(
    'BACKFILL RESULT'
  );

  console.log(
    'Completed days:', completedDays
  );

  console.log(
    'Skipped days:', skippedDays
  );

  console.log(
    'Failed days:', failedDays
  );

  console.log(
    'Measurements processed:',
    totalMeasurements
  );

  if (!execute) {

    console.log(
      'Preview finished. No data was written.'
    );

  } else {

    console.log(
      failedDays === 0
        ? 'Backfill completed.'
        : 'Backfill stopped after an error.'
    );
  }

  console.log(
    '===================================='
  );

  if (failedDays > 0) {

    process.exitCode = 1;
  }
}

// ========================================
// SCRIPT ENTRY POINT
// ========================================

runBackfill()

  .catch(error => {

    console.error(

      'Fatal backfill error:',

      error instanceof Error
        ? error.message
        : String(error)
    );

    process.exitCode = 1;
  });
