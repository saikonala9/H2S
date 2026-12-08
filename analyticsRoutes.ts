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

import {
  AggregateStats,
  DailyAggregate,
  emptyAggregate,
  emptyDailyAggregate,
  updateDailyAggregate,
  mergeAggregates,
  aggregateShift
} from './hourlyAggregates';

// CONFIGURATION

const IST_OFFSET_MS = 19800000;
const DAY_MS = 86400000;
const HOUR_MS = 3600000;

const MAX_LEGACY_READINGS = 10000;

// BASIC HELPERS

function textValue(value: unknown): string {
  return typeof value === 'string'
    ? value.trim()
    : '';
}

function dateIst(ms: number): string {
  return new Date(ms + IST_OFFSET_MS)
    .toISOString()
    .slice(0, 10);
}

function todayIst(): string {
  return dateIst(Date.now());
}

function toMs(value: unknown): number | null {
  return value instanceof Timestamp
    ? value.toMillis()
    : null;
}

// VALIDATE CALENDAR DATE

function parseDate(date: string): number {

  const ms = Date.parse(
    date + 'T00:00:00+05:30'
  );

  if (
    !/^\d{4}-\d{2}-\d{2}$/.test(date) ||
    !Number.isFinite(ms) ||
    dateIst(ms) !== date
  ) {

    throw new HandlerError(
      400,
      'invalid-argument',
      'Invalid date. Use YYYY-MM-DD.'
    );
  }

  return ms;
}

// REPORT CONFIGURATION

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

type ReportOptions =
  ReturnType<typeof parseOptions>;

interface ReportWorker {
  workerId: string;
  uid: string;
  name: string;
}

// VERIFY WORKER IDENTITY

async function requireAnalyticsWorker(
  db: Firestore,
  auth: Auth,
  authorization: string
): Promise<ReportWorker> {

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

    name: textValue(worker.name)
  };
}

// VERIFY AGGREGATE STATISTICS

function validStats(
  value: unknown
): value is AggregateStats {

  if (
    typeof value !== 'object' ||
    value === null
  ) {
    return false;
  }

  const s = value as AggregateStats;

  if (
    !Number.isSafeInteger(s.measurementCount) ||
    s.measurementCount < 0 ||
    !Number.isSafeInteger(s.relativeSum) ||
    s.relativeSum < 0 ||
    s.relativeSum >
      s.measurementCount * 4095 ||
    !Number.isSafeInteger(s.highSampleCount) ||
    s.highSampleCount < 0 ||
    s.highSampleCount > s.measurementCount ||
    s.hasData !== (s.measurementCount > 0)
  ) {
    return false;
  }

  if (s.measurementCount === 0) {

    return (
      s.relativeSum === 0 &&
      s.average === null &&
      s.minReading === null &&
      s.maxReading === null &&
      s.highestAlertLevel === null
    );
  }

  return (
    typeof s.average === 'number' &&
    Number.isFinite(s.average) &&
    Math.abs(
      s.average -
      s.relativeSum / s.measurementCount
    ) < 0.000001 &&

    typeof s.minReading === 'number' &&
    Number.isInteger(s.minReading) &&
    s.minReading >= 0 &&

    typeof s.maxReading === 'number' &&
    Number.isInteger(s.maxReading) &&
    s.maxReading <= 4095 &&
    s.maxReading >= s.minReading &&

    s.average >= s.minReading &&
    s.average <= s.maxReading &&

    typeof s.highestAlertLevel === 'number' &&
    Number.isInteger(s.highestAlertLevel) &&
    s.highestAlertLevel >= 0 &&
    s.highestAlertLevel <= 3
  );
}

// MERGE DAY STATISTICS

function mergeDays(
  first: DailyAggregate,
  second: DailyAggregate
): DailyAggregate {

  const result: DailyAggregate = {

    date: first.date,

    overall: mergeAggregates(
      first.overall,
      second.overall
    ),

    morning: mergeAggregates(
      first.morning,
      second.morning
    ),

    afternoon: mergeAggregates(
      first.afternoon,
      second.afternoon
    ),

    offShift: mergeAggregates(
      first.offShift,
      second.offShift
    ),

    hours: {
      ...first.hours
    }
  };

  for (
    const [hour, stats]
    of Object.entries(second.hours)
  ) {

    result.hours[hour] =
      mergeAggregates(

        result.hours[hour] ??
          emptyAggregate(),

        stats
      );
  }

  return result;
}

// LOAD VERIFIED WORKER HISTORY

async function loadWorkerDays(
  db: Firestore,
  worker: ReportWorker,
  options: ReportOptions
) {

  const days = new Map<
    string,
    DailyAggregate
  >();

  let legacyReadCount = 0;
  let aggregateDaysUsed = 0;
  let rawDaysUsed = 0;

  const nowMs = Date.now();

  const assignments = await db
    .collection('assignments')
    .where('activeUid', '==', worker.uid)
    .get();

  // Store data from multiple assignments
  // under the same calendar date.

  function saveDay(day: DailyAggregate) {

    const existing =
      days.get(day.date);

    days.set(

      day.date,

      existing
        ? mergeDays(existing, day)
        : day
    );
  }

  for (const assignmentDoc of assignments.docs) {

    const assignment =
      assignmentDoc.data();

    if (
      typeof assignment.workerId === 'string' &&
      assignment.workerId !== worker.workerId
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

    const startMs = Math.max(
      options.startMs,
      effectiveFrom
    );

    const endMs = Math.min(
      options.endMs,
      effectiveTo ??
        Number.POSITIVE_INFINITY,
      nowMs + 1
    );

    if (endMs <= startMs) {
      continue;
    }

    const firstDate =
      dateIst(startMs);

    const lastDate =
      dateIst(endMs - 1);

    // Load existing daily aggregates.

    const aggregateSnapshot =
      await assignmentDoc.ref
        .collection('dailyAggregates')
        .where('date', '>=', firstDate)
        .where('date', '<=', lastDate)
        .get();

    const trustedDays =
      new Map<string, DailyAggregate>();

    for (const doc of aggregateSnapshot.docs) {

      const data = doc.data();

      // Only explicitly verified complete
      // aggregates may replace raw readings.

      if (
        data.schemaVersion !== 1 ||
        data.coverageComplete !== true ||
        data.assignmentId !== assignmentDoc.id ||
        data.workerUid !== worker.uid ||
        (
          data.workerId !== worker.workerId &&
          data.workerId !== null
        ) ||
        data.date !== doc.id ||
        !validStats(data.overall) ||
        !validStats(data.morning) ||
        !validStats(data.afternoon) ||
        !validStats(data.offShift) ||
        !data.hours ||
        typeof data.hours !== 'object'
      ) {
        continue;
      }

      const hours = Object.entries(data.hours);

      if (
        hours.some(([key, value]) =>

          !/^(0[0-9]|1[0-9]|2[0-3])$/
            .test(key) ||

          !validStats(value)
        )
      ) {
        continue;
      }

      let check = emptyAggregate();

      for (const [, value] of hours) {

        check = mergeAggregates(
          check,
          value as AggregateStats
        );
      }

      if (
        check.measurementCount !==
          data.overall.measurementCount ||

        check.relativeSum !==
          data.overall.relativeSum ||

        check.highSampleCount !==
          data.overall.highSampleCount
      ) {
        continue;
      }

      trustedDays.set(
        data.date,
        data as DailyAggregate
      );
    }

    // Review each actual calendar date.

    for (

      let dayStart = parseDate(firstDate);

      dayStart <= parseDate(lastDate);

      dayStart += DAY_MS

    ) {

      const date =
        dateIst(dayStart);

      const dayEnd =
        dayStart + DAY_MS;

      const queryStart = Math.max(
        startMs,
        dayStart
      );

      const queryEnd = Math.min(
        endMs,
        dayEnd
      );

      if (queryEnd <= queryStart) {
        continue;
      }

      const trusted =
        trustedDays.get(date);

      // Use aggregates only for complete,
      // past calendar-day windows.

      if (
        trusted &&
        queryStart === dayStart &&
        queryEnd === dayEnd
      ) {

        saveDay(trusted);

        aggregateDaysUsed++;

        continue;
      }

      // Read actual original measurements
      // when aggregates are absent or incomplete.

      const remaining =
        MAX_LEGACY_READINGS - legacyReadCount;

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
          'Historical aggregates require backfilling. Select a shorter date range.'
        );
      }

      legacyReadCount += snapshot.size;

      let daily =
        emptyDailyAggregate(date);

      for (const doc of snapshot.docs) {

        const d = doc.data();

        const measuredAtMs =
          toMs(d.measuredAt);

        if (measuredAtMs === null) {
          continue;
        }

        if (
          typeof d.workerUid === 'string' &&
          d.workerUid !== worker.uid
        ) {
          continue;
        }

        if (
          typeof d.workerId === 'string' &&
          d.workerId !== worker.workerId
        ) {
          continue;
        }

        if (
          typeof d.rawAdc !== 'number' ||
          typeof d.baseline !== 'number' ||
          typeof d.level !== 'number'
        ) {
          continue;
        }

        daily = updateDailyAggregate(

          daily,

          {

            measuredAtMs,

            rawAdc: d.rawAdc,

            baseline: d.baseline,

            level: d.level
          }
        );
      }

      saveDay(daily);

      rawDaysUsed++;
    }
  }

  return {

    days,

    aggregateDaysUsed,

    rawDaysUsed,

    legacyReadCount
  };
}

// GENERATE SHARED HISTORICAL REPORT

async function generateWorkerReport(
  db: Firestore,
  worker: ReportWorker,
  input: Record<string, unknown>
) {

  const options =
    parseOptions(input);

  const loaded =
    await loadWorkerDays(
      db,
      worker,
      options
    );

  // Use the existing analytics engine
  // to generate real calendar boundaries.

  const report = calculateAnalytics(

    [],

    options.fromDate,

    options.toDate,

    options.groupBy,

    options.shift
  );

  // Merge hourly statistics into the
  // requested report periods.

  for (const daily of loaded.days.values()) {

    const midnight =
      parseDate(daily.date);

    for (
      const [hourKey, stats]
      of Object.entries(daily.hours)
    ) {

      const hour =
        Number(hourKey);

      const shift =
        aggregateShift(hour);

      if (
        options.shift !== 'all' &&
        options.shift !== shift
      ) {
        continue;
      }

      const hourMs =
        midnight + hour * HOUR_MS;

      let lo = 0;
      let hi = report.rows.length - 1;

      while (lo <= hi) {

        const mid =
          Math.floor((lo + hi) / 2);

        const row =
          report.rows[mid];

        if (hourMs < row.startMs) {

          hi = mid - 1;

        } else if (
          hourMs >= row.endMs
        ) {

          lo = mid + 1;

        } else {

          row.stats = mergeAggregates(
            row.stats,
            stats
          );

          row.shifts[shift] =
            mergeAggregates(
              row.shifts[shift],
              stats
            );

          report.overall =
            mergeAggregates(
              report.overall,
              stats
            );

          report.shiftBreakdown[shift] =
            mergeAggregates(
              report.shiftBreakdown[shift],
              stats
            );

          break;
        }
      }
    }
  }

  // Return identical report formats to
  // the manager and worker websites.

  return {

    ok: true,

    workerId: worker.workerId,

    workerName: worker.name,

    generatedAt:
      new Date().toISOString(),

    source: 'firebase',

    ...report,

    dataSources: {

      aggregateDaysUsed:
        loaded.aggregateDaysUsed,

      rawDaysUsed:
        loaded.rawDaysUsed,

      legacyReadCount:
        loaded.legacyReadCount
    },

    rows: report.rows.map(row => ({

      ...row,

      status:
        row.stats.hasData
          ? 'recorded'
          : row.scheduledHoliday
            ? 'holiday'
            : 'no-data'
    }))
  };
}

// WORKER PERSONAL ANALYTICS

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

// MANAGER ANALYTICS FOR SELECTED WORKER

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
    !/^[A-Za-z0-9_-]{1,64}$/
      .test(workerId)
  ) {

    throw new HandlerError(
      400,
      'invalid-argument',
      'Valid Worker ID is required.'
    );
  }

  const snapshot =
    await db.collection('workers')
      .doc(workerId)
      .get();

  const worker =
    snapshot.data();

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

      name: textValue(worker.name)
    },

    input
  );
}
