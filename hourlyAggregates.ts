import {
  FieldValue,
  DocumentReference,
  Transaction,
  Timestamp
} from 'firebase-admin/firestore';

const HOUR_MS = 3600000;
const DAY_MS = 86400000;
const IST_OFFSET_MS = 19800000;

const MAX_DAILY_READINGS = 5000;

// AGGREGATE TYPES

export interface AggregateStats {
  relativeSum: number;
  measurementCount: number;
  average: number | null;
  minReading: number | null;
  maxReading: number | null;
  highestAlertLevel: number | null;
  highSampleCount: number;
  hasData: boolean;
}

export interface AggregateReading {
  measuredAtMs: number;
  rawAdc: number;
  baseline: number;
  level: number;
}

export type AggregateShift =
  'morning' | 'afternoon' | 'offShift';

export interface DailyAggregate {
  date: string;
  overall: AggregateStats;
  morning: AggregateStats;
  afternoon: AggregateStats;
  offShift: AggregateStats;
  hours: Record<string, AggregateStats>;
}

// EMPTY STATISTICS

export function emptyAggregate(): AggregateStats {

  return {
    relativeSum: 0,
    measurementCount: 0,
    average: null,
    minReading: null,
    maxReading: null,
    highestAlertLevel: null,
    highSampleCount: 0,
    hasData: false
  };
}

// INDIAN STANDARD TIME

export function aggregateDateIst(
  measuredAtMs: number
): string {

  return new Date(
    measuredAtMs + IST_OFFSET_MS
  ).toISOString().slice(0, 10);
}

export function aggregateHourIst(
  measuredAtMs: number
): number {

  return new Date(
    measuredAtMs + IST_OFFSET_MS
  ).getUTCHours();
}

export function aggregateHourStartMs(
  measuredAtMs: number
): number {

  return (
    Math.floor(
      (measuredAtMs + IST_OFFSET_MS) /
      HOUR_MS
    ) * HOUR_MS
  ) - IST_OFFSET_MS;
}

// SHIFT IDENTIFICATION

export function aggregateShift(
  hour: number
): AggregateShift {

  if (hour >= 8 && hour < 12) {
    return 'morning';
  }

  if (hour >= 15 && hour < 18) {
    return 'afternoon';
  }

  return 'offShift';
}

// VALIDATE SENSOR READING

export function validAggregateReading(
  reading: AggregateReading
): boolean {

  return (

    Number.isFinite(reading.measuredAtMs) &&

    Number.isInteger(reading.rawAdc) &&
    reading.rawAdc >= 0 &&
    reading.rawAdc <= 4095 &&

    Number.isInteger(reading.baseline) &&
    reading.baseline >= 0 &&
    reading.baseline <= 4095 &&

    Number.isInteger(reading.level) &&
    reading.level >= 0 &&
    reading.level <= 3
  );
}

// ADD ONE ACTUAL MEASUREMENT

export function addAggregateReading(
  previous: AggregateStats,
  reading: AggregateReading
): AggregateStats {

  if (!validAggregateReading(reading)) {
    return previous;
  }

  const delta = Math.max(
    0,
    reading.rawAdc - reading.baseline
  );

  const relativeSum =
    previous.relativeSum + delta;

  const measurementCount =
    previous.measurementCount + 1;

  return {

    relativeSum,

    measurementCount,

    average:
      relativeSum / measurementCount,

    minReading:
      Math.min(
        previous.minReading ?? delta,
        delta
      ),

    maxReading:
      Math.max(
        previous.maxReading ?? delta,
        delta
      ),

    highestAlertLevel:
      Math.max(
        previous.highestAlertLevel ??
          reading.level,
        reading.level
      ),

    highSampleCount:
      previous.highSampleCount +
      (reading.level === 3 ? 1 : 0),

    hasData: true
  };
}

// MERGE AGGREGATES

export function mergeAggregates(
  first: AggregateStats,
  second: AggregateStats
): AggregateStats {

  if (!first.hasData) {
    return { ...second };
  }

  if (!second.hasData) {
    return { ...first };
  }

  const relativeSum =
    first.relativeSum +
    second.relativeSum;

  const measurementCount =
    first.measurementCount +
    second.measurementCount;

  const minimum = [
    first.minReading,
    second.minReading
  ].filter(
    (v): v is number => v !== null
  );

  const maximum = [
    first.maxReading,
    second.maxReading
  ].filter(
    (v): v is number => v !== null
  );

  const levels = [
    first.highestAlertLevel,
    second.highestAlertLevel
  ].filter(
    (v): v is number => v !== null
  );

  return {

    relativeSum,

    measurementCount,

    average:
      measurementCount > 0
        ? relativeSum / measurementCount
        : null,

    minReading:
      minimum.length > 0
        ? Math.min(...minimum)
        : null,

    maxReading:
      maximum.length > 0
        ? Math.max(...maximum)
        : null,

    highestAlertLevel:
      levels.length > 0
        ? Math.max(...levels)
        : null,

    highSampleCount:
      first.highSampleCount +
      second.highSampleCount,

    hasData:
      measurementCount > 0
  };
}

// CREATE EMPTY DAILY SUMMARY

export function emptyDailyAggregate(
  date: string
): DailyAggregate {

  return {

    date,

    overall: emptyAggregate(),

    morning: emptyAggregate(),

    afternoon: emptyAggregate(),

    offShift: emptyAggregate(),

    hours: {}
  };
}

// UPDATE DAILY AND HOURLY SUMMARIES

export function updateDailyAggregate(
  previous: DailyAggregate,
  reading: AggregateReading
): DailyAggregate {

  if (!validAggregateReading(reading)) {
    return previous;
  }

  const date =
    aggregateDateIst(reading.measuredAtMs);

  if (previous.date !== date) {

    throw new Error(
      'Aggregate date mismatch.'
    );
  }

  const hour =
    aggregateHourIst(reading.measuredAtMs);

  const hourKey =
    String(hour).padStart(2, '0');

  const shift =
    aggregateShift(hour);

  const updated: DailyAggregate = {

    ...previous,

    hours: {
      ...previous.hours
    }
  };

  updated.overall =
    addAggregateReading(
      previous.overall,
      reading
    );

  updated[shift] =
    addAggregateReading(
      previous[shift],
      reading
    );

  updated.hours[hourKey] =
    addAggregateReading(
      previous.hours[hourKey] ??
        emptyAggregate(),
      reading
    );

  return updated;
}

// VALIDATE CALENDAR DATE

function midnightIst(date: string): number {

  const ms = Date.parse(
    date + 'T00:00:00+05:30'
  );

  if (
    !/^\d{4}-\d{2}-\d{2}$/.test(date) ||
    !Number.isFinite(ms) ||
    aggregateDateIst(ms) !== date
  ) {

    throw new Error(
      'Invalid aggregate calendar date.'
    );
  }

  return ms;
}

// LOAD ASSIGNMENT BOUNDARIES

async function readAssignmentBounds(
  tx: Transaction,
  assignmentRef: DocumentReference,
  workerId: string | null,
  workerUid: string | null
) {

  const snapshot =
    await tx.get(assignmentRef);

  const assignment = snapshot.data();

  if (!assignment) {

    throw new Error(
      'Assignment not found.'
    );
  }

  const ownerId =
    typeof assignment.workerId === 'string'
      ? assignment.workerId
      : null;

  const ownerUid =
    typeof assignment.activeUid === 'string'
      ? assignment.activeUid
      : null;

  if (
    ownerId !== workerId ||
    ownerUid !== workerUid
  ) {

    throw new Error(
      'Assignment ownership mismatch.'
    );
  }

  if (
    !(assignment.effectiveFrom instanceof Timestamp)
  ) {

    throw new Error(
      'Invalid assignment start time.'
    );
  }

  if (
    assignment.effectiveTo != null &&
    !(assignment.effectiveTo instanceof Timestamp)
  ) {

    throw new Error(
      'Invalid assignment end time.'
    );
  }

  return {

    fromMs:
      assignment.effectiveFrom.toMillis(),

    toMs:
      assignment.effectiveTo instanceof Timestamp
        ? assignment.effectiveTo.toMillis()
        : Number.POSITIVE_INFINITY
  };
}

// REBUILD ONE DAY FROM ORIGINAL MEASUREMENTS

async function rebuildDailyAggregate(
  tx: Transaction,
  assignmentRef: DocumentReference,
  date: string,
  workerId: string | null,
  workerUid: string | null
): Promise<DailyAggregate> {

  const bounds =
    await readAssignmentBounds(
      tx,
      assignmentRef,
      workerId,
      workerUid
    );

  const midnight =
    midnightIst(date);

  const startMs =
    Math.max(
      midnight,
      bounds.fromMs
    );

  const endMs =
    Math.min(
      midnight + DAY_MS,
      bounds.toMs
    );

  let daily =
    emptyDailyAggregate(date);

  if (endMs <= startMs) {
    return daily;
  }

  const query = assignmentRef

    .collection('measurements')

    .where(
      'measuredAt',
      '>=',
      Timestamp.fromMillis(startMs)
    )

    .where(
      'measuredAt',
      '<',
      Timestamp.fromMillis(endMs)
    )

    .orderBy('measuredAt', 'asc')

    .limit(MAX_DAILY_READINGS + 1);

  const snapshot =
    await tx.get(query);

  if (snapshot.size > MAX_DAILY_READINGS) {

    throw new Error(
      'Daily backfill limit exceeded.'
    );
  }

  for (const doc of snapshot.docs) {

    const data = doc.data();

    if (
      !(data.measuredAt instanceof Timestamp)
    ) {
      continue;
    }

    // Prevent cross-worker data mixing.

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

    const reading: AggregateReading = {

      measuredAtMs:
        data.measuredAt.toMillis(),

      rawAdc: data.rawAdc,

      baseline: data.baseline,

      level: data.level
    };

    if (
      !validAggregateReading(reading)
    ) {
      continue;
    }

    daily = updateDailyAggregate(
      daily,
      reading
    );
  }

  return daily;
}

// PREPARE INCREMENTAL INGESTION UPDATE

export async function prepareAggregateUpdate(
  tx: Transaction,
  assignmentRef: DocumentReference,
  reading: AggregateReading,
  workerId: string | null,
  workerUid: string | null
): Promise<() => void> {

  if (!validAggregateReading(reading)) {

    throw new Error(
      'Invalid aggregate reading.'
    );
  }

  const date =
    aggregateDateIst(
      reading.measuredAtMs
    );

  const ref = assignmentRef
    .collection('dailyAggregates')
    .doc(date);

  const snapshot =
    await tx.get(ref);

  const stored =
    snapshot.data();

  if (
    stored &&
    (
      stored.workerId !== workerId ||
      stored.workerUid !== workerUid
    )
  ) {

    throw new Error(
      'Aggregate ownership mismatch.'
    );
  }

  let previous: DailyAggregate;

  if (
    stored &&
    stored.schemaVersion === 1 &&
    stored.coverageComplete === true &&
    stored.assignmentId === assignmentRef.id &&
    stored.date === date
  ) {

    previous =
      stored as DailyAggregate;

  } else {

    // Reconstruct older or incomplete
    // aggregates using original records.

    previous = await rebuildDailyAggregate(

      tx,

      assignmentRef,

      date,

      workerId,

      workerUid
    );
  }

  // The ingestion transaction has not
  // created the new measurement yet.

  const updated =
    updateDailyAggregate(
      previous,
      reading
    );

  return () => {

    tx.set(ref, {

      ...updated,

      assignmentId:
        assignmentRef.id,

      workerId,

      workerUid,

      schemaVersion: 1,

      coverageComplete: true,

      updatedAt:
        FieldValue.serverTimestamp()
    });
  };
}

// BACKFILL EXISTING HISTORICAL DAY
//
// Reconstructs rather than adds totals.
// Running it repeatedly does not
// duplicate measurements.

export async function backfillDailyAggregate(
  assignmentRef: DocumentReference,
  date: string,
  workerId: string | null,
  workerUid: string | null
): Promise<DailyAggregate> {

  return assignmentRef.firestore
    .runTransaction(async tx => {

      const ref = assignmentRef

        .collection('dailyAggregates')

        .doc(date);

      // Read aggregate to coordinate
      // with concurrent watch uploads.

      await tx.get(ref);

      const daily =
        await rebuildDailyAggregate(

          tx,

          assignmentRef,

          date,

          workerId,

          workerUid
        );

      tx.set(ref, {

        ...daily,

        assignmentId:
          assignmentRef.id,

        workerId,

        workerUid,

        schemaVersion: 1,

        coverageComplete: true,

        backfilledAt:
          FieldValue.serverTimestamp(),

        updatedAt:
          FieldValue.serverTimestamp()
      });

      return daily;
    });
}
