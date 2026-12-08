import {
  FieldValue,
  DocumentReference,
  Transaction
} from 'firebase-admin/firestore';

const HOUR_MS = 3600000;
const IST_OFFSET_MS = 19800000;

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

// CREATE EMPTY STATISTICS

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

// IDENTIFY IST CALENDAR DATE

export function aggregateDateIst(
  measuredAtMs: number
): string {
  return new Date(
    measuredAtMs + IST_OFFSET_MS
  ).toISOString().slice(0, 10);
}

// IDENTIFY IST HOUR

export function aggregateHourIst(
  measuredAtMs: number
): number {
  return new Date(
    measuredAtMs + IST_OFFSET_MS
  ).getUTCHours();
}

// IDENTIFY WORKING SHIFT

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

// ADD ONE ACTUAL READING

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
        previous.highestAlertLevel ?? reading.level,
        reading.level
      ),

    highSampleCount:
      previous.highSampleCount +
      (reading.level === 3 ? 1 : 0),

    hasData: true
  };
}

// MERGE MULTIPLE PERIODS
// Uses sample counts instead of averaging averages.

export function mergeAggregates(
  first: AggregateStats,
  second: AggregateStats
): AggregateStats {

  if (!first.hasData) return { ...second };

  if (!second.hasData) return { ...first };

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

// DAILY AGGREGATE STRUCTURE

export interface DailyAggregate {
  date: string;
  overall: AggregateStats;
  morning: AggregateStats;
  afternoon: AggregateStats;
  offShift: AggregateStats;
  hours: Record<string, AggregateStats>;
}

// CREATE EMPTY DAY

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

// ADD READING TO DAILY AND HOURLY TOTALS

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
    throw new Error('Aggregate date mismatch.');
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

// CALCULATE HOUR START TIME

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

// PREPARE FIREBASE AGGREGATE UPDATE
//
// Must be called inside the same transaction
// as creation of a new, non-duplicate reading.
//
// Call before any transaction writes.
//
// The returned function performs the write.

export async function prepareAggregateUpdate(
  tx: Transaction,
  assignmentRef: DocumentReference,
  reading: AggregateReading,
  workerId: string | null,
  workerUid: string | null
): Promise<() => void> {

  if (!validAggregateReading(reading)) {
    throw new Error('Invalid aggregate reading.');
  }

  const date =
    aggregateDateIst(reading.measuredAtMs);

  const ref = assignmentRef
    .collection('dailyAggregates')
    .doc(date);

  const snapshot = await tx.get(ref);

  const stored = snapshot.data();

  if (
    stored &&
    (
      stored.workerId !== workerId ||
      stored.workerUid !== workerUid
    )
  ) {
    throw new Error('Aggregate ownership mismatch.');
  }

  const previous: DailyAggregate =
    stored
      ? stored as DailyAggregate
      : emptyDailyAggregate(date);

  const updated =
    updateDailyAggregate(
      previous,
      reading
    );

  return () => {

    tx.set(ref, {

      ...updated,

      assignmentId: assignmentRef.id,

      workerId,

      workerUid,

      schemaVersion: 1,

      updatedAt:
        FieldValue.serverTimestamp()
    });
  };
}
