// ========================================
// SHARED HISTORICAL ANALYTICS ENGINE
// ========================================

const HOUR = 3600000;
const DAY = 24 * HOUR;
const IST = 5.5 * HOUR;

export type GroupBy =
  'hour' | 'day' | 'week' | 'month';

export type Shift =
  'all' | 'morning' | 'afternoon' | 'offShift';

type Stats = {

  relativeSum: number;

  measurementCount: number;

  average: number | null;

  minReading: number | null;

  maxReading: number | null;

  highestAlertLevel: number | null;

  highSampleCount: number;

  hasData: boolean;
};

// ========================================
// EMPTY STATISTICS
// ========================================

function emptyStats(): Stats {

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

// ========================================
// ADD VALID SENSOR MEASUREMENT
// ========================================

function addSample(
  s: Stats,
  delta: number,
  level: number
) {

  s.relativeSum += delta;

  s.measurementCount++;

  s.average =
    s.relativeSum / s.measurementCount;

  s.minReading = Math.min(
    s.minReading ?? delta,
    delta
  );

  s.maxReading = Math.max(
    s.maxReading ?? delta,
    delta
  );

  s.highestAlertLevel = Math.max(
    s.highestAlertLevel ?? level,
    level
  );

  if (level === 3) {
    s.highSampleCount++;
  }

  s.hasData = true;
}

// ========================================
// INDIAN STANDARD TIME
// ========================================

function dateIst(ms: number): string {

  return new Date(ms + IST)
    .toISOString()
    .slice(0, 10);
}

// ========================================
// VALIDATE CALENDAR DATE
// ========================================

function midnightIst(date: string): number {

  const ms = Date.parse(
    date + 'T00:00:00+05:30'
  );

  if (
    !/^\d{4}-\d{2}-\d{2}$/.test(date) ||
    !Number.isFinite(ms) ||
    dateIst(ms) !== date
  ) {

    throw new Error(
      'Invalid calendar date. Use YYYY-MM-DD.'
    );
  }

  return ms;
}

// ========================================
// IDENTIFY WORKING SHIFT
// ========================================

function shiftOf(
  ms: number
): Exclude<Shift, 'all'> {

  const hour = new Date(ms + IST)
    .getUTCHours();

  // Morning: 8 AM - 12 PM

  if (hour >= 8 && hour < 12) {
    return 'morning';
  }

  // Afternoon: 3 PM - 6 PM

  if (hour >= 15 && hour < 18) {
    return 'afternoon';
  }

  // Measurements outside working shifts

  return 'offShift';
}

// ========================================
// CALENDAR PERIOD BOUNDARIES
// ========================================

function nextBoundary(
  ms: number,
  group: GroupBy
): number {

  const local = new Date(ms + IST);

  if (group === 'hour') {
    return ms + HOUR;
  }

  if (group === 'day') {
    return ms + DAY;
  }

  // Monday to Sunday calendar weeks

  if (group === 'week') {

    const weekday = local.getUTCDay();

    return ms +
      (7 - ((weekday + 6) % 7)) * DAY;
  }

  // Actual calendar month boundaries

  return Date.UTC(
    local.getUTCFullYear(),
    local.getUTCMonth() + 1,
    1
  ) - IST;
}

// ========================================
// SHIFT STATISTICS
// ========================================

function shifts() {

  return {

    morning: emptyStats(),

    afternoon: emptyStats(),

    offShift: emptyStats()
  };
}

// ========================================
// MAIN HISTORICAL ANALYTICS FUNCTION
// ========================================

export function calculateAnalytics(

  readings: readonly Record<string, unknown>[],

  fromDate: string,

  toDate: string,

  groupBy: GroupBy = 'day',

  selectedShift: Shift = 'all',

  nowMs: number = Date.now()

) {

  // Validate report configuration

  if (
    !['hour', 'day', 'week', 'month']
      .includes(groupBy) ||

    !['all', 'morning', 'afternoon', 'offShift']
      .includes(selectedShift)
  ) {

    throw new Error(
      'Invalid grouping or shift.'
    );
  }

  // Include both selected calendar dates

  const start = midnightIst(fromDate);

  const end = midnightIst(toDate) + DAY;

  if (
    end <= start ||

    end - start > 3660 * DAY ||

    (
      groupBy === 'hour' &&
      end - start > 31 * DAY
    )
  ) {

    throw new Error(
      'Invalid or excessive report range.'
    );
  }

  // Overall statistics

  const overall = emptyStats();

  const shiftBreakdown = shifts();

  // Individual reporting periods

  const rows: Array<{

    startMs: number;

    endMs: number;

    fromDate: string;

    toDate: string;

    label: string;

    scheduledHoliday: boolean;

    stats: Stats;

    shifts: ReturnType<typeof shifts>;

  }> = [];

  // ======================================
  // GENERATE REAL CALENDAR PERIODS
  // ======================================

  for (
    let cursor = start;
    cursor < end;
  ) {

    const stop = Math.min(
      end,
      nextBoundary(cursor, groupBy)
    );

    const first = dateIst(cursor);

    const last = dateIst(stop - 1);

    const hour = new Date(cursor + IST)
      .getUTCHours();

    const label =
      groupBy === 'hour'

        ? `${first} ${String(hour).padStart(2, '0')}:00`

        : first === last

          ? first

          : `${first} to ${last}`;

    rows.push({

      startMs: cursor,

      endMs: stop,

      fromDate: first,

      toDate: last,

      label,

      scheduledHoliday:

        first === last &&

        new Date(cursor + IST)
          .getUTCDay() === 0,

      stats: emptyStats(),

      shifts: shifts()
    });

    cursor = stop;
  }

  // ======================================
  // PROCESS ACTUAL SENSOR RECORDS
  // ======================================

  const seen = new Set<string>();

  for (const r of readings) {

    const ms = r.measuredAtMs;

    const raw = r.rawAdc;

    const baseline = r.baseline;

    const level = r.level;

    // Ignore invalid or future measurements

    if (

      typeof ms !== 'number' ||

      !Number.isFinite(ms) ||

      ms < start ||

      ms >= end ||

      ms > nowMs ||

      typeof raw !== 'number' ||

      !Number.isInteger(raw) ||

      raw < 0 ||

      raw > 4095 ||

      typeof baseline !== 'number' ||

      !Number.isInteger(baseline) ||

      baseline < 0 ||

      baseline > 4095 ||

      typeof level !== 'number' ||

      !Number.isInteger(level) ||

      level < 0 ||

      level > 3

    ) {

      continue;
    }

    // Identify shift

    const shift = shiftOf(ms);

    if (
      selectedShift !== 'all' &&
      shift !== selectedShift
    ) {

      continue;
    }

    // Prevent duplicate measurements

    if (
      typeof r.assignmentId === 'string' &&
      typeof r.readingId === 'string'
    ) {

      const key = JSON.stringify([
        r.assignmentId,
        r.readingId
      ]);

      if (seen.has(key)) {
        continue;
      }

      seen.add(key);
    }

    // ====================================
    // FIND MATCHING CALENDAR PERIOD
    // ====================================

    let lo = 0;

    let hi = rows.length - 1;

    while (lo <= hi) {

      const mid = Math.floor(
        (lo + hi) / 2
      );

      const row = rows[mid];

      if (ms < row.startMs) {

        hi = mid - 1;

      } else if (ms >= row.endMs) {

        lo = mid + 1;

      } else {

        // Actual relative MQ136 reading

        const delta = Math.max(
          0,
          raw - baseline
        );

        // Overall average

        addSample(
          overall,
          delta,
          level
        );

        // Overall shift average

        addSample(
          shiftBreakdown[shift],
          delta,
          level
        );

        // Individual period average

        addSample(
          row.stats,
          delta,
          level
        );

        // Individual period shift average

        addSample(
          row.shifts[shift],
          delta,
          level
        );

        break;
      }
    }
  }

  // ======================================
  // RETURN COMPLETE REPORT
  // ======================================

  return {

    fromDate,

    toDate,

    timezone: 'Asia/Kolkata',

    unit: 'relative sensor units',

    averageType: 'sample-average',

    groupBy,

    selectedShift,

    overall,

    shiftBreakdown,

    rows
  };
}
