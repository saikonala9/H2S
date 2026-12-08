// ========================================
// H2S WATCH SHIFT CALCULATION ENGINE
// ========================================

export const DEFAULT_CADENCE_SEC = 60;

const HOUR_MS = 3600000;

const DAY_MS = 86400000;

const IST_OFFSET_MS = 19800000;

export type ShiftName =
  'morning' | 'afternoon';

export interface ShiftSample {

  readingId: string;

  measuredAtMs: number;

  rawAdc: number;

  baseline?: number;

  delta?: number;

  level?: number;

  cadenceSec?: number;
}

// ========================================
// SHIFT CONFIGURATION
// ========================================

export const SHIFT_CONFIG = {

  morning: {

    startHour: 8,

    endHour: 12,

    label: 'Morning Shift'
  },

  afternoon: {

    startHour: 15,

    endHour: 18,

    label: 'Afternoon Shift'
  }
};

// ========================================
// DATE AND TIME FUNCTIONS
// ========================================

export function getIstDateString(
  timestampMs: number
): string {

  return new Date(
    timestampMs + IST_OFFSET_MS
  )
    .toISOString()
    .slice(0, 10);
}

function getMidnightUtcMs(
  date: string
): number {

  const ms = Date.parse(
    date + 'T00:00:00+05:30'
  );

  if (

    !/^\d{4}-\d{2}-\d{2}$/.test(date) ||

    !Number.isFinite(ms) ||

    getIstDateString(ms) !== date

  ) {

    throw new Error(
      'Invalid IST calendar date.'
    );
  }

  return ms;
}

// ========================================
// SHIFT BOUNDARIES
// ========================================

export function getShiftBoundsUtcMs(

  date: string,

  shift: ShiftName

) {

  const midnight =
    getMidnightUtcMs(date);

  const config =
    SHIFT_CONFIG[shift];

  return {

    shiftStartMs:

      midnight +
      config.startHour * HOUR_MS,

    shiftEndMs:

      midnight +
      config.endHour * HOUR_MS
  };
}

export function getMorningShiftBoundsUtcMs(
  date: string
) {

  return getShiftBoundsUtcMs(
    date,
    'morning'
  );
}

export function getAfternoonShiftBoundsUtcMs(
  date: string
) {

  return getShiftBoundsUtcMs(
    date,
    'afternoon'
  );
}

// ========================================
// IDENTIFY SHIFT FROM TIMESTAMP
// ========================================

export function getShiftName(

  measuredAtMs: number

): ShiftName | 'offShift' {

  const localHour = new Date(

    measuredAtMs + IST_OFFSET_MS

  ).getUTCHours();

  if (

    localHour >= 8 &&

    localHour < 12

  ) {

    return 'morning';
  }

  if (

    localHour >= 15 &&

    localHour < 18

  ) {

    return 'afternoon';
  }

  return 'offShift';
}

// ========================================
// IDENTIFY SUNDAY
// ========================================

export function isSundayIst(
  date: string
): boolean {

  const midnight =
    getMidnightUtcMs(date);

  return new Date(

    midnight + IST_OFFSET_MS

  ).getUTCDay() === 0;
}

// ========================================
// FIND AFFECTED CALENDAR DATES
// ========================================

export function getAffectedShiftDatesIst(

  measuredAtMs: number,

  cadenceSec = DEFAULT_CADENCE_SEC

): string[] {

  const safeCadence =

    Number.isFinite(cadenceSec) &&

    cadenceSec > 0

      ? Math.min(cadenceSec, 3600)

      : DEFAULT_CADENCE_SEC;

  const firstDate =
    getIstDateString(measuredAtMs);

  const lastDate = getIstDateString(

    measuredAtMs +
    safeCadence * 1000 - 1
  );

  return Array.from(

    new Set([
      firstDate,
      lastDate
    ])
  );
}

// ========================================
// FORMAT HOURLY LABEL
// ========================================

function formatHour(hour: number): string {

  const period =
    hour >= 12 ? 'PM' : 'AM';

  const displayHour =
    hour % 12 || 12;

  return `${displayHour}:00 ${period}`;
}

// ========================================
// PREPARE VALID SENSOR SAMPLES
// ========================================

function prepareSamples(

  samples: ShiftSample[]

): ShiftSample[] {

  const seen = new Set<string>();

  return samples

    .filter(sample => {

      if (

        !Number.isFinite(
          sample.measuredAtMs
        ) ||

        !Number.isFinite(
          sample.rawAdc
        ) ||

        sample.rawAdc < 0 ||

        sample.rawAdc > 4095 ||

        seen.has(sample.readingId)

      ) {

        return false;
      }

      seen.add(sample.readingId);

      return true;
    })

    .sort(

      (a, b) =>

        a.measuredAtMs -
        b.measuredAtMs
    );
}

// ========================================
// CALCULATE WINDOW STATISTICS
// ========================================

function calculateWindow(

  samples: ShiftSample[],

  startMs: number,

  endMs: number,

  defaultCadenceSec: number

) {

  let weightedSum = 0;

  let validDurationSec = 0;

  let rawSum = 0;

  let sampleCount = 0;

  let relativeSum = 0;

  let relativeSampleCount = 0;

  let peakAdc: number | null = null;

  let peakAtMs: number | null = null;

  let peakDelta: number | null = null;

  let highestLevel: number | null = null;

  for (let i = 0; i < samples.length; i++) {

    const sample = samples[i];

    const measuredAt =
      sample.measuredAtMs;

    const suppliedCadence =
      sample.cadenceSec ??
      defaultCadenceSec;

    const cadenceSec =

      Number.isFinite(suppliedCadence) &&

      suppliedCadence > 0

        ? Math.min(suppliedCadence, 3600)

        : DEFAULT_CADENCE_SEC;

    const nextTime =

      samples[i + 1]?.measuredAtMs ??

      Number.POSITIVE_INFINITY;

    const intervalStart = Math.max(

      startMs,

      measuredAt
    );

    const intervalEnd = Math.min(

      endMs,

      measuredAt + cadenceSec * 1000,

      nextTime,

      Date.now()
    );

    // Count only covered measurement time.

    if (intervalEnd > intervalStart) {

      const duration =

        (intervalEnd - intervalStart) /
        1000;

      weightedSum +=

        sample.rawAdc * duration;

      validDurationSec += duration;
    }

    // Count samples inside the report window.

    if (

      measuredAt < startMs ||

      measuredAt >= endMs ||

      measuredAt > Date.now()

    ) {

      continue;
    }

    sampleCount++;

    rawSum += sample.rawAdc;

    if (

      peakAdc === null ||

      sample.rawAdc > peakAdc

    ) {

      peakAdc = sample.rawAdc;

      peakAtMs = measuredAt;
    }

    // Calculate relative sensor difference.

    let delta: number | null = null;

    if (

      typeof sample.baseline === 'number' &&

      Number.isFinite(sample.baseline) &&

      sample.baseline >= 0 &&

      sample.baseline <= 4095

    ) {

      delta = Math.max(

        0,

        sample.rawAdc - sample.baseline
      );

    } else if (

      typeof sample.delta === 'number' &&

      Number.isFinite(sample.delta)

    ) {

      delta = Math.max(
        0,
        sample.delta
      );
    }

    if (delta !== null) {

      relativeSum += delta;

      relativeSampleCount++;

      peakDelta = Math.max(

        peakDelta ?? delta,

        delta
      );
    }

    if (

      typeof sample.level === 'number' &&

      Number.isInteger(sample.level) &&

      sample.level >= 0 &&

      sample.level <= 3

    ) {

      highestLevel = Math.max(

        highestLevel ?? sample.level,

        sample.level
      );
    }
  }

  return {

    weightedSum,

    validDurationSec,

    recordedMinutes:

      validDurationSec / 60,

    meanAdc:

      validDurationSec > 0

        ? weightedSum /
          validDurationSec

        : null,

    sampleMeanAdc:

      sampleCount > 0

        ? rawSum / sampleCount

        : null,

    peakAdc,

    peakAtMs,

    sampleCount,

    relativeSum,

    relativeSampleCount,

    meanDelta:

      relativeSampleCount > 0

        ? relativeSum /
          relativeSampleCount

        : null,

    peakDelta,

    highestLevel,

    hasData:

      sampleCount > 0 ||

      validDurationSec > 0
  };
}

// ========================================
// CALCULATE INDIVIDUAL SHIFT SUMMARY
// ========================================

export function computeShiftSummary(

  date: string,

  inputSamples: ShiftSample[],

  shift: ShiftName,

  cadenceSec = DEFAULT_CADENCE_SEC

) {

  const samples =
    prepareSamples(inputSamples);

  const config =
    SHIFT_CONFIG[shift];

  const {

    shiftStartMs,

    shiftEndMs

  } = getShiftBoundsUtcMs(
    date,
    shift
  );

  const summary = calculateWindow(

    samples,

    shiftStartMs,

    shiftEndMs,

    cadenceSec
  );

  const hours = [];

  // Generate each working hour separately.

  for (

    let hour = config.startHour;

    hour < config.endHour;

    hour++

  ) {

    const windowStartMs =

      getMidnightUtcMs(date) +

      hour * HOUR_MS;

    const windowEndMs =

      windowStartMs + HOUR_MS;

    const stats = calculateWindow(

      samples,

      windowStartMs,

      windowEndMs,

      cadenceSec
    );

    hours.push({

      hourKey:

        String(hour).padStart(
          2,
          '0'
        ),

      startHourIst: hour,

      label:

        `${formatHour(hour)} - ${formatHour(hour + 1)}`,

      windowStartMs,

      windowEndMs,

      shift,

      ...stats
    });
  }

  return {

    date,

    shift,

    label: config.label,

    shiftStartMs,

    shiftEndMs,

    scheduledHours:

      config.endHour -
      config.startHour,

    scheduledHoliday:

      isSundayIst(date),

    ...summary,

    hours
  };
}

// ========================================
// MORNING SHIFT
// ========================================

export function computeMorningShiftSummary(

  date: string,

  samples: ShiftSample[],

  cadenceSec = DEFAULT_CADENCE_SEC

) {

  return computeShiftSummary(

    date,

    samples,

    'morning',

    cadenceSec
  );
}

// ========================================
// AFTERNOON SHIFT
// ========================================

export function computeAfternoonShiftSummary(

  date: string,

  samples: ShiftSample[],

  cadenceSec = DEFAULT_CADENCE_SEC

) {

  return computeShiftSummary(

    date,

    samples,

    'afternoon',

    cadenceSec
  );
}

// ========================================
// COMBINE BOTH SHIFTS
// ========================================

export function computeDailyShiftSummary(

  date: string,

  samples: ShiftSample[],

  cadenceSec = DEFAULT_CADENCE_SEC

) {

  const morning =
    computeMorningShiftSummary(

      date,

      samples,

      cadenceSec
    );

  const afternoon =
    computeAfternoonShiftSummary(

      date,

      samples,

      cadenceSec
    );

  const weightedSum =

    morning.weightedSum +

    afternoon.weightedSum;

  const validDurationSec =

    morning.validDurationSec +

    afternoon.validDurationSec;

  const relativeSum =

    morning.relativeSum +

    afternoon.relativeSum;

  const relativeSampleCount =

    morning.relativeSampleCount +

    afternoon.relativeSampleCount;

  const sampleCount =

    morning.sampleCount +

    afternoon.sampleCount;

  const peaks = [

    morning.peakAdc,

    afternoon.peakAdc

  ].filter(

    (v): v is number =>

      v !== null
  );

  const deltaPeaks = [

    morning.peakDelta,

    afternoon.peakDelta

  ].filter(

    (v): v is number =>

      v !== null
  );

  const levels = [

    morning.highestLevel,

    afternoon.highestLevel

  ].filter(

    (v): v is number =>

      v !== null
  );

  const hasData =

    morning.hasData ||

    afternoon.hasData;

  const scheduledHoliday =
    isSundayIst(date);

  return {

    date,

    timezone: 'Asia/Kolkata',

    scheduledHours: 7,

    scheduledHoliday,

    status:

      hasData

        ? 'recorded'

        : scheduledHoliday

          ? 'holiday'

          : 'no-data',

    weightedSum,

    validDurationSec,

    recordedMinutes:

      validDurationSec / 60,

    meanAdc:

      validDurationSec > 0

        ? weightedSum /
          validDurationSec

        : null,

    relativeSum,

    relativeSampleCount,

    meanDelta:

      relativeSampleCount > 0

        ? relativeSum /
          relativeSampleCount

        : null,

    peakAdc:

      peaks.length > 0

        ? Math.max(...peaks)

        : null,

    peakDelta:

      deltaPeaks.length > 0

        ? Math.max(...deltaPeaks)

        : null,

    highestLevel:

      levels.length > 0

        ? Math.max(...levels)

        : null,

    sampleCount,

    hasData,

    morning,

    afternoon,

    hours: [

      ...morning.hours,

      ...afternoon.hours
    ]
  };
}

// ========================================
// GENERATE CALENDAR DATES
// ========================================

export function getCalendarDatesIst(

  fromDate: string,

  toDate: string

): string[] {

  const start =
    getMidnightUtcMs(fromDate);

  const end =
    getMidnightUtcMs(toDate);

  if (

    end < start ||

    end - start > 3660 * DAY_MS

  ) {

    throw new Error(
      'Invalid calendar date range.'
    );
  }

  const dates: string[] = [];

  for (

    let cursor = start;

    cursor <= end;

    cursor += DAY_MS

  ) {

    dates.push(

      getIstDateString(cursor)
    );
  }

  return dates;
}
