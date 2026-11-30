export interface ShiftSample {
  readingId: string;
  measuredAtMs: number;
  rawAdc: number;
  cadenceSec?: number;
}

export interface HourSummary {
  hourKey: '08' | '09' | '10' | '11';
  startHourIst: number;
  label: string;
  windowStartMs: number;
  windowEndMs: number;
  weightedSum: number;
  validDurationSec: number;
  recordedMinutes: number;
  meanAdc: number | null;
  peakAdc: number | null;
  peakAtMs: number | null;
  sampleCount: number;
  hasData: boolean;
}

export interface ShiftSummary {
  date: string; // YYYY-MM-DD in Asia/Kolkata
  shiftStartMs: number;
  shiftEndMs: number;
  weightedSum: number;
  validDurationSec: number;
  recordedMinutes: number;
  meanAdc: number | null;
  peakAdc: number | null;
  peakAtMs: number | null;
  sampleCount: number;
  hasData: boolean;
  hours: HourSummary[];
}

export const IST_OFFSET_MS = 330 * 60 * 1000; // UTC+05:30, India Standard Time (no DST)
export const DEFAULT_CADENCE_SEC = 60;

const HOUR_SPECS: Array<{ hourKey: '08' | '09' | '10' | '11'; startHourIst: number; label: string }> = [
  { hourKey: '08', startHourIst: 8, label: '8:00–9:00 AM' },
  { hourKey: '09', startHourIst: 9, label: '9:00–10:00 AM' },
  { hourKey: '10', startHourIst: 10, label: '10:00–11:00 AM' },
  { hourKey: '11', startHourIst: 11, label: '11:00 AM–12:00 PM' },
];

/**
 * Returns the YYYY-MM-DD date string in Asia/Kolkata for a UTC epoch millisecond timestamp.
 */
export function getIstDateString(utcMs: number): string {
  const ist = new Date(utcMs + IST_OFFSET_MS);
  const y = ist.getUTCFullYear();
  const m = String(ist.getUTCMonth() + 1).padStart(2, '0');
  const d = String(ist.getUTCDate()).padStart(2, '0');
  return `${y}-${m}-${d}`;
}

/**
 * Returns UTC millisecond bounds [08:00:00 IST, 12:00:00 IST) for a YYYY-MM-DD IST date.
 */
export function getMorningShiftBoundsUtcMs(istDateStr: string): { shiftStartMs: number; shiftEndMs: number } {
  const match = /^(\d{4})-(\d{2})-(\d{2})$/.exec(istDateStr);
  if (!match) {
    throw new Error(`Invalid IST date string: ${istDateStr}`);
  }
  const year = Number(match[1]);
  const month = Number(match[2]);
  const day = Number(match[3]);
  const shiftStartMs = Date.UTC(year, month - 1, day, 8, 0, 0, 0) - IST_OFFSET_MS;
  const shiftEndMs = Date.UTC(year, month - 1, day, 12, 0, 0, 0) - IST_OFFSET_MS;
  return { shiftStartMs, shiftEndMs };
}

/**
 * Returns all IST shift dates whose morning shift [08:00, 12:00) IST overlaps a sample
 * at `measuredAtMs` given `cadenceSec`.
 */
export function getAffectedShiftDatesIst(measuredAtMs: number, cadenceSec = DEFAULT_CADENCE_SEC): string[] {
  const cadenceMs = Math.max(1, cadenceSec) * 1000;
  const startDate = getIstDateString(measuredAtMs);
  const endDate = getIstDateString(measuredAtMs + cadenceMs - 1);
  const candidates = startDate === endDate ? [startDate] : [startDate, endDate];

  return candidates.filter((dateStr) => {
    const { shiftStartMs, shiftEndMs } = getMorningShiftBoundsUtcMs(dateStr);
    const intervalStart = measuredAtMs;
    const intervalEnd = measuredAtMs + cadenceMs;
    return intervalEnd > shiftStartMs && intervalStart < shiftEndMs;
  });
}

/**
 * Computes the morning shift (08:00–12:00 Asia/Kolkata) and its 4 hourly summaries
 * from deduplicated individual watch readings.
 */
export function computeMorningShiftSummary(
  istDateStr: string,
  rawSamples: ShiftSample[],
  defaultCadenceSec = DEFAULT_CADENCE_SEC
): ShiftSummary {
  const { shiftStartMs, shiftEndMs } = getMorningShiftBoundsUtcMs(istDateStr);

  const dedupedMap = new Map<string, ShiftSample>();
  for (const s of rawSamples) {
    if (!dedupedMap.has(s.readingId)) {
      dedupedMap.set(s.readingId, s);
    }
  }
  const sorted = Array.from(dedupedMap.values()).sort((a, b) => {
    if (a.measuredAtMs !== b.measuredAtMs) return a.measuredAtMs - b.measuredAtMs;
    return a.readingId.localeCompare(b.readingId);
  });

  const hours: HourSummary[] = HOUR_SPECS.map((spec, idx) => {
    const windowStartMs = shiftStartMs + idx * 3600 * 1000;
    const windowEndMs = windowStartMs + 3600 * 1000;
    return {
      hourKey: spec.hourKey,
      startHourIst: spec.startHourIst,
      label: spec.label,
      windowStartMs,
      windowEndMs,
      weightedSum: 0,
      validDurationSec: 0,
      recordedMinutes: 0,
      meanAdc: null,
      peakAdc: null,
      peakAtMs: null,
      sampleCount: 0,
      hasData: false,
    };
  });

  let shiftPeakAdc: number | null = null;
  let shiftPeakAtMs: number | null = null;
  let shiftSampleCount = 0;

  for (let i = 0; i < sorted.length; i++) {
    const sample = sorted[i];
    const cadenceMs = Math.max(1, sample.cadenceSec ?? defaultCadenceSec) * 1000;
    const nextSampleStartMs = i + 1 < sorted.length ? sorted[i + 1].measuredAtMs : Number.POSITIVE_INFINITY;
    const intervalStartMs = sample.measuredAtMs;
    const intervalEndMs = Math.min(sample.measuredAtMs + cadenceMs, nextSampleStartMs);

    if (sample.measuredAtMs >= shiftStartMs && sample.measuredAtMs < shiftEndMs) {
      shiftSampleCount += 1;
      if (shiftPeakAdc === null || sample.rawAdc > shiftPeakAdc) {
        shiftPeakAdc = sample.rawAdc;
        shiftPeakAtMs = sample.measuredAtMs;
      }
    }

    if (intervalEndMs <= intervalStartMs) {
      continue;
    }

    for (const hour of hours) {
      if (sample.measuredAtMs >= hour.windowStartMs && sample.measuredAtMs < hour.windowEndMs) {
        hour.sampleCount += 1;
        if (hour.peakAdc === null || sample.rawAdc > hour.peakAdc) {
          hour.peakAdc = sample.rawAdc;
          hour.peakAtMs = sample.measuredAtMs;
        }
      }

      const overlapStart = Math.max(intervalStartMs, hour.windowStartMs);
      const overlapEnd = Math.min(intervalEndMs, hour.windowEndMs);
      if (overlapEnd > overlapStart) {
        const durationSec = (overlapEnd - overlapStart) / 1000;
        hour.validDurationSec += durationSec;
        hour.weightedSum += sample.rawAdc * durationSec;
      }
    }
  }

  let shiftWeightedSum = 0;
  let shiftValidDurationSec = 0;

  for (const hour of hours) {
    hour.recordedMinutes = hour.validDurationSec / 60;
    if (hour.validDurationSec > 0) {
      hour.meanAdc = hour.weightedSum / hour.validDurationSec;
      hour.hasData = true;
    } else if (hour.sampleCount > 0) {
      hour.meanAdc = hour.peakAdc;
      hour.hasData = true;
    }
    shiftWeightedSum += hour.weightedSum;
    shiftValidDurationSec += hour.validDurationSec;
  }

  const shiftRecordedMinutes = shiftValidDurationSec / 60;
  const shiftMeanAdc = shiftValidDurationSec > 0 ? shiftWeightedSum / shiftValidDurationSec : null;

  return {
    date: istDateStr,
    shiftStartMs,
    shiftEndMs,
    weightedSum: shiftWeightedSum,
    validDurationSec: shiftValidDurationSec,
    recordedMinutes: shiftRecordedMinutes,
    meanAdc: shiftMeanAdc,
    peakAdc: shiftPeakAdc,
    peakAtMs: shiftPeakAtMs,
    sampleCount: shiftSampleCount,
    hasData: shiftValidDurationSec > 0 || shiftSampleCount > 0,
    hours,
  };
}
