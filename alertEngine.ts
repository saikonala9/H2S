export interface AlertSample {
  readingId: string;
  measuredAtMs: number;
  rawAdc: number;
  level: number;
}

export interface AlertEvent {
  alertId: string;
  startedAtMs: number;
  endedAtMs: number | null;
  highestLevel: number;
  peakAdc: number;
  peakAtMs: number;
  lastElevatedAtMs: number;
  sampleCount: number;
  status: 'active_or_unknown' | 'ended';
}

export const DEFAULT_ALERT_MAX_GAP_MS = 120 * 1000;

/**
 * Builds Level 2 and Level 3 alert events from chronologically sorted watch readings.
 */
export function buildAlertEvents(
  rawSamples: AlertSample[],
  maxGapMs = DEFAULT_ALERT_MAX_GAP_MS
): AlertEvent[] {
  const deduped = new Map<string, AlertSample>();
  for (const s of rawSamples) {
    if (!deduped.has(s.readingId)) {
      deduped.set(s.readingId, s);
    }
  }

  const sorted = Array.from(deduped.values()).sort((a, b) => {
    if (a.measuredAtMs !== b.measuredAtMs) return a.measuredAtMs - b.measuredAtMs;
    return a.readingId.localeCompare(b.readingId);
  });

  const events: AlertEvent[] = [];
  let current: {
    event: AlertEvent;
    lastReadingAtMs: number;
  } | null = null;

  for (const sample of sorted) {
    if (current !== null && sample.measuredAtMs - current.lastReadingAtMs > maxGapMs) {
      events.push(current.event);
      current = null;
    }

    if (sample.level >= 2) {
      if (current === null) {
        current = {
          event: {
            alertId: sample.readingId,
            startedAtMs: sample.measuredAtMs,
            endedAtMs: null,
            highestLevel: sample.level,
            peakAdc: sample.rawAdc,
            peakAtMs: sample.measuredAtMs,
            lastElevatedAtMs: sample.measuredAtMs,
            sampleCount: 1,
            status: 'active_or_unknown',
          },
          lastReadingAtMs: sample.measuredAtMs,
        };
      } else {
        current.lastReadingAtMs = sample.measuredAtMs;
        current.event.lastElevatedAtMs = sample.measuredAtMs;
        current.event.sampleCount += 1;
        if (sample.level > current.event.highestLevel) {
          current.event.highestLevel = sample.level;
        }
        if (sample.rawAdc > current.event.peakAdc) {
          current.event.peakAdc = sample.rawAdc;
          current.event.peakAtMs = sample.measuredAtMs;
        }
      }
    } else if (current !== null) {
      current.event.endedAtMs = sample.measuredAtMs;
      current.event.status = 'ended';
      events.push(current.event);
      current = null;
    }
  }

  if (current !== null) {
    events.push(current.event);
  }

  return events;
}
