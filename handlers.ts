import * as crypto from 'crypto';
import { FieldValue, Firestore, Timestamp } from 'firebase-admin/firestore';
import {
  computeFirmwareLevel,
  generateFormattedCode,
  normalizeCode,
  sha256Hex,
  verifySecretHash,
} from './authUtils';
import {
  computeMorningShiftSummary,
  DEFAULT_CADENCE_SEC,
  getAffectedShiftDatesIst,
  getIstDateString,
  getMorningShiftBoundsUtcMs,
  ShiftSample,
} from './shiftMath';
import { AlertSample, buildAlertEvents, DEFAULT_ALERT_MAX_GAP_MS } from './alertEngine';

const MIN_VALID_EPOCH_MS = Date.UTC(2024, 0, 1, 0, 0, 0);
const MAX_FUTURE_SKEW_MS = 5 * 60 * 1000;
const DEFAULT_FRESHNESS_SEC = 120;

export class HandlerError extends Error {
  constructor(
    public readonly statusCode: number,
    public readonly errorCode:
      | 'unauthenticated'
      | 'invalid-argument'
      | 'not-found'
      | 'failed-precondition'
      | 'permission-denied'
      | 'conflict',
    message: string
  ) {
    super(message);
  }
}

interface ParsedPairingInput {
  deviceId: string;
  pairingCode: string;
}

export function parsePairingInput(data: Record<string, unknown>): ParsedPairingInput {
  if (typeof data.qrPayload === 'string' && data.qrPayload.trim().length > 0) {
    const raw = data.qrPayload.trim();
    if (raw.startsWith('{')) {
      try {
        const parsed = JSON.parse(raw) as Record<string, unknown>;
        if (typeof parsed.deviceId === 'string' && typeof parsed.code === 'string') {
          return { deviceId: parsed.deviceId.trim(), pairingCode: parsed.code.trim() };
        }
      } catch {
        throw new HandlerError(400, 'invalid-argument', 'Malformed QR JSON payload.');
      }
    }
    if (raw.startsWith('h2swatch://')) {
      try {
        const u = new URL(raw);
        const deviceId = u.searchParams.get('deviceId')?.trim() ?? '';
        const code = u.searchParams.get('code')?.trim() ?? '';
        if (deviceId && code) {
          return { deviceId, pairingCode: code };
        }
      } catch {
        throw new HandlerError(400, 'invalid-argument', 'Malformed QR URI payload.');
      }
    }
    const colonParts = raw.split(':');
    if (colonParts.length === 2 && colonParts[0].trim() && colonParts[1].trim()) {
      return { deviceId: colonParts[0].trim(), pairingCode: colonParts[1].trim() };
    }
    throw new HandlerError(400, 'invalid-argument', 'Unrecognized QR pairing format.');
  }

  const deviceId = typeof data.deviceId === 'string' ? data.deviceId.trim() : '';
  const pairingCode = typeof data.pairingCode === 'string' ? data.pairingCode.trim() : '';
  if (!deviceId || !pairingCode) {
    throw new HandlerError(400, 'invalid-argument', 'Both deviceId and pairingCode are required.');
  }
  return { deviceId, pairingCode };
}

function parseMeasuredAtMs(body: Record<string, unknown>): number | null {
  if (typeof body.measuredAtMs === 'number' && Number.isFinite(body.measuredAtMs)) {
    return Math.trunc(body.measuredAtMs);
  }
  if (typeof body.measuredAt === 'string' && body.measuredAt.trim().length > 0) {
    const parsed = Date.parse(body.measuredAt.trim());
    if (!Number.isNaN(parsed)) {
      return parsed;
    }
  }
  return null;
}

async function recomputeShiftAndHours(
  db: Firestore,
  assignmentId: string,
  istDateStr: string,
  cadenceSec: number
): Promise<void> {
  const { shiftStartMs, shiftEndMs } = getMorningShiftBoundsUtcMs(istDateStr);
  const lookbackMs = Math.max(1, cadenceSec) * 1000;
  const queryStart = Timestamp.fromMillis(shiftStartMs - lookbackMs);
  const queryEnd = Timestamp.fromMillis(shiftEndMs);

  const measurementsRef = db.collection('assignments').doc(assignmentId).collection('measurements');
  const query = measurementsRef
    .where('measuredAt', '>=', queryStart)
    .where('measuredAt', '<', queryEnd)
    .orderBy('measuredAt', 'asc');

  const shiftRef = db.collection('assignments').doc(assignmentId).collection('shifts').doc(istDateStr);

  await db.runTransaction(async (tx) => {
    const snap = await tx.get(query);
    const samples: ShiftSample[] = snap.docs.map((doc) => {
      const d = doc.data();
      const ts = d.measuredAt as Timestamp;
      return {
        readingId: String(d.readingId ?? doc.id),
        measuredAtMs: ts.toMillis(),
        rawAdc: Number(d.rawAdc),
        cadenceSec: typeof d.cadenceSec === 'number' ? d.cadenceSec : cadenceSec,
      };
    });

    const summary = computeMorningShiftSummary(istDateStr, samples, cadenceSec);
    const nowTs = FieldValue.serverTimestamp();

    tx.set(shiftRef, {
      date: summary.date,
      assignmentId,
      shiftStartUtc: Timestamp.fromMillis(summary.shiftStartMs),
      shiftEndUtc: Timestamp.fromMillis(summary.shiftEndMs),
      weightedSum: summary.weightedSum,
      validDurationSec: summary.validDurationSec,
      recordedMinutes: summary.recordedMinutes,
      meanAdc: summary.meanAdc,
      peakAdc: summary.peakAdc,
      peakAt: summary.peakAtMs !== null ? Timestamp.fromMillis(summary.peakAtMs) : null,
      sampleCount: summary.sampleCount,
      hasData: summary.hasData,
      updatedAt: nowTs,
    });

    for (const h of summary.hours) {
      const hourRef = shiftRef.collection('hours').doc(h.hourKey);
      tx.set(hourRef, {
        hourKey: h.hourKey,
        startHourIst: h.startHourIst,
        label: h.label,
        windowStartUtc: Timestamp.fromMillis(h.windowStartMs),
        windowEndUtc: Timestamp.fromMillis(h.windowEndMs),
        weightedSum: h.weightedSum,
        validDurationSec: h.validDurationSec,
        recordedMinutes: h.recordedMinutes,
        meanAdc: h.meanAdc,
        peakAdc: h.peakAdc,
        peakAt: h.peakAtMs !== null ? Timestamp.fromMillis(h.peakAtMs) : null,
        sampleCount: h.sampleCount,
        hasData: h.hasData,
        updatedAt: nowTs,
      });
    }
  });
}

async function recomputeAssignmentAlerts(
  db: Firestore,
  assignmentId: string,
  maxGapMs = DEFAULT_ALERT_MAX_GAP_MS
): Promise<void> {
  const measurementsRef = db.collection('assignments').doc(assignmentId).collection('measurements');
  const alertsRef = db.collection('assignments').doc(assignmentId).collection('alerts');
  const measurementsQuery = measurementsRef.orderBy('measuredAt', 'asc');

  await db.runTransaction(async (tx) => {
    const [mSnap, existingAlertsSnap] = await Promise.all([
      tx.get(measurementsQuery),
      tx.get(alertsRef),
    ]);

    const samples: AlertSample[] = mSnap.docs.map((doc) => {
      const d = doc.data();
      const ts = d.measuredAt as Timestamp;
      return {
        readingId: String(d.readingId ?? doc.id),
        measuredAtMs: ts.toMillis(),
        rawAdc: Number(d.rawAdc),
        level: Number(d.level),
      };
    });

    const events = buildAlertEvents(samples, maxGapMs);
    const keepIds = new Set(events.map((e) => e.alertId));

    for (const existing of existingAlertsSnap.docs) {
      if (!keepIds.has(existing.id)) {
        tx.delete(existing.ref);
      }
    }

    const nowTs = FieldValue.serverTimestamp();
    for (const ev of events) {
      tx.set(alertsRef.doc(ev.alertId), {
        alertId: ev.alertId,
        assignmentId,
        startedAt: Timestamp.fromMillis(ev.startedAtMs),
        endedAt: ev.endedAtMs !== null ? Timestamp.fromMillis(ev.endedAtMs) : null,
        highestLevel: ev.highestLevel,
        peakAdc: ev.peakAdc,
        peakAt: Timestamp.fromMillis(ev.peakAtMs),
        lastElevatedAt: Timestamp.fromMillis(ev.lastElevatedAtMs),
        sampleCount: ev.sampleCount,
        status: ev.status,
        updatedAt: nowTs,
      });
    }
  });
}

export async function handlePairWatch(
  db: Firestore,
  uid: string,
  data: Record<string, unknown>
): Promise<{ assignmentId: string; deviceId: string; recoveryCode: string }> {
  const { deviceId, pairingCode } = parsePairingInput(data);
  const normalizedCode = normalizeCode(pairingCode);
  if (normalizedCode.length < 6) {
    throw new HandlerError(400, 'invalid-argument', 'Invalid pairing code format.');
  }

  const deviceRef = db.collection('devices').doc(deviceId);
  const recoveryCode = generateFormattedCode(4, 4);
  const recoveryCodeHash = sha256Hex(normalizeCode(recoveryCode));
  const assignmentId = `${deviceId}_${crypto.randomUUID().replace(/-/g, '').slice(0, 12)}`;

  await db.runTransaction(async (tx) => {
    const deviceSnap = await tx.get(deviceRef);
    if (!deviceSnap.exists) {
      throw new HandlerError(404, 'not-found', 'Unknown watch device.');
    }

    const device = deviceSnap.data()!;
    if (device.pairingCodeUsed === true || !device.pairingCodeHash) {
      throw new HandlerError(412, 'failed-precondition', 'Pairing code has already been used or revoked.');
    }

    if (!verifySecretHash(normalizedCode, String(device.pairingCodeHash))) {
      throw new HandlerError(403, 'permission-denied', 'Invalid pairing code.');
    }

    const prevAssignmentId = typeof device.currentAssignmentId === 'string' ? device.currentAssignmentId : null;
    if (prevAssignmentId) {
      const prevAssignmentRef = db.collection('assignments').doc(prevAssignmentId);
      const prevSnap = await tx.get(prevAssignmentRef);
      if (prevSnap.exists) {
        tx.update(prevAssignmentRef, {
          effectiveTo: FieldValue.serverTimestamp(),
        });
        const prevUid = prevSnap.data()?.activeUid;
        if (typeof prevUid === 'string' && prevUid.length > 0 && prevUid !== uid) {
          tx.set(
            db.collection('userAssignments').doc(prevUid),
            {
              revoked: true,
              revokedAt: FieldValue.serverTimestamp(),
            },
            { merge: true }
          );
        }
      }
    }

    const nowTs = FieldValue.serverTimestamp();
    const freshnessIntervalSec =
      typeof device.freshnessIntervalSec === 'number' ? device.freshnessIntervalSec : DEFAULT_FRESHNESS_SEC;
    const cadenceSec = typeof device.cadenceSec === 'number' ? device.cadenceSec : DEFAULT_CADENCE_SEC;

    tx.update(deviceRef, {
      pairingCodeUsed: true,
      pairingCodeHash: null,
      currentAssignmentId: assignmentId,
      pairedAt: nowTs,
    });

    tx.set(db.collection('assignments').doc(assignmentId), {
      assignmentId,
      deviceId,
      activeUid: uid,
      effectiveFrom: nowTs,
      effectiveTo: null,
      recoveryCodeHash,
      freshnessIntervalSec,
      cadenceSec,
      createdAt: nowTs,
    });

    tx.set(db.collection('userAssignments').doc(uid), {
      uid,
      assignmentId,
      deviceId,
      pairedAt: nowTs,
      revoked: false,
      revokedAt: null,
    });
  });

  return { assignmentId, deviceId, recoveryCode };
}

export async function handleRecoverWatch(
  db: Firestore,
  newUid: string,
  data: Record<string, unknown>
): Promise<{ assignmentId: string; deviceId: string; recoveryCode: string }> {
  const deviceId = typeof data.deviceId === 'string' ? data.deviceId.trim() : '';
  const recoveryCode = typeof data.recoveryCode === 'string' ? data.recoveryCode.trim() : '';

  if (!deviceId || !recoveryCode) {
    throw new HandlerError(400, 'invalid-argument', 'Both deviceId and recoveryCode are required.');
  }

  const normalizedRecovery = normalizeCode(recoveryCode);
  const nextRecoveryCode = generateFormattedCode(4, 4);
  const nextRecoveryHash = sha256Hex(normalizeCode(nextRecoveryCode));

  const deviceRef = db.collection('devices').doc(deviceId);
  let recoveredAssignmentId = '';

  await db.runTransaction(async (tx) => {
    const deviceSnap = await tx.get(deviceRef);
    if (!deviceSnap.exists) {
      throw new HandlerError(404, 'not-found', 'Watch not found.');
    }

    const assignmentId = deviceSnap.data()?.currentAssignmentId;
    if (typeof assignmentId !== 'string' || !assignmentId) {
      throw new HandlerError(412, 'failed-precondition', 'Watch has no active assignment to recover.');
    }

    const assignmentRef = db.collection('assignments').doc(assignmentId);
    const assignmentSnap = await tx.get(assignmentRef);
    if (!assignmentSnap.exists) {
      throw new HandlerError(404, 'not-found', 'Assignment record not found.');
    }

    const assignment = assignmentSnap.data()!;
    if (assignment.deviceId !== deviceId) {
      throw new HandlerError(403, 'permission-denied', 'Device mismatch.');
    }

    if (!verifySecretHash(normalizedRecovery, String(assignment.recoveryCodeHash ?? ''))) {
      throw new HandlerError(403, 'permission-denied', 'Invalid recovery code.');
    }

    const oldUid = typeof assignment.activeUid === 'string' ? assignment.activeUid : null;
    const nowTs = FieldValue.serverTimestamp();

    tx.update(assignmentRef, {
      activeUid: newUid,
      recoveryCodeHash: nextRecoveryHash,
      recoveredAt: nowTs,
    });

    if (oldUid && oldUid !== newUid) {
      tx.set(
        db.collection('userAssignments').doc(oldUid),
        {
          revoked: true,
          revokedAt: nowTs,
        },
        { merge: true }
      );
    }

    tx.set(db.collection('userAssignments').doc(newUid), {
      uid: newUid,
      assignmentId,
      deviceId,
      pairedAt: nowTs,
      revoked: false,
      revokedAt: null,
    });

    recoveredAssignmentId = assignmentId;
  });

  return { assignmentId: recoveredAssignmentId, deviceId, recoveryCode: nextRecoveryCode };
}

export async function handleIngestReading(
  db: Firestore,
  params: {
    headerDeviceId?: string;
    deviceToken: string;
    body: Record<string, unknown>;
  }
): Promise<Record<string, unknown>> {
  const { headerDeviceId, deviceToken, body } = params;
  const bodyDeviceId = typeof body.deviceId === 'string' ? body.deviceId.trim() : '';
  const deviceId = headerDeviceId?.trim() || bodyDeviceId;

  if (!deviceId || (headerDeviceId?.trim() && bodyDeviceId && headerDeviceId.trim() !== bodyDeviceId)) {
    throw new HandlerError(400, 'invalid-argument', 'Missing or mismatched deviceId.');
  }

  if (!deviceToken) {
    throw new HandlerError(401, 'unauthenticated', 'Missing device upload credential.');
  }

  const readingId = typeof body.readingId === 'string' ? body.readingId.trim() : '';
  if (!/^[A-Za-z0-9_.-]{1,128}$/.test(readingId)) {
    throw new HandlerError(400, 'invalid-argument', 'Invalid or missing readingId.');
  }

  const rawAdc = body.rawAdc;
  const baseline = body.baseline;
  const level = body.level;

  if (
    typeof rawAdc !== 'number' ||
    !Number.isInteger(rawAdc) ||
    rawAdc < 0 ||
    rawAdc > 4095 ||
    typeof baseline !== 'number' ||
    !Number.isInteger(baseline) ||
    baseline < 0 ||
    baseline > 4095 ||
    typeof level !== 'number' ||
    !Number.isInteger(level) ||
    level < 0 ||
    level > 3
  ) {
    throw new HandlerError(
      400,
      'invalid-argument',
      'rawAdc (0..4095), baseline (0..4095), and level (0..3) must be valid integers.'
    );
  }

  const expectedLevel = computeFirmwareLevel(rawAdc, baseline);
  if (level !== expectedLevel) {
    throw new HandlerError(
      400,
      'invalid-argument',
      `Firmware level mismatch: expected ${expectedLevel} for rawAdc=${rawAdc}, baseline=${baseline}.`
    );
  }

  const measuredAtMs = parseMeasuredAtMs(body);
  const nowMs = Date.now();
  if (
    measuredAtMs === null ||
    measuredAtMs < MIN_VALID_EPOCH_MS ||
    measuredAtMs > nowMs + MAX_FUTURE_SKEW_MS
  ) {
    throw new HandlerError(400, 'invalid-argument', 'Invalid or out-of-range UTC measurement timestamp.');
  }

  const deviceSnap = await db.collection('devices').doc(deviceId).get();
  if (!deviceSnap.exists) {
    throw new HandlerError(401, 'unauthenticated', 'Unknown device.');
  }

  const device = deviceSnap.data()!;
  if (device.tokenRevoked === true || !verifySecretHash(deviceToken, String(device.tokenHash ?? ''))) {
    throw new HandlerError(403, 'permission-denied', 'Invalid or revoked device credential.');
  }

  const assignmentId = typeof device.currentAssignmentId === 'string' ? device.currentAssignmentId : '';
  if (!assignmentId) {
    throw new HandlerError(409, 'conflict', 'Watch has no active wearer assignment.');
  }

  const cadenceSec = typeof device.cadenceSec === 'number' ? device.cadenceSec : DEFAULT_CADENCE_SEC;
  const freshnessIntervalSec =
    typeof device.freshnessIntervalSec === 'number' ? device.freshnessIntervalSec : DEFAULT_FRESHNESS_SEC;

  const assignmentRef = db.collection('assignments').doc(assignmentId);
  const measurementRef = assignmentRef.collection('measurements').doc(readingId);
  const liveRef = assignmentRef.collection('live').doc('current');
  const measuredAtTs = Timestamp.fromMillis(measuredAtMs);
  const shiftDateIst = getIstDateString(measuredAtMs);

  let isDuplicate = false;

  await db.runTransaction(async (tx) => {
    const [existingMeasurement, liveSnap] = await Promise.all([
      tx.get(measurementRef),
      tx.get(liveRef),
    ]);

    if (existingMeasurement.exists) {
      isDuplicate = true;
      return;
    }

    const receivedAt = FieldValue.serverTimestamp();
    const record = {
      readingId,
      deviceId,
      assignmentId,
      measuredAt: measuredAtTs,
      receivedAt,
      rawAdc,
      baseline,
      delta: rawAdc - baseline,
      level,
      shiftDateIst,
      cadenceSec,
    };

    tx.set(measurementRef, record);

    const existingLiveTs = liveSnap.exists
      ? (liveSnap.data()?.measuredAt as Timestamp | undefined)
      : undefined;
    const existingLiveMs = existingLiveTs ? existingLiveTs.toMillis() : -1;

    if (!liveSnap.exists || measuredAtMs >= existingLiveMs) {
      tx.set(liveRef, {
        ...record,
        freshnessIntervalSec,
      });
    }
  });

  if (isDuplicate) {
    return { status: 'duplicate', readingId, assignmentId };
  }

  const affectedShiftDates = getAffectedShiftDatesIst(measuredAtMs, cadenceSec);
  for (const dateStr of affectedShiftDates) {
    await recomputeShiftAndHours(db, assignmentId, dateStr, cadenceSec);
  }

  await recomputeAssignmentAlerts(db, assignmentId, Math.max(freshnessIntervalSec, cadenceSec * 2) * 1000);

  return {
    status: 'ingested',
    readingId,
    assignmentId,
    measuredAtMs,
    affectedShiftDates,
  };
}
