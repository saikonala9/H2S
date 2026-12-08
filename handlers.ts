import * as crypto from 'crypto';

import {
  FieldValue,
  Firestore,
  Timestamp
} from 'firebase-admin/firestore';

import {
  computeFirmwareLevel,
  generateFormattedCode,
  normalizeCode,
  sha256Hex,
  verifySecretHash
} from './authUtils';

import {
  computeDailyShiftSummary,
  DEFAULT_CADENCE_SEC,
  getAffectedShiftDatesIst,
  getIstDateString,
  getShiftBoundsUtcMs,
  ShiftSample
} from './shiftMath';

import {
  AlertSample,
  buildAlertEvents,
  DEFAULT_ALERT_MAX_GAP_MS
} from './alertEngine';

import {
  prepareAggregateUpdate
} from './hourlyAggregates';

// ========================================
// CONFIGURATION
// ========================================

const MIN_VALID_EPOCH_MS = Date.UTC(2024, 0, 1);
const MAX_FUTURE_SKEW_MS = 5 * 60 * 1000;
const DEFAULT_FRESHNESS_SEC = 120;

// ========================================
// ERROR HANDLING
// ========================================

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

// ========================================
// PAIRING INPUT
// ========================================

interface ParsedPairingInput {
  deviceId: string;
  pairingCode: string;
}

export function parsePairingInput(
  data: Record<string, unknown>
): ParsedPairingInput {

  if (
    typeof data.qrPayload === 'string' &&
    data.qrPayload.trim().length > 0
  ) {

    const raw = data.qrPayload.trim();

    if (raw.startsWith('{')) {

      try {

        const parsed = JSON.parse(raw) as Record<string, unknown>;

        if (
          typeof parsed.deviceId === 'string' &&
          typeof parsed.code === 'string'
        ) {

          return {
            deviceId: parsed.deviceId.trim(),
            pairingCode: parsed.code.trim()
          };
        }

      } catch {

        throw new HandlerError(
          400,
          'invalid-argument',
          'Malformed QR JSON payload.'
        );
      }
    }

    if (raw.startsWith('h2swatch://')) {

      try {

        const u = new URL(raw);

        const deviceId =
          u.searchParams.get('deviceId')?.trim() ?? '';

        const code =
          u.searchParams.get('code')?.trim() ?? '';

        if (deviceId && code) {

          return {
            deviceId,
            pairingCode: code
          };
        }

      } catch {

        throw new HandlerError(
          400,
          'invalid-argument',
          'Malformed QR URI payload.'
        );
      }
    }

    const parts = raw.split(':');

    if (
      parts.length === 2 &&
      parts[0].trim() &&
      parts[1].trim()
    ) {

      return {
        deviceId: parts[0].trim(),
        pairingCode: parts[1].trim()
      };
    }

    throw new HandlerError(
      400,
      'invalid-argument',
      'Unrecognized QR pairing format.'
    );
  }

  const deviceId =
    typeof data.deviceId === 'string'
      ? data.deviceId.trim()
      : '';

  const pairingCode =
    typeof data.pairingCode === 'string'
      ? data.pairingCode.trim()
      : '';

  if (!deviceId || !pairingCode) {

    throw new HandlerError(
      400,
      'invalid-argument',
      'Both deviceId and pairingCode are required.'
    );
  }

  return {
    deviceId,
    pairingCode
  };
}

// ========================================
// PARSE MEASUREMENT TIMESTAMP
// ========================================

function parseMeasuredAtMs(
  body: Record<string, unknown>
): number | null {

  if (
    typeof body.measuredAtMs === 'number' &&
    Number.isFinite(body.measuredAtMs)
  ) {

    return Math.trunc(body.measuredAtMs);
  }

  if (
    typeof body.measuredAt === 'string' &&
    body.measuredAt.trim().length > 0
  ) {

    const parsed =
      Date.parse(body.measuredAt.trim());

    if (!Number.isNaN(parsed)) {
      return parsed;
    }
  }

  return null;
}

// ========================================
// MORNING AND AFTERNOON SHIFT STORAGE
// ========================================

async function recomputeShiftAndHours(
  db: Firestore,
  assignmentId: string,
  istDateStr: string,
  cadenceSec: number
): Promise<void> {

  const morning = getShiftBoundsUtcMs(
    istDateStr,
    'morning'
  );

  const afternoon = getShiftBoundsUtcMs(
    istDateStr,
    'afternoon'
  );

  const assignmentRef = db
    .collection('assignments')
    .doc(assignmentId);

  const shiftRef = assignmentRef
    .collection('shifts')
    .doc(istDateStr);

  const lookbackMs =
    Math.min(Math.max(1, cadenceSec), 3600) * 1000;

  const query = assignmentRef
    .collection('measurements')
    .where(
      'measuredAt',
      '>=',
      Timestamp.fromMillis(
        morning.shiftStartMs - lookbackMs
      )
    )
    .where(
      'measuredAt',
      '<',
      Timestamp.fromMillis(
        afternoon.shiftEndMs
      )
    )
    .orderBy('measuredAt', 'asc');

  await db.runTransaction(async tx => {

    const assignmentSnapshot =
      await tx.get(assignmentRef);

    const assignment =
      assignmentSnapshot.data();

    if (!assignment) return;

    const snap = await tx.get(query);

    const samples: ShiftSample[] = [];

    const effectiveFrom =
      assignment.effectiveFrom instanceof Timestamp
        ? assignment.effectiveFrom.toMillis()
        : null;

    const effectiveTo =
      assignment.effectiveTo instanceof Timestamp
        ? assignment.effectiveTo.toMillis()
        : Number.POSITIVE_INFINITY;

    if (effectiveFrom === null) return;

    for (const doc of snap.docs) {

      const d = doc.data();

      if (!(d.measuredAt instanceof Timestamp)) {
        continue;
      }

      const measuredAtMs =
        d.measuredAt.toMillis();

      if (
        measuredAtMs < effectiveFrom ||
        measuredAtMs >= effectiveTo
      ) {
        continue;
      }

      if (
        typeof d.workerUid === 'string' &&
        d.workerUid !== assignment.activeUid
      ) {
        continue;
      }

      if (
        typeof d.workerId === 'string' &&
        d.workerId !== assignment.workerId
      ) {
        continue;
      }

      const suppliedCadence =
        typeof d.cadenceSec === 'number'
          ? d.cadenceSec
          : cadenceSec;

      const safeCadence =
        Number.isFinite(suppliedCadence) &&
        suppliedCadence > 0
          ? suppliedCadence
          : DEFAULT_CADENCE_SEC;

      samples.push({

        readingId:
          String(d.readingId ?? doc.id),

        measuredAtMs,

        rawAdc: Number(d.rawAdc),

        baseline:
          typeof d.baseline === 'number'
            ? d.baseline
            : undefined,

        delta:
          typeof d.delta === 'number'
            ? d.delta
            : undefined,

        level: Number(d.level),

        cadenceSec: Math.min(
          safeCadence,
          (effectiveTo - measuredAtMs) / 1000
        )
      });
    }

    const summary = computeDailyShiftSummary(
      istDateStr,
      samples,
      cadenceSec
    );

    const now = FieldValue.serverTimestamp();

    const peakShift =
      summary.morning.peakAdc !== null &&
      (
        summary.afternoon.peakAdc === null ||
        summary.morning.peakAdc >=
          summary.afternoon.peakAdc
      )
        ? summary.morning
        : summary.afternoon;

    tx.set(shiftRef, {

      ...summary,

      assignmentId,

      workerId:
        assignment.workerId ?? null,

      workerUid:
        assignment.activeUid ?? null,

      shiftStartUtc:
        Timestamp.fromMillis(
          morning.shiftStartMs
        ),

      shiftEndUtc:
        Timestamp.fromMillis(
          afternoon.shiftEndMs
        ),

      peakAt:
        peakShift.peakAtMs !== null
          ? Timestamp.fromMillis(
              peakShift.peakAtMs
            )
          : null,

      updatedAt: now
    });

    // SAVE ALL SEVEN WORKING HOURS

    for (const hour of summary.hours) {

      const hourRef = shiftRef
        .collection('hours')
        .doc(hour.hourKey);

      tx.set(hourRef, {

        ...hour,

        assignmentId,

        workerId:
          assignment.workerId ?? null,

        workerUid:
          assignment.activeUid ?? null,

        windowStartUtc:
          Timestamp.fromMillis(
            hour.windowStartMs
          ),

        windowEndUtc:
          Timestamp.fromMillis(
            hour.windowEndMs
          ),

        peakAt:
          hour.peakAtMs !== null
            ? Timestamp.fromMillis(
                hour.peakAtMs
              )
            : null,

        updatedAt: now
      });
    }
  });
}

// ========================================
// RECOMPUTE ASSIGNMENT ALERTS
// ========================================

async function recomputeAssignmentAlerts(
  db: Firestore,
  assignmentId: string,
  maxGapMs = DEFAULT_ALERT_MAX_GAP_MS
): Promise<void> {

  const assignmentRef = db
    .collection('assignments')
    .doc(assignmentId);

  const measurementsRef =
    assignmentRef.collection('measurements');

  const alertsRef =
    assignmentRef.collection('alerts');

  const measurementsQuery =
    measurementsRef.orderBy(
      'measuredAt',
      'asc'
    );

  await db.runTransaction(async tx => {

    const [
      assignmentSnapshot,
      mSnap,
      existingAlertsSnap
    ] = await Promise.all([
      tx.get(assignmentRef),
      tx.get(measurementsQuery),
      tx.get(alertsRef)
    ]);

    const assignment =
      assignmentSnapshot.data();

    if (!assignment) return;

    const samples: AlertSample[] = [];

    const effectiveFrom =
      assignment.effectiveFrom instanceof Timestamp
        ? assignment.effectiveFrom.toMillis()
        : null;

    const effectiveTo =
      assignment.effectiveTo instanceof Timestamp
        ? assignment.effectiveTo.toMillis()
        : Number.POSITIVE_INFINITY;

    if (effectiveFrom === null) return;

    const relativeReadings: Array<{
      measuredAtMs: number;
      delta: number | null;
      level: number;
    }> = [];

    for (const doc of mSnap.docs) {

      const d = doc.data();

      if (!(d.measuredAt instanceof Timestamp)) {
        continue;
      }

      const measuredAtMs =
        d.measuredAt.toMillis();

      if (
        measuredAtMs < effectiveFrom ||
        measuredAtMs >= effectiveTo
      ) {
        continue;
      }

      if (
        typeof d.workerUid === 'string' &&
        d.workerUid !== assignment.activeUid
      ) {
        continue;
      }

      if (
        typeof d.workerId === 'string' &&
        d.workerId !== assignment.workerId
      ) {
        continue;
      }

      if (
        typeof d.rawAdc !== 'number' ||
        !Number.isInteger(d.rawAdc) ||
        d.rawAdc < 0 ||
        d.rawAdc > 4095 ||
        typeof d.level !== 'number' ||
        !Number.isInteger(d.level) ||
        d.level < 0 ||
        d.level > 3
      ) {
        continue;
      }

      samples.push({

        readingId:
          String(d.readingId ?? doc.id),

        measuredAtMs,

        rawAdc: d.rawAdc,

        level: d.level
      });

      const delta =
        typeof d.baseline === 'number' &&
        Number.isFinite(d.baseline) &&
        d.baseline >= 0 &&
        d.baseline <= 4095
          ? Math.max(0, d.rawAdc - d.baseline)
          : null;

      relativeReadings.push({

        measuredAtMs,

        delta,

        level: d.level
      });
    }

    const events =
      buildAlertEvents(samples, maxGapMs);

    const keepIds = new Set(
      events.map(e => e.alertId)
    );

    for (const existing of existingAlertsSnap.docs) {

      if (!keepIds.has(existing.id)) {
        tx.delete(existing.ref);
      }
    }

    const nowTs =
      FieldValue.serverTimestamp();

    for (const ev of events) {

      const matchingReadings =
        relativeReadings.filter(r =>

          r.measuredAtMs >= ev.startedAtMs &&

          r.measuredAtMs <= ev.lastElevatedAtMs &&

          r.level > 0
        );

      const deltaValues = matchingReadings
        .map(r => r.delta)
        .filter(
          (v): v is number => v !== null
        );

      const peakDelta =
        deltaValues.length > 0
          ? deltaValues.reduce(
              (maximum, value) =>
                Math.max(maximum, value),
              0
            )
          : null;

      const triggerDelta =
        matchingReadings[0]?.delta ?? null;

      let endedAtMs = ev.endedAtMs;

      if (
        Number.isFinite(effectiveTo) &&
        (
          endedAtMs === null ||
          endedAtMs > effectiveTo
        )
      ) {

        endedAtMs = effectiveTo;
      }

      tx.set(alertsRef.doc(ev.alertId), {

        alertId: ev.alertId,

        assignmentId,

        workerId:
          assignment.workerId ?? null,

        workerUid:
          assignment.activeUid ?? null,

        startedAt:
          Timestamp.fromMillis(
            ev.startedAtMs
          ),

        endedAt:
          endedAtMs !== null
            ? Timestamp.fromMillis(
                endedAtMs
              )
            : null,

        highestLevel:
          ev.highestLevel,

        peakAdc:
          ev.peakAdc,

        peakDelta,

        triggerDelta,

        peakAt:
          Timestamp.fromMillis(
            ev.peakAtMs
          ),

        lastElevatedAt:
          Timestamp.fromMillis(
            ev.lastElevatedAtMs
          ),

        sampleCount:
          ev.sampleCount,

        status:
          endedAtMs !== null &&
          Number.isFinite(effectiveTo)
            ? 'closed'
            : ev.status,

        updatedAt: nowTs
      });
    }
  });
}

// ========================================
// LEGACY WATCH PAIRING
// ========================================

export async function handlePairWatch(
  db: Firestore,
  uid: string,
  data: Record<string, unknown>
): Promise<{
  assignmentId: string;
  deviceId: string;
  recoveryCode: string;
}> {

  const {
    deviceId,
    pairingCode
  } = parsePairingInput(data);

  if (!/^[A-Za-z0-9_-]{1,64}$/.test(deviceId)) {

    throw new HandlerError(
      400,
      'invalid-argument',
      'Invalid device ID.'
    );
  }

  const normalizedCode =
    normalizeCode(pairingCode);

  if (normalizedCode.length < 6) {

    throw new HandlerError(
      400,
      'invalid-argument',
      'Invalid pairing code format.'
    );
  }

  const deviceRef = db
    .collection('devices')
    .doc(deviceId);

  const recoveryCode =
    generateFormattedCode(4, 4);

  const recoveryCodeHash =
    sha256Hex(
      normalizeCode(recoveryCode)
    );

  const assignmentId =
    `${deviceId}_${crypto.randomUUID()
      .replace(/-/g, '')
      .slice(0, 12)}`;

  await db.runTransaction(async tx => {

    const deviceSnap =
      await tx.get(deviceRef);

    if (!deviceSnap.exists) {

      throw new HandlerError(
        404,
        'not-found',
        'Unknown watch device.'
      );
    }

    const device =
      deviceSnap.data()!;

    if (
      device.pairingCodeUsed === true ||
      !device.pairingCodeHash
    ) {

      throw new HandlerError(
        412,
        'failed-precondition',
        'Pairing code has already been used or revoked.'
      );
    }

    if (
      !verifySecretHash(
        normalizedCode,
        String(device.pairingCodeHash)
      )
    ) {

      throw new HandlerError(
        403,
        'permission-denied',
        'Invalid pairing code.'
      );
    }

    const prevAssignmentId =
      typeof device.currentAssignmentId === 'string'
        ? device.currentAssignmentId
        : null;

    if (prevAssignmentId) {

      const prevAssignmentRef = db
        .collection('assignments')
        .doc(prevAssignmentId);

      const prevSnap =
        await tx.get(prevAssignmentRef);

      if (prevSnap.exists) {

        if (prevSnap.data()?.workerId) {

          throw new HandlerError(
            403,
            'permission-denied',
            'Use manager watch assignment.'
          );
        }

        tx.update(prevAssignmentRef, {

          effectiveTo:
            FieldValue.serverTimestamp()
        });

        const prevUid =
          prevSnap.data()?.activeUid;

        if (
          typeof prevUid === 'string' &&
          prevUid.length > 0 &&
          prevUid !== uid
        ) {

          tx.set(
            db.collection('userAssignments')
              .doc(prevUid),
            {

              revoked: true,

              revokedAt:
                FieldValue.serverTimestamp()
            },
            { merge: true }
          );
        }
      }
    }

    const nowTs =
      FieldValue.serverTimestamp();

    const freshnessIntervalSec =
      typeof device.freshnessIntervalSec === 'number'
        ? device.freshnessIntervalSec
        : DEFAULT_FRESHNESS_SEC;

    const cadenceSec =
      typeof device.cadenceSec === 'number'
        ? device.cadenceSec
        : DEFAULT_CADENCE_SEC;

    tx.update(deviceRef, {

      pairingCodeUsed: true,

      pairingCodeHash: null,

      currentAssignmentId: assignmentId,

      pairedAt: nowTs
    });

    tx.set(
      db.collection('assignments')
        .doc(assignmentId),
      {

        assignmentId,

        deviceId,

        activeUid: uid,

        effectiveFrom: nowTs,

        effectiveTo: null,

        recoveryCodeHash,

        freshnessIntervalSec,

        cadenceSec,

        createdAt: nowTs
      }
    );

    tx.set(
      db.collection('userAssignments')
        .doc(uid),
      {

        uid,

        assignmentId,

        deviceId,

        pairedAt: nowTs,

        revoked: false,

        revokedAt: null
      }
    );
  });

  return {
    assignmentId,
    deviceId,
    recoveryCode
  };
}

// ========================================
// LEGACY WATCH RECOVERY
// ========================================

export async function handleRecoverWatch(
  db: Firestore,
  newUid: string,
  data: Record<string, unknown>
): Promise<{
  assignmentId: string;
  deviceId: string;
  recoveryCode: string;
}> {

  const deviceId =
    typeof data.deviceId === 'string'
      ? data.deviceId.trim()
      : '';

  const recoveryCode =
    typeof data.recoveryCode === 'string'
      ? data.recoveryCode.trim()
      : '';

  if (
    !/^[A-Za-z0-9_-]{1,64}$/.test(deviceId) ||
    !recoveryCode
  ) {

    throw new HandlerError(
      400,
      'invalid-argument',
      'Valid deviceId and recoveryCode are required.'
    );
  }

  const normalizedRecovery =
    normalizeCode(recoveryCode);

  const nextRecoveryCode =
    generateFormattedCode(4, 4);

  const nextRecoveryHash =
    sha256Hex(
      normalizeCode(nextRecoveryCode)
    );

  const deviceRef = db
    .collection('devices')
    .doc(deviceId);

  let recoveredAssignmentId = '';

  await db.runTransaction(async tx => {

    const deviceSnap =
      await tx.get(deviceRef);

    if (!deviceSnap.exists) {

      throw new HandlerError(
        404,
        'not-found',
        'Watch not found.'
      );
    }

    const assignmentId =
      deviceSnap.data()?.currentAssignmentId;

    if (
      typeof assignmentId !== 'string' ||
      !assignmentId
    ) {

      throw new HandlerError(
        412,
        'failed-precondition',
        'Watch has no active assignment to recover.'
      );
    }

    const assignmentRef = db
      .collection('assignments')
      .doc(assignmentId);

    const assignmentSnap =
      await tx.get(assignmentRef);

    if (!assignmentSnap.exists) {

      throw new HandlerError(
        404,
        'not-found',
        'Assignment record not found.'
      );
    }

    const assignment =
      assignmentSnap.data()!;

    if (assignment.deviceId !== deviceId) {

      throw new HandlerError(
        403,
        'permission-denied',
        'Device mismatch.'
      );
    }

    if (
      assignment.workerId ||
      assignment.effectiveTo != null
    ) {

      throw new HandlerError(
        403,
        'permission-denied',
        'Contact the watch manager.'
      );
    }

    if (
      !verifySecretHash(
        normalizedRecovery,
        String(
          assignment.recoveryCodeHash ?? ''
        )
      )
    ) {

      throw new HandlerError(
        403,
        'permission-denied',
        'Invalid recovery code.'
      );
    }

    const oldUid =
      typeof assignment.activeUid === 'string'
        ? assignment.activeUid
        : null;

    const nowTs =
      FieldValue.serverTimestamp();

    tx.update(assignmentRef, {

      activeUid: newUid,

      recoveryCodeHash:
        nextRecoveryHash,

      recoveredAt: nowTs
    });

    if (
      oldUid &&
      oldUid !== newUid
    ) {

      tx.set(
        db.collection('userAssignments')
          .doc(oldUid),
        {

          revoked: true,

          revokedAt: nowTs
        },
        { merge: true }
      );
    }

    tx.set(
      db.collection('userAssignments')
        .doc(newUid),
      {

        uid: newUid,

        assignmentId,

        deviceId,

        pairedAt: nowTs,

        revoked: false,

        revokedAt: null
      }
    );

    recoveredAssignmentId =
      assignmentId;
  });

  return {

    assignmentId:
      recoveredAssignmentId,

    deviceId,

    recoveryCode:
      nextRecoveryCode
  };
}

// ========================================
// PHYSICAL WATCH MEASUREMENT INGESTION
// ========================================

export async function handleIngestReading(
  db: Firestore,
  params: {
    headerDeviceId?: string;
    deviceToken: string;
    body: Record<string, unknown>;
  }
): Promise<Record<string, unknown>> {

  const {
    headerDeviceId,
    deviceToken,
    body
  } = params;

  // VALIDATE DEVICE IDENTITY

  const bodyDeviceId =
    typeof body.deviceId === 'string'
      ? body.deviceId.trim()
      : '';

  const deviceId =
    headerDeviceId?.trim() ||
    bodyDeviceId;

  if (
    !/^[A-Za-z0-9_-]{1,64}$/.test(deviceId) ||
    (
      headerDeviceId?.trim() &&
      bodyDeviceId &&
      headerDeviceId.trim() !== bodyDeviceId
    )
  ) {

    throw new HandlerError(
      400,
      'invalid-argument',
      'Missing or mismatched deviceId.'
    );
  }

  if (!deviceToken) {

    throw new HandlerError(
      401,
      'unauthenticated',
      'Missing device upload credential.'
    );
  }

  // VALIDATE READING ID

  const readingId =
    typeof body.readingId === 'string'
      ? body.readingId.trim()
      : '';

  if (
    !/^[A-Za-z0-9_.-]{1,128}$/.test(readingId) ||
    readingId === '.' ||
    readingId === '..'
  ) {

    throw new HandlerError(
      400,
      'invalid-argument',
      'Invalid or missing readingId.'
    );
  }

  // VALIDATE ACTUAL SENSOR VALUES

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
      'Invalid rawAdc, baseline or level.'
    );
  }

  if (
    level !== computeFirmwareLevel(
      rawAdc,
      baseline
    )
  ) {

    throw new HandlerError(
      400,
      'invalid-argument',
      'Firmware level mismatch.'
    );
  }

  // VALIDATE ORIGINAL MEASUREMENT TIME

  const measuredAtMs =
    parseMeasuredAtMs(body);

  if (
    measuredAtMs === null ||
    measuredAtMs < MIN_VALID_EPOCH_MS ||
    measuredAtMs >
      Date.now() + MAX_FUTURE_SKEW_MS
  ) {

    throw new HandlerError(
      400,
      'invalid-argument',
      'Invalid measurement timestamp.'
    );
  }

  const measuredAt =
    Timestamp.fromMillis(measuredAtMs);

  const shiftDateIst =
    getIstDateString(measuredAtMs);

  const deviceRef = db
    .collection('devices')
    .doc(deviceId);

  // ======================================
  // SECURE MEASUREMENT TRANSACTION
  // ======================================

  const result = await db.runTransaction(
    async tx => {

      const device =
        (await tx.get(deviceRef)).data();

      if (!device) {

        throw new HandlerError(
          401,
          'unauthenticated',
          'Unknown device.'
        );
      }

      // VERIFY PHYSICAL WATCH CREDENTIAL

      if (
        device.active === false ||
        device.tokenRevoked === true ||
        !verifySecretHash(
          deviceToken,
          String(device.tokenHash ?? '')
        )
      ) {

        throw new HandlerError(
          403,
          'permission-denied',
          'Invalid or revoked device credential.'
        );
      }

      const cadenceSec =
        typeof device.cadenceSec === 'number' &&
        Number.isFinite(device.cadenceSec) &&
        device.cadenceSec > 0
          ? device.cadenceSec
          : DEFAULT_CADENCE_SEC;

      const freshnessIntervalSec =
        typeof device.freshnessIntervalSec === 'number' &&
        Number.isFinite(device.freshnessIntervalSec) &&
        device.freshnessIntervalSec > 0
          ? device.freshnessIntervalSec
          : DEFAULT_FRESHNESS_SEC;

      // FIND CORRECT HISTORICAL ASSIGNMENT

      const assignments = await tx.get(
        db.collection('assignments')
          .where('deviceId', '==', deviceId)
      );

      const matches =
        assignments.docs.filter(doc => {

          const a = doc.data();

          const from =
            a.effectiveFrom;

          const to =
            a.effectiveTo;

          return (

            from instanceof Timestamp &&

            from.toMillis() <= measuredAtMs &&

            (
              to == null ||

              (
                to instanceof Timestamp &&
                measuredAtMs < to.toMillis()
              )
            )
          );
        });

      // CREATE SENSOR RECORD

      const record = {

        readingId,

        deviceId,

        measuredAt,

        receivedAt:
          FieldValue.serverTimestamp(),

        rawAdc,

        baseline,

        delta:
          Math.max(0, rawAdc - baseline),

        level,

        shiftDateIst,

        cadenceSec
      };

      // PRESERVE UNASSIGNED MEASUREMENTS

      if (matches.length !== 1) {

        const ref = deviceRef
          .collection('unassignedMeasurements')
          .doc(readingId);

        const existing =
          await tx.get(ref);

        if (!existing.exists) {

          tx.create(ref, {

            ...record,

            reason:
              matches.length === 0
                ? 'no-assignment'
                : 'overlapping-assignments'
          });
        }

        return {

          assignmentId: null,

          duplicate: existing.exists,

          cadenceSec,

          freshnessIntervalSec
        };
      }

      // IDENTIFY WORKER ASSIGNMENT

      const assignmentDoc =
        matches[0];

      const assignment =
        assignmentDoc.data();

      const assignmentId =
        assignmentDoc.id;

      const measurementRef =
        assignmentDoc.ref
          .collection('measurements')
          .doc(readingId);

      const liveRef =
        assignmentDoc.ref
          .collection('live')
          .doc('current');

      const [
        existing,
        live
      ] = await Promise.all([
        tx.get(measurementRef),
        tx.get(liveRef)
      ]);

      // PREVENT DUPLICATE MEASUREMENTS

      if (existing.exists) {

        return {

          assignmentId,

          duplicate: true,

          cadenceSec,

          freshnessIntervalSec
        };
      }

      // CREATE WORKER-SPECIFIC RECORD

      const assignedRecord = {

        ...record,

        assignmentId,

        workerId:
          typeof assignment.workerId === 'string'
            ? assignment.workerId
            : null,

        workerUid:
          typeof assignment.activeUid === 'string'
            ? assignment.activeUid
            : null
      };

      // ==================================
      // PREPARE AUTOMATIC AGGREGATE UPDATE
      // ==================================
      //
      // All transaction reads happen
      // before measurement writes.
      //
      // Duplicate readings do not enter
      // the aggregation process.
      //

      const writeAggregate =
        await prepareAggregateUpdate(

          tx,

          assignmentDoc.ref,

          {

            measuredAtMs,

            rawAdc,

            baseline,

            level
          },

          assignedRecord.workerId,

          assignedRecord.workerUid
        );

      // ==================================
      // SAVE ORIGINAL SENSOR READING
      // ==================================

      tx.create(
        measurementRef,
        assignedRecord
      );

      // ==================================
      // SAVE HOURLY AND DAILY AGGREGATES
      // ==================================

      writeAggregate();

      // ==================================
      // UPDATE CURRENT LIVE READING
      // ==================================

      const previous =
        live.data()?.measuredAt;

      if (
        assignment.effectiveTo == null &&

        device.currentAssignmentId === assignmentId &&

        (
          !(previous instanceof Timestamp) ||

          measuredAtMs >= previous.toMillis()
        )
      ) {

        tx.set(liveRef, {

          ...assignedRecord,

          freshnessIntervalSec
        });
      }

      return {

        assignmentId,

        duplicate: false,

        cadenceSec,

        freshnessIntervalSec
      };
    }
  );

  // ======================================
  // ACKNOWLEDGE UNASSIGNED SENSOR DATA
  // ======================================

  if (result.assignmentId === null) {

    return {

      status: 'stored-unassigned',

      readingId,

      assignmentId: null,

      measuredAtMs
    };
  }

  // ======================================
  // UPDATE BOTH WORKING SHIFTS
  // ======================================

  const affectedShiftDates =
    getAffectedShiftDatesIst(
      measuredAtMs,
      result.cadenceSec
    );

  for (const dateStr of affectedShiftDates) {

    await recomputeShiftAndHours(

      db,

      result.assignmentId,

      dateStr,

      result.cadenceSec
    );
  }

  // ======================================
  // UPDATE ALERT HISTORY
  // ======================================

  await recomputeAssignmentAlerts(

    db,

    result.assignmentId,

    Math.max(

      result.freshnessIntervalSec,

      result.cadenceSec * 2

    ) * 1000
  );

  // ======================================
  // SUCCESS RESPONSE TO PHYSICAL WATCH
  // ======================================

  return {

    status:
      result.duplicate
        ? 'duplicate'
        : 'ingested',

    readingId,

    assignmentId:
      result.assignmentId,

    measuredAtMs,

    affectedShiftDates
  };
}
