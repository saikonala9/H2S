import { randomUUID } from 'crypto';

import { Auth } from 'firebase-admin/auth';

import {
  Firestore,
  Timestamp,
  FieldValue
} from 'firebase-admin/firestore';

import { HandlerError } from './handlers';

import { requireManager } from './managerRoutes';

import {
  generateDeviceToken,
  sha256Hex
} from './authUtils';

// ========================================
// HELPER FUNCTIONS
// ========================================

function textValue(value: unknown): string {
  return typeof value === 'string'
    ? value.trim()
    : '';
}

function validId(value: string): boolean {
  return /^[A-Za-z0-9_-]{1,64}$/.test(value);
}

function toIso(value: any): string | null {

  if (
    value &&
    typeof value.toMillis === 'function'
  ) {
    return new Date(
      value.toMillis()
    ).toISOString();
  }

  return null;
}

function watchProfile(
  watchId: string,
  data: any
) {

  return {

    watchId,

    label: data.label ?? watchId,

    hardwareModel:
      data.hardwareModel ?? 'ESP32-C3 MQ136',

    firmwareVersion:
      data.firmwareVersion ?? 'Unknown',

    freshnessIntervalSec:
      data.freshnessIntervalSec ?? 120,

    credentialPrefix:
      data.credentialPrefix ?? '',

    credentialRotatedAt:
      toIso(data.credentialRotatedAt),

    active:
      data.active !== false &&
      data.tokenRevoked !== true,

    currentAssignmentId:
      data.currentAssignmentId ?? null,

    createdAt: toIso(data.createdAt),

    updatedAt: toIso(data.updatedAt)
  };
}

// ========================================
// REGISTER NEW PHYSICAL WATCH
// ========================================

export async function registerWatch(

  db: Firestore,

  auth: Auth,

  authorization: string,

  body: Record<string, unknown>
) {

  const managerUid = await requireManager(
    auth,
    authorization
  );

  const watchId = textValue(body.watchId);

  const label =
    textValue(body.label) || watchId;

  if (!validId(watchId)) {

    throw new HandlerError(
      400,
      'invalid-argument',
      'Invalid Watch ID.'
    );
  }

  const freshnessIntervalSec =
    Number(body.freshnessIntervalSec ?? 120);

  if (
    !Number.isInteger(freshnessIntervalSec) ||
    freshnessIntervalSec < 30 ||
    freshnessIntervalSec > 3600
  ) {

    throw new HandlerError(
      400,
      'invalid-argument',
      'Invalid freshness interval.'
    );
  }

  const deviceRef = db
    .collection('devices')
    .doc(watchId);

  const token = generateDeviceToken();

  const now = Timestamp.now();

  const device = {

    deviceId: watchId,

    label,

    hardwareModel:
      textValue(body.hardwareModel) ||
      'ESP32-C3 MQ136',

    firmwareVersion:
      textValue(body.firmwareVersion) ||
      '1.0',

    sensorModel: 'MQ136',

    tokenHash: sha256Hex(token),

    tokenRevoked: false,

    credentialPrefix: token.slice(0, 8),

    credentialRotatedAt: now,

    pairingCodeHash: null,

    pairingCodeUsed: true,

    currentAssignmentId: null,

    freshnessIntervalSec,

    cadenceSec: 60,

    active: true,

    registeredByUid: managerUid,

    createdAt: now,

    updatedAt: now
  };

  await db.runTransaction(async tx => {

    const existing = await tx.get(deviceRef);

    if (existing.exists) {

      throw new HandlerError(
        409,
        'conflict',
        'Watch ID already registered.'
      );
    }

    tx.create(deviceRef, device);
  });

  return {

    ok: true,

    watchId,

    watch: watchProfile(watchId, device),

    deviceUploadCredential: token
  };
}

// ========================================
// LIST ALL REGISTERED WATCHES
// ========================================

export async function listWatches(

  db: Firestore,

  auth: Auth,

  authorization: string
) {

  await requireManager(auth, authorization);

  const snapshot = await db
    .collection('devices')
    .get();

  const watches = await Promise.all(

    snapshot.docs.map(async doc => {

      const data = doc.data();

      const assignmentId =
        textValue(data.currentAssignmentId);

      let activeAssignment: any = null;

      let latestMeasurement: any = null;

      let ageSeconds: number | null = null;

      let connected = false;

      if (assignmentId) {

        const assignmentRef = db
          .collection('assignments')
          .doc(assignmentId);

        const assignmentSnapshot =
          await assignmentRef.get();

        const assignment =
          assignmentSnapshot.data();

        if (
          assignment &&
          assignment.effectiveTo == null
        ) {

          activeAssignment = {

            assignmentId,

            watchId: doc.id,

            workerId: assignment.workerId ?? '',

            workerName:
              assignment.workerName ?? '',

            active: true,

            startedAt:
              toIso(assignment.effectiveFrom),

            endedAt: null
          };

          const liveSnapshot =
            await assignmentRef
              .collection('live')
              .doc('current')
              .get();

          const reading = liveSnapshot.data();

          if (
            reading &&
            reading.measuredAt &&
            typeof reading.measuredAt.toMillis
              === 'function'
          ) {

            const measuredAtMs =
              reading.measuredAt.toMillis();

            ageSeconds =
              (Date.now() - measuredAtMs) / 1000;

            connected =

              ageSeconds >= 0 &&

              ageSeconds <=
                (data.freshnessIntervalSec ?? 120) &&

              data.tokenRevoked !== true;

            latestMeasurement = {

              relativeDiff: Math.max(
                0,
                reading.rawAdc - reading.baseline
              ),

              level: reading.level,

              measuredAt:
                new Date(measuredAtMs)
                  .toISOString()
            };
          }
        }
      }

      return {

        ...watchProfile(doc.id, data),

        activeAssignment,

        latestMeasurement,

        connectivity: {

          state: connected
            ? 'connected'
            : 'disconnected',

          label: connected
            ? 'Online'
            : 'Offline',

          detail: connected
            ? 'Receiving fresh readings'
            : 'No fresh readings available',

          ageSeconds,

          isLive: connected
        }
      };
    })
  );

  return {

    ok: true,

    watches
  };
}

// ========================================
// ASSIGN WATCH TO WORKER
// ========================================

export async function createAssignment(

  db: Firestore,

  auth: Auth,

  authorization: string,

  body: Record<string, unknown>
) {

  const managerUid = await requireManager(
    auth,
    authorization
  );

  const watchId =
    textValue(body.watchId) ||
    textValue(body.deviceId);

  const workerId = textValue(body.workerId);

  const notes = textValue(body.notes);

  if (
    !validId(watchId) ||
    !validId(workerId)
  ) {

    throw new HandlerError(
      400,
      'invalid-argument',
      'Valid Watch ID and Worker ID are required.'
    );
  }

  const assignmentId =
    watchId + '_' +
    randomUUID().replace(/-/g, '').slice(0, 12);

  const deviceRef = db
    .collection('devices')
    .doc(watchId);

  const workerRef = db
    .collection('workers')
    .doc(workerId);

  const assignmentRef = db
    .collection('assignments')
    .doc(assignmentId);

  const result = await db.runTransaction(
    async tx => {

      const workerSnapshot =
        await tx.get(workerRef);

      const deviceSnapshot =
        await tx.get(deviceRef);

      const worker = workerSnapshot.data();

      const device = deviceSnapshot.data();

      if (!worker || !device) {

        throw new HandlerError(
          404,
          'not-found',
          'Worker or watch not found.'
        );
      }

      if (
        worker.active === false ||
        worker.status === 'inactive' ||
        worker.status === 'disabled'
      ) {

        throw new HandlerError(
          409,
          'failed-precondition',
          'Worker account is inactive.'
        );
      }

      if (
        device.active === false ||
        device.tokenRevoked === true ||
        !device.tokenHash
      ) {

        throw new HandlerError(
          409,
          'failed-precondition',
          'Watch is inactive or its credential is invalid.'
        );
      }

      const uid = textValue(
        worker.firebaseUid
      );

      if (!uid) {

        throw new HandlerError(
          409,
          'failed-precondition',
          'Worker has no registered login account.'
        );
      }

      const userAssignmentRef = db
        .collection('userAssignments')
        .doc(uid);

      const userAssignmentSnapshot =
        await tx.get(userAssignmentRef);

      const workerAssignments =
        await tx.get(
          db.collection('assignments')
            .where('activeUid', '==', uid)
        );

      const watchAssignments =
        await tx.get(
          db.collection('assignments')
            .where('deviceId', '==', watchId)
        );

      const workerBusy =
        workerAssignments.docs.some(
          doc => doc.data().effectiveTo == null
        );

      const watchBusy =
        watchAssignments.docs.some(
          doc => doc.data().effectiveTo == null
        );

      if (
        workerBusy ||
        watchBusy ||
        device.currentAssignmentId ||
        (
          userAssignmentSnapshot.exists &&
          userAssignmentSnapshot.data()
            ?.revoked !== true &&
          userAssignmentSnapshot.data()
            ?.assignmentId
        )
      ) {

        throw new HandlerError(
          409,
          'conflict',
          'End the existing watch assignment before creating a new one.'
        );
      }

      const now = Timestamp.now();

      const assignment = {

        assignmentId,

        deviceId: watchId,

        watchId,

        workerId,

        workerName: worker.name ?? '',

        activeUid: uid,

        effectiveFrom: now,

        effectiveTo: null,

        recoveryCodeHash: null,

        assignedByUid: managerUid,

        endedByUid: null,

        freshnessIntervalSec:
          device.freshnessIntervalSec ?? 120,

        cadenceSec:
          device.cadenceSec ?? 60,

        notes,

        createdAt: now
      };

      tx.create(
        assignmentRef,
        assignment
      );

      tx.update(deviceRef, {

        currentAssignmentId: assignmentId,

        pairingCodeUsed: true,

        pairingCodeHash: null,

        updatedAt: now
      });

      tx.set(userAssignmentRef, {

        uid,

        workerId,

        assignmentId,

        deviceId: watchId,

        pairedAt: now,

        revoked: false,

        revokedAt: null
      });

      return {

        assignmentId,

        watchId,

        workerId,

        workerName: worker.name ?? '',

        startedAt: now.toDate().toISOString(),

        endedAt: null,

        assignedByUid: managerUid,

        endedByUid: null,

        active: true,

        notes
      };
    }
  );

  return {

    ok: true,

    assignment: result,

    closedCount: 0
  };
}

// ========================================
// LIST WATCH ASSIGNMENTS
// ========================================

export async function listAssignments(

  db: Firestore,

  auth: Auth,

  authorization: string
) {

  await requireManager(auth, authorization);

  const [
    assignmentSnapshot,
    workerSnapshot,
    deviceSnapshot
  ] = await Promise.all([

    db.collection('assignments').get(),

    db.collection('workers').get(),

    db.collection('devices').get()
  ]);

  const assignments =
    assignmentSnapshot.docs.map(doc => {

      const data = doc.data();

      return {

        assignmentId: doc.id,

        watchId: data.deviceId,

        workerId: data.workerId ?? '',

        workerName: data.workerName ?? '',

        active: data.effectiveTo == null,

        startedAt: toIso(data.effectiveFrom),

        endedAt: toIso(data.effectiveTo),

        assignedByUid:
          data.assignedByUid ?? '',

        endedByUid:
          data.endedByUid ?? null,

        notes: data.notes ?? ''
      };
    });

  const workers =
    workerSnapshot.docs.map(doc => {

      const data = doc.data();

      return {

        workerId: doc.id,

        name: data.name ?? '',

        email: data.email ?? '',

        authUid: data.firebaseUid ?? null,

        department: data.department ?? '',

        jobTitle: data.jobTitle ?? '',

        phone: data.phone ?? '',

        active: data.active !== false,

        createdAt: toIso(data.createdAt),

        updatedAt: toIso(data.updatedAt),

        deactivatedAt:
          toIso(data.deactivatedAt)
      };
    });

  const watches =
    deviceSnapshot.docs.map(doc =>
      watchProfile(doc.id, doc.data())
    );

  return {

    ok: true,

    assignments,

    workers,

    watches
  };
}

// ========================================
// END EXISTING ASSIGNMENT
// ========================================

export async function endAssignment(

  db: Firestore,

  auth: Auth,

  authorization: string,

  assignmentId: string
) {

  const managerUid = await requireManager(
    auth,
    authorization
  );

  if (
    !/^[A-Za-z0-9_-]{1,128}$/
      .test(assignmentId)
  ) {

    throw new HandlerError(
      400,
      'invalid-argument',
      'Invalid assignment ID.'
    );
  }

  const assignmentRef = db
    .collection('assignments')
    .doc(assignmentId);

  const endedAt = await db.runTransaction(
    async tx => {

      const snapshot =
        await tx.get(assignmentRef);

      const assignment = snapshot.data();

      if (!assignment) {

        throw new HandlerError(
          404,
          'not-found',
          'Assignment not found.'
        );
      }

      if (assignment.effectiveTo != null) {

        return toIso(assignment.effectiveTo);
      }

      const deviceRef = db
        .collection('devices')
        .doc(assignment.deviceId);

      const deviceSnapshot =
        await tx.get(deviceRef);

      const uid = textValue(
        assignment.activeUid
      );

      const userRef = uid
        ? db.collection('userAssignments').doc(uid)
        : null;

      const userSnapshot = userRef
        ? await tx.get(userRef)
        : null;

      const now = Timestamp.now();

      tx.update(assignmentRef, {

        effectiveTo: now,

        recoveryCodeHash: null,

        endedByUid: managerUid
      });

      if (
        deviceSnapshot.exists &&
        deviceSnapshot.data()
          ?.currentAssignmentId === assignmentId
      ) {

        tx.update(deviceRef, {

          currentAssignmentId: null,

          pairingCodeUsed: true,

          pairingCodeHash: null,

          updatedAt: now
        });
      }

      if (
        userRef &&
        userSnapshot?.data()
          ?.assignmentId === assignmentId
      ) {

        tx.set(userRef, {

          revoked: true,

          revokedAt: FieldValue.serverTimestamp()

        }, { merge: true });
      }

      return now.toDate().toISOString();
    }
  );

  return {

    ok: true,

    assignmentId,

    endedAt
  };
}

// ========================================
// ROTATE WATCH UPLOAD CREDENTIAL
// ========================================

export async function rotateWatchCredential(

  db: Firestore,

  auth: Auth,

  authorization: string,

  watchId: string
) {

  const managerUid = await requireManager(
    auth,
    authorization
  );

  if (!validId(watchId)) {

    throw new HandlerError(
      400,
      'invalid-argument',
      'Invalid Watch ID.'
    );
  }

  const deviceRef = db
    .collection('devices')
    .doc(watchId);

  // GENERATE A SECURE NEW CREDENTIAL

  const token = generateDeviceToken();

  const tokenHash = sha256Hex(token);

  const result = await db.runTransaction(
    async tx => {

      const snapshot =
        await tx.get(deviceRef);

      const device = snapshot.data();

      if (!device) {

        throw new HandlerError(
          404,
          'not-found',
          'Watch not found.'
        );
      }

      if (device.active === false) {

        throw new HandlerError(
          409,
          'failed-precondition',
          'Cannot rotate credentials for an inactive watch.'
        );
      }

      // PROTECT ACTIVE WORKER MONITORING

      if (device.currentAssignmentId) {

        throw new HandlerError(
          409,
          'conflict',
          'End the active watch assignment before rotating its credential.'
        );
      }

      const activeAssignments = await tx.get(
        db.collection('assignments')
          .where('deviceId', '==', watchId)
      );

      const hasActiveAssignment =
        activeAssignments.docs.some(
          doc => doc.data().effectiveTo == null
        );

      if (hasActiveAssignment) {

        throw new HandlerError(
          409,
          'conflict',
          'Watch has an active assignment.'
        );
      }

      const now = Timestamp.now();

      const updates = {

        tokenHash,

        tokenRevoked: false,

        credentialPrefix:
          token.slice(0, 8),

        credentialRotatedAt: now,

        credentialRotatedByUid:
          managerUid,

        updatedAt: now
      };

      // STORE ONLY THE HASHED CREDENTIAL

      tx.update(deviceRef, updates);

      return watchProfile(
        watchId,
        {
          ...device,
          ...updates
        }
      );
    }
  );

  // RETURN THE NEW CREDENTIAL ONLY ONCE

  return {

    ok: true,

    watchId,

    watch: result,

    deviceUploadCredential: token,

    message:
      'Watch credential rotated successfully. Update the physical watch before using it again.'
  };
}
