import { Auth } from 'firebase-admin/auth';

import {
  Firestore,
  FieldValue,
  Timestamp
} from 'firebase-admin/firestore';

import { HandlerError } from './handlers';

// ========================================
// MANAGER AUTHENTICATION
// ========================================

export async function requireManager(
  auth: Auth,
  authorization: string
): Promise<string> {

  const token = authorization
    .match(/^Bearer\s+(\S+)$/i)?.[1];

  if (!token) {

    throw new HandlerError(
      401,
      'unauthenticated',
      'Manager login required.'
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

  const allowedManagers = (
    process.env.AUTHORIZED_MANAGER_UIDS ?? ''
  )
    .split(',')
    .map(value => value.trim())
    .filter(Boolean);

  if (!allowedManagers.includes(uid)) {

    throw new HandlerError(
      403,
      'permission-denied',
      'Manager access denied.'
    );
  }

  return uid;
}

// ========================================
// BASIC VALIDATION
// ========================================

function textValue(value: unknown): string {

  return typeof value === 'string'
    ? value.trim()
    : '';
}

function validateWorkerId(workerId: string) {

  if (!/^[A-Za-z0-9_-]{1,64}$/.test(workerId)) {

    throw new HandlerError(
      400,
      'invalid-argument',
      'Invalid Worker ID.'
    );
  }
}

function validateName(name: string) {

  if (!name || name.length > 100) {

    throw new HandlerError(
      400,
      'invalid-argument',
      'Valid worker name is required.'
    );
  }
}

function validateEmail(email: string) {

  if (
    !email ||
    email.length > 254 ||
    !/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(email)
  ) {

    throw new HandlerError(
      400,
      'invalid-argument',
      'Valid worker email is required.'
    );
  }
}

function validateOptionalFields(
  department: string,
  jobTitle: string,
  phone: string
) {

  if (
    department.length > 100 ||
    jobTitle.length > 100 ||
    phone.length > 30
  ) {

    throw new HandlerError(
      400,
      'invalid-argument',
      'One or more worker details are too long.'
    );
  }
}

// ========================================
// FIREBASE ERROR HANDLING
// ========================================

function firebaseErrorCode(
  error: unknown
): string {

  if (
    typeof error !== 'object' ||
    error === null
  ) {
    return '';
  }

  const code = (
    error as { code?: unknown }
  ).code;

  return typeof code === 'string'
    ? code
    : '';
}

function handleWorkerError(
  error: unknown
): never {

  const code =
    firebaseErrorCode(error);

  if (code === 'auth/email-already-exists') {

    throw new HandlerError(
      409,
      'conflict',
      'This email is already registered. Use a different email address.'
    );
  }

  if (
    code === 'auth/invalid-email' ||
    code === 'auth/invalid-password'
  ) {

    throw new HandlerError(
      400,
      'invalid-argument',
      'Invalid email or password.'
    );
  }

  if (code === 'auth/user-not-found') {

    throw new HandlerError(
      404,
      'not-found',
      'Linked Firebase account was not found.'
    );
  }

  throw error;
}

// ========================================
// REGISTER NEW WORKER
// ========================================

export async function registerWorker(
  db: Firestore,
  auth: Auth,
  authorization: string,
  body: Record<string, unknown>
) {

  const managerUid =
    await requireManager(
      auth,
      authorization
    );

  const workerId =
    textValue(body.workerId);

  const name =
    textValue(body.name);

  const email =
    textValue(body.email).toLowerCase();

  const password =
    typeof body.password === 'string'
      ? body.password
      : '';

  const department =
    textValue(body.department);

  const jobTitle =
    textValue(body.jobTitle);

  const phone =
    textValue(body.phone);

  validateWorkerId(workerId);
  validateName(name);
  validateEmail(email);

  validateOptionalFields(
    department,
    jobTitle,
    phone
  );

  if (
    password.length < 12 ||
    password.length > 128
  ) {

    throw new HandlerError(
      400,
      'invalid-argument',
      'Password must contain 12 to 128 characters.'
    );
  }

  const workerRef = db

    .collection('workers')

    .doc(workerId);

  const existingWorker =
    await workerRef.get();

  if (existingWorker.exists) {

    throw new HandlerError(
      409,
      'conflict',
      'Worker ID already registered.'
    );
  }

  // Create Firebase account in disabled state.

  let uid = '';

  let profileCreated = false;

  try {

    const user = await auth.createUser({

      email,

      password,

      displayName: name,

      disabled: true
    });

    uid = user.uid;

    await auth.setCustomUserClaims(
      uid,
      {

        role: 'worker',

        workerId
      }
    );

    const worker = {

      workerId,

      name,

      email,

      firebaseUid: uid,

      authUid: uid,

      department,

      jobTitle,

      phone,

      active: true,

      status: 'active',

      createdBy: managerUid
    };

    await workerRef.create({

      ...worker,

      createdAt:
        FieldValue.serverTimestamp(),

      updatedAt:
        FieldValue.serverTimestamp()
    });

    profileCreated = true;

    // Enable login after profile creation.

    await auth.updateUser(uid, {

      disabled: false
    });

    return {

      ok: true,

      worker
    };

  } catch (error) {

    if (uid && !profileCreated) {

      await auth.deleteUser(uid)
        .catch(() => undefined);
    }

    if (uid && profileCreated) {

      await workerRef.update({

        active: false,

        status: 'inactive',

        updatedAt:
          FieldValue.serverTimestamp()

      }).catch(() => undefined);
    }

    return handleWorkerError(error);
  }
}

// ========================================
// LIST REGISTERED WORKERS
// ========================================

export async function listWorkers(
  db: Firestore,
  auth: Auth,
  authorization: string
) {

  await requireManager(
    auth,
    authorization
  );

  const [
    workerSnapshot,
    assignmentSnapshot,
    deviceSnapshot
  ] = await Promise.all([

    db.collection('workers').get(),

    db.collection('assignments')
      .where('effectiveTo', '==', null)
      .get(),

    db.collection('devices').get()
  ]);

  const devices = new Map(
    deviceSnapshot.docs.map(doc => [

      doc.id,

      doc.data()
    ])
  );

  const workers =
    workerSnapshot.docs.map(doc => {

      const data = doc.data();

      const uid =
        textValue(data.firebaseUid) ||
        textValue(data.authUid);

      const matches =
        assignmentSnapshot.docs.filter(a => {

          const assignment = a.data();

          if (
            assignment.workerId !== doc.id ||
            assignment.activeUid !== uid ||
            !(assignment.effectiveFrom instanceof Timestamp) ||
            assignment.effectiveFrom.toMillis() > Date.now()
          ) {

            return false;
          }

          const device = devices.get(
            String(assignment.deviceId ?? '')
          );

          return (
            device?.currentAssignmentId === a.id
          );
        });

      const assignmentDoc =
        matches.length === 1
          ? matches[0]
          : null;

      const assignment =
        assignmentDoc?.data();

      const watchId =
        assignment
          ? textValue(assignment.deviceId)
          : '';

      const device =
        devices.get(watchId);

      const activeAssignment =
        assignmentDoc && assignment
          ? {

              assignmentId:
                assignmentDoc.id,

              workerId: doc.id,

              watchId,

              deviceId: watchId,

              startedAt:
                assignment.effectiveFrom
                  instanceof Timestamp
                    ? assignment.effectiveFrom
                        .toDate()
                        .toISOString()
                    : null,

              active: true

            }
          : null;

      const assignedWatch =
        watchId && device
          ? {

              watchId,

              deviceId: watchId,

              label:
                device.label ?? watchId

            }
          : null;

      return {

        workerId: doc.id,

        name: data.name ?? '',

        email: data.email ?? '',

        firebaseUid:
          data.firebaseUid ?? '',

        authUid:
          data.authUid ?? '',

        department:
          data.department ?? '',

        jobTitle:
          data.jobTitle ?? '',

        phone:
          data.phone ?? '',

        active:
          data.active !== false &&
          data.status !== 'inactive' &&
          data.status !== 'disabled',

        status:
          data.status ?? 'active',

        activeAssignment,

        assignedWatch,

        assignmentConflict:
          matches.length > 1
      };
    });

  return {

    ok: true,

    workers
  };
}

// ========================================
// LOAD EXISTING WORKER
// ========================================

async function loadWorker(
  db: Firestore,
  workerId: string
) {

  validateWorkerId(workerId);

  const ref = db

    .collection('workers')

    .doc(workerId);

  const snapshot =
    await ref.get();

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
    textValue(worker.firebaseUid) ||
    textValue(worker.authUid);

  if (!uid) {

    throw new HandlerError(
      409,
      'failed-precondition',
      'Worker has no linked authentication account.'
    );
  }

  if (
    worker.firebaseUid &&
    worker.authUid &&
    worker.firebaseUid !== worker.authUid
  ) {

    throw new HandlerError(
      409,
      'failed-precondition',
      'Worker authentication identity mismatch.'
    );
  }

  const managerUids = (
    process.env.AUTHORIZED_MANAGER_UIDS ?? ''
  )
    .split(',')
    .map(value => value.trim())
    .filter(Boolean);

  if (managerUids.includes(uid)) {

    throw new HandlerError(
      403,
      'permission-denied',
      'Manager accounts cannot be modified through worker management.'
    );
  }

  return {

    ref,

    worker,

    uid
  };
}

// ========================================
// EDIT WORKER PROFILE
// ========================================

export async function updateWorker(
  db: Firestore,
  auth: Auth,
  authorization: string,
  workerId: string,
  body: Record<string, unknown>
) {

  const managerUid =
    await requireManager(
      auth,
      authorization
    );

  const allowedFields = [
    'name',
    'department',
    'jobTitle',
    'phone'
  ];

  for (const key of Object.keys(body)) {

    if (!allowedFields.includes(key)) {

      throw new HandlerError(
        400,
        'invalid-argument',
        'Only worker profile details can be edited.'
      );
    }

    if (typeof body[key] !== 'string') {

      throw new HandlerError(
        400,
        'invalid-argument',
        'Worker profile fields must contain text.'
      );
    }
  }

  if (Object.keys(body).length === 0) {

    throw new HandlerError(
      400,
      'invalid-argument',
      'No profile changes were provided.'
    );
  }

  const {

    ref,

    worker

  } = await loadWorker(
    db,
    workerId
  );

  const name =
    body.name !== undefined
      ? textValue(body.name)
      : textValue(worker.name);

  const department =
    body.department !== undefined
      ? textValue(body.department)
      : textValue(worker.department);

  const jobTitle =
    body.jobTitle !== undefined
      ? textValue(body.jobTitle)
      : textValue(worker.jobTitle);

  const phone =
    body.phone !== undefined
      ? textValue(body.phone)
      : textValue(worker.phone);

  validateName(name);

  validateOptionalFields(
    department,
    jobTitle,
    phone
  );

  const updates: Record<string, unknown> = {};

  if (body.name !== undefined) {
    updates.name = name;
  }

  if (body.department !== undefined) {
    updates.department = department;
  }

  if (body.jobTitle !== undefined) {
    updates.jobTitle = jobTitle;
  }

  if (body.phone !== undefined) {
    updates.phone = phone;
  }

  await ref.update({

    ...updates,

    updatedBy: managerUid,

    updatedAt:
      FieldValue.serverTimestamp()
  });

  return {

    ok: true,

    workerId,

    worker: {

      ...worker,

      ...updates,

      workerId
    },

    message:
      'Worker profile updated successfully.'
  };
}

// ========================================
// DEACTIVATE WORKER ACCOUNT
// ========================================

export async function deactivateWorker(
  db: Firestore,
  auth: Auth,
  authorization: string,
  workerId: string
) {

  const managerUid =
    await requireManager(
      auth,
      authorization
    );

  const {

    ref,

    uid

  } = await loadWorker(
    db,
    workerId
  );

  // Block deactivation until the manager
  // explicitly ends existing assignments.

  await db.runTransaction(async tx => {

    const workerSnapshot =
      await tx.get(ref);

    if (!workerSnapshot.exists) {

      throw new HandlerError(
        404,
        'not-found',
        'Worker not found.'
      );
    }

    const current =
      workerSnapshot.data()!;

    const currentUid =
      textValue(current.firebaseUid) ||
      textValue(current.authUid);

    if (currentUid !== uid) {

      throw new HandlerError(
        409,
        'conflict',
        'Worker identity changed. Refresh and try again.'
      );
    }

    const assignments = await tx.get(

      db.collection('assignments')
        .where('activeUid', '==', uid)
    );

    const hasActiveAssignment =
      assignments.docs.some(doc =>
        doc.data().effectiveTo == null
      );

    if (hasActiveAssignment) {

      throw new HandlerError(
        409,
        'conflict',
        'End the worker’s active watch assignment before deactivating the account.'
      );
    }

    tx.update(ref, {

      active: false,

      status: 'inactive',

      deactivatedBy: managerUid,

      deactivatedAt:
        FieldValue.serverTimestamp(),

      updatedAt:
        FieldValue.serverTimestamp()
    });
  });

  // Disable login and revoke existing sessions.

  try {

    await auth.updateUser(uid, {

      disabled: true
    });

    await auth.revokeRefreshTokens(uid);

  } catch (error) {

    // Keep the Firestore profile inactive
    // if Firebase Authentication fails.

    return handleWorkerError(error);
  }

  return {

    ok: true,

    workerId,

    active: false,

    status: 'inactive',

    message:
      'Worker account deactivated successfully.'
  };
}

// ========================================
// REACTIVATE WORKER ACCOUNT
// ========================================

export async function reactivateWorker(
  db: Firestore,
  auth: Auth,
  authorization: string,
  workerId: string
) {

  const managerUid =
    await requireManager(
      auth,
      authorization
    );

  const {

    ref,

    uid

  } = await loadWorker(
    db,
    workerId
  );

  try {

    const user =
      await auth.getUser(uid);

    if (
      user.customClaims?.role !== 'worker' ||
      user.customClaims?.workerId !== workerId
    ) {

      throw new HandlerError(
        403,
        'permission-denied',
        'The linked account is not a verified worker account.'
      );
    }

    await auth.updateUser(uid, {

      disabled: false
    });

    await ref.update({

      active: true,

      status: 'active',

      reactivatedBy: managerUid,

      reactivatedAt:
        FieldValue.serverTimestamp(),

      updatedAt:
        FieldValue.serverTimestamp()
    });

    return {

      ok: true,

      workerId,

      active: true,

      status: 'active',

      message:
        'Worker account reactivated successfully.'
    };

  } catch (error) {

    return handleWorkerError(error);
  }
}
