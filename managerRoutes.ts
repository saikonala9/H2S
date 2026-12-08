import { Auth } from 'firebase-admin/auth';
import {
  Firestore,
  FieldValue
} from 'firebase-admin/firestore';

import { HandlerError } from './handlers';

// Verify manager permissions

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
    const decoded = await auth.verifyIdToken(
      token,
      true
    );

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

// Validate text fields

function textValue(value: unknown): string {
  return typeof value === 'string'
    ? value.trim()
    : '';
}

// Register new worker

export async function registerWorker(
  db: Firestore,
  auth: Auth,
  authorization: string,
  body: Record<string, unknown>
) {

  const managerUid = await requireManager(
    auth,
    authorization
  );

  const workerId = textValue(body.workerId);
  const name = textValue(body.name);

  const email = textValue(body.email)
    .toLowerCase();

  const password =
    typeof body.password === 'string'
      ? body.password
      : '';

  const department = textValue(body.department);
  const jobTitle = textValue(body.jobTitle);
  const phone = textValue(body.phone);

  if (!/^[A-Za-z0-9_-]{1,64}$/.test(workerId)) {
    throw new HandlerError(
      400,
      'invalid-argument',
      'Invalid Worker ID.'
    );
  }

  if (!name || name.length > 100) {
    throw new HandlerError(
      400,
      'invalid-argument',
      'Valid worker name is required.'
    );
  }

  if (
    !email ||
    !/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(email)
  ) {
    throw new HandlerError(
      400,
      'invalid-argument',
      'Valid worker email is required.'
    );
  }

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

  const existingWorker = await workerRef.get();

  if (existingWorker.exists) {
    throw new HandlerError(
      409,
      'already-exists',
      'Worker ID already registered.'
    );
  }

  // Create Firebase login account

  const user = await auth.createUser({
    email,
    password,
    displayName: name,
    disabled: true
  });

  let profileCreated = false;

  try {

    await auth.setCustomUserClaims(
      user.uid,
      {
        role: 'worker',
        workerId
      }
    );

    const worker = {
      workerId,
      name,
      email,
      firebaseUid: user.uid,
      authUid: user.uid,
      department,
      jobTitle,
      phone,
      active: true,
      status: 'active',
      createdBy: managerUid
    };

    // Create the worker profile without
    // overwriting any existing profile.

    await workerRef.create({
      ...worker,
      createdAt: FieldValue.serverTimestamp(),
      updatedAt: FieldValue.serverTimestamp()
    });

    profileCreated = true;

    // Enable login only after profile creation.

    await auth.updateUser(user.uid, {
      disabled: false
    });

    return {
      ok: true,
      worker
    };

  } catch (error) {

    // Remove incomplete account if profile
    // creation failed.

    if (!profileCreated) {
      await auth.deleteUser(user.uid)
        .catch(() => undefined);
    }

    // If profile exists but login activation
    // failed, retain it for administrator repair.

    throw error;
  }
}

// List registered workers

export async function listWorkers(
  db: Firestore,
  auth: Auth,
  authorization: string
) {

  await requireManager(auth, authorization);

  const snapshot = await db
    .collection('workers')
    .get();

  const workers = snapshot.docs.map(doc => {

    const data = doc.data();

    return {
      workerId: doc.id,
      name: data.name ?? '',
      email: data.email ?? '',
      firebaseUid: data.firebaseUid ?? '',
      authUid: data.authUid ?? '',
      department: data.department ?? '',
      jobTitle: data.jobTitle ?? '',
      phone: data.phone ?? '',
      active: data.active !== false,
      status: data.status ?? 'active',
      activeAssignment: null,
      assignedWatch: null
    };
  });

  return {
    ok: true,
    workers
  };
}
