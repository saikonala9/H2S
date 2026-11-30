import * as crypto from 'crypto';

/**
 * Computes SHA-256 hex digest of a secret or token.
 */
export function sha256Hex(value: string): string {
  return crypto.createHash('sha256').update(value, 'utf8').digest('hex');
}

/**
 * Constant-time equality check between a raw candidate string and a stored SHA-256 hex hash.
 */
export function verifySecretHash(candidate: string, expectedHexHash: string | null | undefined): boolean {
  if (!candidate || !expectedHexHash || typeof expectedHexHash !== 'string') {
    return false;
  }
  const candidateHash = sha256Hex(candidate);
  const a = Buffer.from(candidateHash, 'hex');
  const b = Buffer.from(expectedHexHash, 'hex');
  if (a.length !== b.length || a.length === 0) {
    return false;
  }
  return crypto.timingSafeEqual(a, b);
}

const CODE_ALPHABET = 'ABCDEFGHJKLMNPQRSTUVWXYZ23456789';

/**
 * Generates a high-entropy human-typeable code formatted in 4-char groups (e.g., XXXX-XXXX-XXXX-XXXX).
 */
export function generateFormattedCode(groups = 4, groupLen = 4): string {
  const totalChars = groups * groupLen;
  const bytes = crypto.randomBytes(totalChars);
  const chars: string[] = [];
  for (let i = 0; i < totalChars; i++) {
    chars.push(CODE_ALPHABET[bytes[i] % CODE_ALPHABET.length]);
  }
  const parts: string[] = [];
  for (let g = 0; g < groups; g++) {
    parts.push(chars.slice(g * groupLen, (g + 1) * groupLen).join(''));
  }
  return parts.join('-');
}

/**
 * Generates a URL-safe high-entropy device upload token.
 */
export function generateDeviceToken(): string {
  return crypto.randomBytes(32).toString('base64url');
}

/**
 * Normalizes user-entered pairing/recovery codes by trimming, uppercasing, and stripping separators.
 */
export function normalizeCode(raw: string): string {
  return raw.trim().toUpperCase().replace(/[\s-]+/g, '');
}

/**
 * Evaluates firmware alarm level from raw ADC and startup baseline.
 */
export function computeFirmwareLevel(rawAdc: number, baseline: number): number {
  const delta = rawAdc - baseline;
  if (delta >= 900) return 3;
  if (delta >= 500) return 2;
  if (delta >= 200) return 1;
  return 0;
}
