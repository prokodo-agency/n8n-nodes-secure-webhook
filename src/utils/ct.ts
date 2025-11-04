import { timingSafeEqual } from 'crypto';

/**
 * Safely parse a hex string into a Buffer.
 * - Returns `null` for invalid hex (odd length, non-hex chars).
 * - Ignores leading "0x" if present.
 */
function fromHexSafe(hex: string): Buffer | null {
  if (typeof hex !== 'string') return null;
  let s = hex.trim();
  if (s.startsWith('0x') || s.startsWith('0X')) s = s.slice(2);
  // Must be even length and only [0-9a-fA-F]
  if (s.length === 0 || (s.length % 2) !== 0 || /[^0-9a-fA-F]/.test(s)) return null;
  return Buffer.from(s, 'hex');
}

/**
 * Constant-time equality for two hex strings (case-insensitive).
 * - Returns false if either input is not valid hex.
 */
export function constantTimeEqHex(aHex: string, bHex: string): boolean {
  const A = fromHexSafe(aHex);
  const B = fromHexSafe(bHex);
  return !!A && !!B && A.length === B.length && timingSafeEqual(A, B);
}

