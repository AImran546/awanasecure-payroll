/**
 * Deterministic serialisation, byte-identical to
 * services/common/awana_common/canonical.py.
 *
 * A signature produced here is verified there, so the two must agree exactly:
 * sorted keys, no whitespace, UTF-8, and integers only. Every monetary value
 * crosses this boundary as a decimal *string* precisely so that JavaScript's
 * number formatting can never disagree with Python's.
 */

export class NonCanonicalValue extends Error {}

/**
 * A Uint8Array backed by a plain ArrayBuffer.
 *
 * TypeScript 5.7 distinguishes `Uint8Array<ArrayBuffer>` from
 * `Uint8Array<ArrayBufferLike>`, and Web Crypto only accepts the former. Every
 * byte string that reaches SubtleCrypto is allocated through `alloc`.
 */
export type Bytes = Uint8Array<ArrayBuffer>;

export function alloc(length: number): Bytes {
  return new Uint8Array(new ArrayBuffer(length));
}

function toBytes(source: Uint8Array): Bytes {
  const out = alloc(source.length);
  out.set(source);
  return out;
}

type Canonical = string | number | boolean | null | Canonical[] | { [key: string]: Canonical };

function check(value: unknown, path = "$"): Canonical {
  if (value === null || typeof value === "string" || typeof value === "boolean") {
    return value as Canonical;
  }
  if (typeof value === "number") {
    if (!Number.isInteger(value)) {
      throw new NonCanonicalValue(
        `${path}: only integers are canonical; send money as a decimal string`,
      );
    }
    return value;
  }
  if (Array.isArray(value)) {
    return value.map((item, index) => check(item, `${path}[${index}]`));
  }
  if (typeof value === "object") {
    const out: { [key: string]: Canonical } = {};
    for (const key of Object.keys(value as object)) {
      out[key] = check((value as Record<string, unknown>)[key], `${path}.${key}`);
    }
    return out;
  }
  throw new NonCanonicalValue(`${path}: unsupported type ${typeof value}`);
}

/** JSON.stringify with keys sorted at every level. */
function stringify(value: Canonical): string {
  if (value === null || typeof value !== "object") {
    return JSON.stringify(value);
  }
  if (Array.isArray(value)) {
    return `[${value.map(stringify).join(",")}]`;
  }
  const keys = Object.keys(value).sort();
  const parts = keys.map((key) => `${JSON.stringify(key)}:${stringify(value[key] as Canonical)}`);
  return `{${parts.join(",")}}`;
}

export function canonicalJson(payload: unknown): string {
  return stringify(check(payload));
}

export function canonicalBytes(payload: unknown): Bytes {
  return toBytes(new TextEncoder().encode(canonicalJson(payload)));
}

/** Formats a monetary amount as a fixed two-decimal string. */
export function moneyString(value: number | string): string {
  const amount = typeof value === "string" ? Number(value) : value;
  if (!Number.isFinite(amount)) {
    throw new NonCanonicalValue(`cannot format ${value} as money`);
  }
  // Round half away from zero at the sen, matching Python's ROUND_HALF_UP.
  const scaled = Math.round(Math.abs(amount) * 100 + Number.EPSILON);
  const signed = amount < 0 ? -scaled : scaled;
  return (signed / 100).toFixed(2);
}

export function toHex(bytes: ArrayBuffer | Uint8Array): string {
  const view = bytes instanceof Uint8Array ? bytes : new Uint8Array(bytes);
  return Array.from(view)
    .map((byte) => byte.toString(16).padStart(2, "0"))
    .join("");
}

export function base64ToBytes(value: string): Bytes {
  const binary = atob(value);
  const bytes = alloc(binary.length);
  for (let i = 0; i < binary.length; i += 1) {
    bytes[i] = binary.charCodeAt(i);
  }
  return bytes;
}

export function bytesToBase64(bytes: Uint8Array): string {
  let binary = "";
  const chunk = 0x8000;
  for (let i = 0; i < bytes.length; i += chunk) {
    binary += String.fromCharCode(...bytes.subarray(i, i + chunk));
  }
  return btoa(binary);
}

function uint64BE(value: number): Bytes {
  const buffer = alloc(8);
  new DataView(buffer.buffer).setBigUint64(0, BigInt(value), false);
  return buffer;
}

/**
 * SHA-256 over the canonical concatenation of a batch's line ciphertexts.
 *
 * Mirrors awana_common.canonical.batch_ciphertext_hash exactly: a domain
 * separator, then employee id and ciphertext length as 8-byte big-endian
 * prefixes in ascending employee order. The length prefix is what stops an
 * attacker shifting bytes between adjacent lines while keeping the digest.
 */
export async function batchCiphertextHash(
  entries: Array<{ employeeId: number; ciphertext: Uint8Array }>,
): Promise<string> {
  const ordered = [...entries].sort((a, b) => a.employeeId - b.employeeId);
  const parts: Uint8Array[] = [
    toBytes(new TextEncoder().encode("awanasecure/batch-ciphertext/v1")),
  ];
  for (const entry of ordered) {
    parts.push(uint64BE(entry.employeeId));
    parts.push(uint64BE(entry.ciphertext.length));
    parts.push(entry.ciphertext);
  }
  const total = parts.reduce((sum, part) => sum + part.length, 0);
  const buffer = alloc(total);
  let offset = 0;
  for (const part of parts) {
    buffer.set(part, offset);
    offset += part.length;
  }
  return toHex(await crypto.subtle.digest("SHA-256", buffer));
}
