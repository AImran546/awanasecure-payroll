/**
 * Approval signatures in the browser (FR6).
 *
 * The HR Checker's ECDSA P-256 private key is stored server-side only in
 * wrapped form. It is unwrapped here, in the signer's own browser, using a
 * signing passphrase that is never transmitted, used once, and dropped. The
 * server can verify a signature but cannot produce one, which is what makes
 * "signed by the HR Checker" a statement about a person.
 *
 * Every parameter below must match services/common/awana_common/signing.py.
 */
import { alloc, base64ToBytes, bytesToBase64, type Bytes } from "./canonical";

const KDF_HASH = "SHA-256";
const WRAP_CONTEXT: Bytes = (() => {
  const encoded = new TextEncoder().encode("awanasecure/signing-key/v1");
  const out = alloc(encoded.length);
  out.set(encoded);
  return out;
})();
const WRAP_NONCE_BYTES = 12;

export class SigningError extends Error {}

export interface SigningKeyMaterial {
  wrapped_b64: string;
  salt_b64: string;
  iterations: number;
  algorithm?: string;
  public_key_b64: string;
  fingerprint?: string;
}

async function deriveWrappingKey(
  passphrase: string,
  salt: Bytes,
  iterations: number,
): Promise<CryptoKey> {
  if (!passphrase) {
    throw new SigningError("A signing passphrase is required.");
  }
  const encodedPassphrase = new TextEncoder().encode(passphrase);
  const rawPassphrase = alloc(encodedPassphrase.length);
  rawPassphrase.set(encodedPassphrase);
  const base = await crypto.subtle.importKey(
    "raw",
    rawPassphrase,
    "PBKDF2",
    false,
    ["deriveKey"],
  );
  return crypto.subtle.deriveKey(
    { name: "PBKDF2", salt, iterations, hash: KDF_HASH },
    base,
    { name: "AES-GCM", length: 256 },
    false,
    ["decrypt"],
  );
}

/**
 * Unwraps the signer's private key and imports it as a non-extractable
 * CryptoKey, so the raw bytes cannot be read back out of the page afterwards.
 */
export async function unwrapSigningKey(
  material: SigningKeyMaterial,
  passphrase: string,
): Promise<CryptoKey> {
  const wrapped = base64ToBytes(material.wrapped_b64);
  const salt = base64ToBytes(material.salt_b64);
  if (wrapped.length <= WRAP_NONCE_BYTES) {
    throw new SigningError("The stored signing key is malformed.");
  }
  const nonce = alloc(WRAP_NONCE_BYTES);
  nonce.set(wrapped.subarray(0, WRAP_NONCE_BYTES));
  const ciphertext = alloc(wrapped.length - WRAP_NONCE_BYTES);
  ciphertext.set(wrapped.subarray(WRAP_NONCE_BYTES));

  const wrappingKey = await deriveWrappingKey(passphrase, salt, material.iterations);
  let pkcs8: ArrayBuffer;
  try {
    pkcs8 = await crypto.subtle.decrypt(
      { name: "AES-GCM", iv: nonce, additionalData: WRAP_CONTEXT },
      wrappingKey,
      ciphertext,
    );
  } catch {
    // AES-GCM authentication failed. The only realistic cause is a wrong
    // passphrase, and saying anything more specific would be a guessing aid.
    throw new SigningError("The signing passphrase is incorrect.");
  }

  try {
    return await crypto.subtle.importKey(
      "pkcs8",
      pkcs8,
      { name: "ECDSA", namedCurve: "P-256" },
      false,
      ["sign"],
    );
  } finally {
    new Uint8Array(pkcs8).fill(0);
  }
}

/** Signs canonical bytes, returning the 64-byte P1363 signature as base64. */
export async function signCanonical(key: CryptoKey, payload: Bytes): Promise<string> {
  const signature = await crypto.subtle.sign(
    { name: "ECDSA", hash: KDF_HASH },
    key,
    payload,
  );
  const bytes = new Uint8Array(signature);
  if (bytes.length !== 64) {
    throw new SigningError(
      `Expected a 64-byte P1363 signature, got ${bytes.length} bytes.`,
    );
  }
  return bytesToBase64(bytes);
}

/** Local sanity check before submitting, so a bad key fails fast and clearly. */
export async function verifyLocally(
  publicKeyB64: string,
  payload: Bytes,
  signatureB64: string,
): Promise<boolean> {
  try {
    const publicKey = await crypto.subtle.importKey(
      "spki",
      base64ToBytes(publicKeyB64),
      { name: "ECDSA", namedCurve: "P-256" },
      false,
      ["verify"],
    );
    return await crypto.subtle.verify(
      { name: "ECDSA", hash: KDF_HASH },
      publicKey,
      base64ToBytes(signatureB64),
      payload,
    );
  } catch {
    return false;
  }
}

export async function signingSupported(): Promise<{ ok: boolean; reason?: string }> {
  if (!globalThis.crypto?.subtle) {
    return {
      ok: false,
      reason:
        "Web Crypto is unavailable. It requires a secure context: use https, or " +
        "http://localhost rather than a LAN address.",
    };
  }
  try {
    await crypto.subtle.generateKey({ name: "ECDSA", namedCurve: "P-256" }, false, [
      "sign",
      "verify",
    ]);
    return { ok: true };
  } catch (error) {
    return { ok: false, reason: `ECDSA P-256 is unavailable: ${(error as Error).message}` };
  }
}
