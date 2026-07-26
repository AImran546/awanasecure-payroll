/**
 * Microsoft SEAL (node-seal 7 / SEAL 4.1) CKKS session used by every tier of
 * the AwanaSecure prototype.
 *
 * The same module is imported by the browser bundle, by the HE processing
 * engine worker and by the Finance Decryption Service worker. Using one SEAL
 * build everywhere is what makes the ciphertext produced in the HR browser
 * byte-for-byte loadable by the server-side evaluator and by the decryption
 * boundary; see docs/security-architecture.md, "SEAL interoperability".
 *
 * Capability separation is structural, not advisory:
 *   - a session created without `secretKeyB64` has no Decryptor and therefore
 *     cannot decrypt, no matter what the caller asks for;
 *   - a session created without `publicKeyB64` has no Encryptor;
 *   - a session created without evaluation keys refuses to evaluate.
 */
import SEALInit from "node-seal";
import { createHash } from "node:crypto";

import {
  BLOCK_SIZE,
  CKKS_PARAMS,
  NET_PAY_WEIGHTS,
  PACKING_VERSION,
  ROTATION_STEPS,
  SLOT_ORDER,
  assertCanonicalParams,
} from "./params.mjs";

export {
  BLOCK_SIZE,
  CKKS_PARAMS,
  NET_PAY_WEIGHTS,
  PACKING_VERSION,
  ROTATION_STEPS,
  SLOT_ORDER,
};

let sealModulePromise = null;

/** Loads (and memoises) the SEAL WebAssembly module. */
export async function loadSeal() {
  if (sealModulePromise === null) {
    sealModulePromise = SEALInit();
  }
  return sealModulePromise;
}

export function sha256Hex(bytes) {
  return createHash("sha256").update(bytes).digest("hex");
}

function fingerprintOf(...base64Parts) {
  const hash = createHash("sha256");
  for (const part of base64Parts) {
    hash.update(part ?? "", "utf8");
  }
  return hash.digest("hex").slice(0, 32);
}

export class SealError extends Error {
  constructor(code, message) {
    super(message);
    this.name = "SealError";
    this.code = code;
  }
}

/**
 * Owns a SEAL context plus whichever key material the calling tier is allowed
 * to hold. Every native handle is tracked so it can be released explicitly;
 * WebAssembly heap objects are not garbage collected for us.
 */
export class CkksSession {
  #seal;
  #tracked = [];
  #parms;
  #context;
  #encoder;
  #evaluator;
  #publicKey = null;
  #secretKey = null;
  #relinKeys = null;
  #galoisKeys = null;
  #encryptor = null;
  #decryptor = null;
  #maskCache = new Map();

  constructor(seal) {
    this.#seal = seal;
  }

  #keep(handle) {
    this.#tracked.push(handle);
    return handle;
  }

  get seal() {
    return this.#seal;
  }

  get scale() {
    return Math.pow(2, CKKS_PARAMS.scaleBits);
  }

  get slotCount() {
    return this.#encoder.slotCount();
  }

  get canEncrypt() {
    return this.#encryptor !== null;
  }

  get canEvaluate() {
    return this.#galoisKeys !== null;
  }

  get canDecrypt() {
    return this.#decryptor !== null;
  }

  #buildContext(parmsB64) {
    const seal = this.#seal;
    const parms = this.#keep(new seal.EncryptionParameters(seal.SchemeType.ckks));

    if (parmsB64) {
      parms.loadFromBase64(parmsB64);
      if (parms.polyModulusDegree() !== CKKS_PARAMS.polyModulusDegree) {
        throw new SealError(
          "context_mismatch",
          `Loaded parameters use polyModulusDegree ${parms.polyModulusDegree()}, expected ${CKKS_PARAMS.polyModulusDegree}.`,
        );
      }
    } else {
      parms.setPolyModulusDegree(CKKS_PARAMS.polyModulusDegree);
      const coeffModulus = this.#keep(
        seal.CoeffModulus.Create(
          CKKS_PARAMS.polyModulusDegree,
          Int32Array.from(CKKS_PARAMS.coeffModulusBits),
        ),
      );
      parms.setCoeffModulus(coeffModulus);
    }

    const context = this.#keep(
      new seal.SEALContext(parms, true, seal.SecLevelType.tc128),
    );
    if (!context.parametersSet()) {
      throw new SealError(
        "context_invalid",
        "Microsoft SEAL rejected the CKKS parameter set.",
      );
    }

    this.#parms = parms;
    this.#context = context;
    this.#encoder = this.#keep(new seal.CKKSEncoder(context));
    this.#evaluator = this.#keep(new seal.Evaluator(context));
  }

  /**
   * Generates a brand-new context and key set. Only the Finance Decryption
   * Service is permitted to call this; the worker gates it behind
   * --allow-keygen.
   */
  static async generate() {
    const seal = await loadSeal();
    const session = new CkksSession(seal);
    session.#buildContext(null);

    const keyGenerator = session.#keep(new seal.KeyGenerator(session.#context));
    session.#publicKey = session.#keep(keyGenerator.createPublicKey());
    session.#secretKey = session.#keep(keyGenerator.secretKey());
    session.#relinKeys = session.#keep(keyGenerator.createRelinKeys());
    session.#galoisKeys = session.#keep(
      keyGenerator.createGaloisKeysWithSteps(Int32Array.from(ROTATION_STEPS)),
    );
    session.#wireOperations();

    return session;
  }

  /**
   * Rebuilds a session from serialised material. Whatever is omitted simply
   * does not exist in this process.
   */
  static async fromMaterial({
    paramsB64,
    publicKeyB64 = null,
    secretKeyB64 = null,
    relinKeysB64 = null,
    galoisKeysB64 = null,
  }) {
    if (!paramsB64) {
      throw new SealError("params_required", "paramsB64 is required.");
    }
    const seal = await loadSeal();
    const session = new CkksSession(seal);
    session.#buildContext(paramsB64);

    if (publicKeyB64) {
      const publicKey = session.#keep(new seal.PublicKey());
      publicKey.loadFromBase64(session.#context, publicKeyB64);
      session.#publicKey = publicKey;
    }
    if (secretKeyB64) {
      const secretKey = session.#keep(new seal.SecretKey());
      secretKey.loadFromBase64(session.#context, secretKeyB64);
      session.#secretKey = secretKey;
    }
    if (relinKeysB64) {
      const relinKeys = session.#keep(new seal.RelinKeys());
      relinKeys.loadFromBase64(session.#context, relinKeysB64);
      session.#relinKeys = relinKeys;
    }
    if (galoisKeysB64) {
      const galoisKeys = session.#keep(new seal.GaloisKeys());
      galoisKeys.loadFromBase64(session.#context, galoisKeysB64);
      session.#galoisKeys = galoisKeys;
    }
    session.#wireOperations();
    return session;
  }

  #wireOperations() {
    const seal = this.#seal;
    if (this.#publicKey) {
      this.#encryptor = this.#keep(
        new seal.Encryptor(this.#context, this.#publicKey),
      );
    }
    if (this.#secretKey) {
      this.#decryptor = this.#keep(
        new seal.Decryptor(this.#context, this.#secretKey),
      );
    }
  }

  /** Serialised key material. Callers decide what they are allowed to read. */
  exportMaterial({ includeSecretKey = false } = {}) {
    const compr = this.#seal.ComprModeType.zlib;
    const material = {
      paramsB64: this.#parms.saveToBase64(compr),
      publicKeyB64: this.#publicKey ? this.#publicKey.saveToBase64(compr) : null,
      relinKeysB64: this.#relinKeys ? this.#relinKeys.saveToBase64(compr) : null,
      galoisKeysB64: this.#galoisKeys
        ? this.#galoisKeys.saveToBase64(compr)
        : null,
    };
    if (includeSecretKey) {
      if (!this.#secretKey) {
        throw new SealError("no_secret_key", "This session holds no secret key.");
      }
      material.secretKeyB64 = this.#secretKey.saveToBase64(compr);
    }
    return material;
  }

  descriptor() {
    const compr = this.#seal.ComprModeType.zlib;
    const paramsB64 = this.#parms.saveToBase64(compr);
    const publicKeyB64 = this.#publicKey
      ? this.#publicKey.saveToBase64(compr)
      : null;
    return {
      scheme: CKKS_PARAMS.scheme,
      polyModulusDegree: CKKS_PARAMS.polyModulusDegree,
      coeffModulusBits: [...CKKS_PARAMS.coeffModulusBits],
      scaleBits: CKKS_PARAMS.scaleBits,
      securityLevel: CKKS_PARAMS.securityLevel,
      slotCount: this.slotCount,
      blockSize: BLOCK_SIZE,
      slotOrder: [...SLOT_ORDER],
      packingVersion: PACKING_VERSION,
      contextFingerprint: fingerprintOf(paramsB64),
      publicKeyFingerprint: publicKeyB64 ? fingerprintOf(paramsB64, publicKeyB64) : null,
      capabilities: {
        encrypt: this.canEncrypt,
        evaluate: this.canEvaluate,
        decrypt: this.canDecrypt,
      },
    };
  }

  #encodedMask(weights) {
    const key = weights.join(",");
    const cached = this.#maskCache.get(key);
    if (cached) return cached;

    const slots = new Float64Array(this.slotCount);
    for (let i = 0; i < BLOCK_SIZE; i += 1) {
      slots[i] = weights[i] ?? 0;
    }
    const plain = this.#keep(new this.#seal.Plaintext());
    this.#encoder.encode(slots, this.scale, plain);
    this.#maskCache.set(key, plain);
    return plain;
  }

  /**
   * Packs one employee's approved salary components into the slots of a single
   * CKKS ciphertext (report section 4.5.1).
   *
   * @param {Record<string, number>} components keyed by SLOT_ORDER names
   * @returns {{ciphertextB64: string, bytes: number}}
   */
  encryptComponents(components) {
    if (!this.canEncrypt) {
      throw new SealError(
        "encrypt_unavailable",
        "This session holds no public key and cannot encrypt.",
      );
    }
    const slots = new Float64Array(this.slotCount);
    for (const [index, name] of SLOT_ORDER.entries()) {
      const value = components[name];
      if (value === undefined || value === null) continue;
      if (!Number.isFinite(value)) {
        throw new SealError(
          "invalid_component",
          `Component ${name} is not a finite number.`,
        );
      }
      slots[index] = value;
    }
    return this.encryptSlots(slots);
  }

  encryptSlots(slots) {
    if (!this.canEncrypt) {
      throw new SealError(
        "encrypt_unavailable",
        "This session holds no public key and cannot encrypt.",
      );
    }
    const seal = this.#seal;
    const plain = new seal.Plaintext();
    const cipher = new seal.Ciphertext(this.#context);
    try {
      this.#encoder.encode(slots, this.scale, plain);
      this.#encryptor.encrypt(plain, cipher);
      const ciphertextB64 = cipher.saveToBase64(seal.ComprModeType.zlib);
      return {
        ciphertextB64,
        bytes: Buffer.from(ciphertextB64, "base64").length,
      };
    } finally {
      plain.delete();
      cipher.delete();
    }
  }

  #loadCiphertext(ciphertextB64) {
    const cipher = new this.#seal.Ciphertext(this.#context);
    try {
      cipher.loadFromBase64(this.#context, ciphertextB64);
    } catch (error) {
      cipher.delete();
      throw new SealError(
        "ciphertext_rejected",
        `Microsoft SEAL could not load the ciphertext under this context: ${error?.message ?? error}`,
      );
    }
    return cipher;
  }

  /**
   * FR7: net pay computed on ciphertext only.
   *
   * One plaintext (scalar) multiplication applies the +1/-1/0 component mask,
   * then log2(BLOCK_SIZE) rotate-and-add steps fold the block into slot 0.
   * No decryption occurs and no secret key is required or held.
   */
  evaluateNetPay(ciphertextB64, weights = NET_PAY_WEIGHTS) {
    if (!this.canEvaluate) {
      throw new SealError(
        "evaluate_unavailable",
        "This session holds no Galois keys and cannot evaluate.",
      );
    }
    const seal = this.#seal;
    const startedAt = process.hrtime.bigint();
    const source = this.#loadCiphertext(ciphertextB64);
    const weighted = new seal.Ciphertext(this.#context);
    const rotated = new seal.Ciphertext(this.#context);
    try {
      const mask = this.#encodedMask(weights);
      this.#evaluator.multiplyPlain(source, mask, weighted);
      this.#evaluator.rescaleToNextInplace(weighted);

      for (const step of ROTATION_STEPS) {
        this.#evaluator.rotateVector(weighted, step, this.#galoisKeys, rotated);
        this.#evaluator.addInplace(weighted, rotated);
      }

      const ciphertext = weighted.saveToBase64(seal.ComprModeType.zlib);
      return {
        ciphertextB64: ciphertext,
        bytes: Buffer.from(ciphertext, "base64").length,
        durationMs: Number(process.hrtime.bigint() - startedAt) / 1e6,
        operations: {
          scalarMultiplications: 1,
          rescales: 1,
          rotations: ROTATION_STEPS.length,
          ciphertextAdditions: ROTATION_STEPS.length,
        },
      };
    } finally {
      source.delete();
      weighted.delete();
      rotated.delete();
    }
  }

  /**
   * Homomorphic ciphertext-ciphertext addition producing the encrypted batch
   * aggregate (payroll_batch.aggregate_total_ct).
   */
  addCiphertexts(ciphertextList) {
    if (!Array.isArray(ciphertextList) || ciphertextList.length === 0) {
      throw new SealError("empty_sum", "At least one ciphertext is required.");
    }
    const seal = this.#seal;
    const startedAt = process.hrtime.bigint();
    const accumulator = this.#loadCiphertext(ciphertextList[0]);
    try {
      for (let i = 1; i < ciphertextList.length; i += 1) {
        const next = this.#loadCiphertext(ciphertextList[i]);
        try {
          if (Math.abs(next.scale() - accumulator.scale()) > 1) {
            throw new SealError(
              "scale_mismatch",
              `Ciphertext ${i} has scale ${next.scale()} but the accumulator has ${accumulator.scale()}.`,
            );
          }
          this.#evaluator.addInplace(accumulator, next);
        } finally {
          next.delete();
        }
      }
      const ciphertext = accumulator.saveToBase64(seal.ComprModeType.zlib);
      return {
        ciphertextB64: ciphertext,
        bytes: Buffer.from(ciphertext, "base64").length,
        durationMs: Number(process.hrtime.bigint() - startedAt) / 1e6,
        operations: { ciphertextAdditions: ciphertextList.length - 1 },
      };
    } finally {
      accumulator.delete();
    }
  }

  /**
   * Only ever reachable inside the Finance Decryption Service boundary.
   */
  decryptSlots(ciphertextB64, count = BLOCK_SIZE) {
    if (!this.canDecrypt) {
      throw new SealError(
        "decrypt_unavailable",
        "This session holds no secret key and cannot decrypt.",
      );
    }
    const seal = this.#seal;
    const startedAt = process.hrtime.bigint();
    const cipher = this.#loadCiphertext(ciphertextB64);
    const plain = new seal.Plaintext();
    try {
      this.#decryptor.decrypt(cipher, plain);
      const decoded = this.#encoder.decodeFloat64(plain);
      const values = Array.from(decoded.slice(0, count));
      return {
        values,
        durationMs: Number(process.hrtime.bigint() - startedAt) / 1e6,
      };
    } finally {
      plain.delete();
      cipher.delete();
    }
  }

  decryptComponents(ciphertextB64) {
    const { values, durationMs } = this.decryptSlots(ciphertextB64, BLOCK_SIZE);
    const components = {};
    for (const [index, name] of SLOT_ORDER.entries()) {
      components[name] = values[index];
    }
    return { components, durationMs };
  }

  dispose() {
    this.#maskCache.clear();
    for (const handle of this.#tracked.reverse()) {
      try {
        handle?.delete?.();
      } catch {
        // Child handles are sometimes released together with their owner.
      }
    }
    this.#tracked = [];
  }
}
