/**
 * Browser-side CKKS encryption (FR5).
 *
 * This module is the only place in the client that touches salary figures as
 * numbers. It obtains the context parameters and the *public* key from the
 * application API -- which in turn proxies the Finance Decryption Service --
 * and produces one packed ciphertext per employee.
 *
 * It deliberately never constructs a KeyGenerator or a Decryptor. The browser
 * cannot decrypt what it encrypts, and neither can the server that stores it;
 * only the Finance Decryption Service holds the secret key.
 */
import SEAL from "node-seal";

import { base64ToBytes, type Bytes } from "./canonical";

export const CKKS_PARAMS = {
  scheme: "CKKS",
  polyModulusDegree: 8192,
  coeffModulusBits: [60, 40, 40, 60] as const,
  scaleBits: 40,
  securityLevel: 128,
} as const;

export const BLOCK_SIZE = 16;

/** Slot order, mirroring services/sealbridge/src/params.mjs. */
export const SLOT_ORDER = [
  "basic",
  "allowance",
  "bonus",
  "overtimePay",
  "claim",
  "unpaidLeaveDeduction",
  "employeeEpf",
  "employeeSocso",
  "employeeEis",
  "pcb",
  "zakat",
  "otherDeduction",
  "employerEpf",
  "employerSocso",
  "employerEis",
  "hrdfLevy",
] as const;

export type SlotName = (typeof SLOT_ORDER)[number];
export type SlotComponents = Record<SlotName, number>;

export interface CryptoContext {
  key_version_uid: string;
  params_b64: string;
  public_key_b64: string;
  context_fingerprint: string;
  public_key_fingerprint: string;
  packing_version: string;
}

export class EncryptionUnavailable extends Error {}

export interface EncryptedLine {
  employeeId: number;
  ciphertextB64: string;
  ciphertext: Bytes;
  bytes: number;
}

let sealPromise: ReturnType<typeof SEAL> | null = null;

async function loadSeal() {
  if (sealPromise === null) {
    sealPromise = SEAL();
  }
  try {
    return await sealPromise;
  } catch (error) {
    sealPromise = null;
    throw new EncryptionUnavailable(
      "This browser could not load the Microsoft SEAL WebAssembly module. " +
        "node-seal 7 needs the finalised WebAssembly exception-handling proposal, " +
        "which requires Chrome 137+, Edge 137+, Firefox 131+ or Safari 18.4+. " +
        `Original error: ${(error as Error)?.message ?? error}`,
    );
  }
}

/**
 * A SEAL session that can encrypt and nothing else.
 *
 * Call `dispose()` when finished: WebAssembly heap objects are not garbage
 * collected, and a payroll run allocates a few hundred kilobytes per employee.
 */
export class BrowserEncryptor {
  private constructor(
    private readonly seal: Awaited<ReturnType<typeof loadSeal>>,
    private readonly context: any,
    private readonly encoder: any,
    private readonly encryptor: any,
    private readonly tracked: Array<{ delete: () => void }>,
    public readonly descriptor: CryptoContext,
    public readonly slotCount: number,
  ) {}

  static async create(descriptor: CryptoContext): Promise<BrowserEncryptor> {
    const seal = await loadSeal();
    const tracked: Array<{ delete: () => void }> = [];
    const keep = <T extends { delete: () => void }>(handle: T): T => {
      tracked.push(handle);
      return handle;
    };

    const parms = keep(new seal.EncryptionParameters(seal.SchemeType.ckks));
    parms.loadFromBase64(descriptor.params_b64);
    if (parms.polyModulusDegree() !== CKKS_PARAMS.polyModulusDegree) {
      throw new EncryptionUnavailable(
        `The published context uses polyModulusDegree ${parms.polyModulusDegree()}, ` +
          `but this build expects ${CKKS_PARAMS.polyModulusDegree}.`,
      );
    }

    const context = keep(new seal.SEALContext(parms, true, seal.SecLevelType.tc128));
    if (!context.parametersSet()) {
      throw new EncryptionUnavailable("Microsoft SEAL rejected the published parameters.");
    }

    const publicKey = keep(new seal.PublicKey());
    publicKey.loadFromBase64(context, descriptor.public_key_b64);

    const encoder = keep(new seal.CKKSEncoder(context));
    const encryptor = keep(new seal.Encryptor(context, publicKey));

    return new BrowserEncryptor(
      seal,
      context,
      encoder,
      encryptor,
      tracked,
      descriptor,
      encoder.slotCount(),
    );
  }

  private get scale(): number {
    return Math.pow(2, CKKS_PARAMS.scaleBits);
  }

  /** Packs one employee's components into the slots of a single ciphertext. */
  encryptComponents(employeeId: number, components: Partial<SlotComponents>): EncryptedLine {
    const slots = new Float64Array(this.slotCount);
    SLOT_ORDER.forEach((name, index) => {
      const value = components[name];
      if (value === undefined || value === null) return;
      if (!Number.isFinite(value)) {
        throw new EncryptionUnavailable(`Component ${name} is not a finite number.`);
      }
      slots[index] = value;
    });

    const plain = new this.seal.Plaintext();
    const cipher = new this.seal.Ciphertext(this.context);
    try {
      this.encoder.encode(slots, this.scale, plain);
      this.encryptor.encrypt(plain, cipher);
      const ciphertextB64 = cipher.saveToBase64(this.seal.ComprModeType.zlib);
      const ciphertext = base64ToBytes(ciphertextB64);
      return {
        employeeId,
        ciphertextB64,
        ciphertext,
        bytes: ciphertext.length,
      };
    } finally {
      // Overwrite the encoded slots before releasing: it costs nothing and
      // removes the most obvious copy of the plaintext from the WASM heap.
      slots.fill(0);
      plain.delete();
      cipher.delete();
    }
  }

  dispose(): void {
    for (const handle of this.tracked.reverse()) {
      try {
        handle.delete();
      } catch {
        // Some child handles are released together with their owner.
      }
    }
    this.tracked.length = 0;
  }
}

/** True when this browser can run the SEAL WebAssembly build. */
export async function encryptionSupported(): Promise<{ ok: boolean; reason?: string }> {
  try {
    await loadSeal();
    return { ok: true };
  } catch (error) {
    return { ok: false, reason: (error as Error).message };
  }
}
