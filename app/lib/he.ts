import type { PayrollCalculation } from "./payroll";

export type CkksProof = {
  engine: "Microsoft SEAL 4.1.2 via node-seal 7";
  scheme: "CKKS";
  polyModulusDegree: 8192;
  coeffModulusBits: [60, 40, 40, 60];
  scaleBits: 40;
  slotsUsed: number;
  inputCiphertextBytes: number;
  outputCiphertextBytes: number;
  inputHash: string;
  outputHash: string;
  durationMs: number;
  maxAbsoluteError: number;
  verified: true;
  completedAt: string;
};

function utf8Bytes(value: string) {
  return new TextEncoder().encode(value);
}

async function sha256(value: string) {
  const digest = await crypto.subtle.digest("SHA-256", utf8Bytes(value));
  return Array.from(new Uint8Array(digest))
    .map((byte) => byte.toString(16).padStart(2, "0"))
    .join("");
}

/**
 * Executes the designed payroll operation on an actual CKKS ciphertext.
 *
 * Each employee occupies an eight-slot block:
 * [basic, allowance, bonus, overtime, claim, unpaid leave, deductions, 0].
 * Multiplication by [1, 1, 1, 1, 1, -1, -1, 0] followed by encrypted rotations
 * and additions places net pay in the first slot of every employee block.
 */
export async function runCkksPayrollProof(
  rows: PayrollCalculation[],
): Promise<CkksProof> {
  if (!globalThis.crypto?.subtle) {
    throw new Error("Web Crypto is unavailable in this browser.");
  }

  const startedAt = performance.now();
  const { default: SEAL } = await import("node-seal");
  const seal = await SEAL();
  const cleanup: Array<{ delete: () => void }> = [];
  const keep = <T extends { delete: () => void }>(value: T) => {
    cleanup.push(value);
    return value;
  };

  try {
    const parms = keep(new seal.EncryptionParameters(seal.SchemeType.ckks));
    parms.setPolyModulusDegree(8192);
    const coeffModulus = keep(
      seal.CoeffModulus.Create(8192, Int32Array.from([60, 40, 40, 60])),
    );
    parms.setCoeffModulus(coeffModulus);

    const context = keep(
      new seal.SEALContext(parms, true, seal.SecLevelType.tc128),
    );
    if (!context.parametersSet()) {
      throw new Error("The CKKS parameter set was rejected by Microsoft SEAL.");
    }

    const keyGenerator = keep(new seal.KeyGenerator(context));
    const publicKey = keep(keyGenerator.createPublicKey());
    // The secret key never leaves this local function and is destroyed in
    // finally after correctness verification.
    const secretKey = keep(keyGenerator.secretKey());
    const galoisKeys = keep(
      keyGenerator.createGaloisKeysWithSteps(
        Int32Array.from([1, 2, 3, 4, 5, 6]),
      ),
    );
    const encoder = keep(new seal.CKKSEncoder(context));
    const encryptor = keep(new seal.Encryptor(context, publicKey));
    const evaluator = keep(new seal.Evaluator(context));
    const decryptor = keep(new seal.Decryptor(context, secretKey));

    const slotCount = encoder.slotCount();
    const values = new Float64Array(slotCount);
    const weights = new Float64Array(slotCount);
    rows.forEach((row, index) => {
      const base = index * 8;
      values.set(
        [
          row.basic,
          row.allowance,
          row.bonus,
          row.overtimePay,
          row.claim,
          row.unpaidLeaveDeduction,
          row.totalDeductions,
          0,
        ],
        base,
      );
      weights.set([1, 1, 1, 1, 1, -1, -1, 0], base);
    });

    const scale = 2 ** 40;
    const valuesPlain = keep(new seal.Plaintext());
    const weightsPlain = keep(new seal.Plaintext());
    encoder.encode(values, scale, valuesPlain);
    encoder.encode(weights, scale, weightsPlain);

    const encryptedInput = keep(new seal.Ciphertext(context));
    encryptor.encrypt(valuesPlain, encryptedInput);
    const weighted = keep(new seal.Ciphertext(context));
    evaluator.multiplyPlain(encryptedInput, weightsPlain, weighted);
    evaluator.rescaleToNextInplace(weighted);

    const encryptedNet = keep(weighted.copy());
    for (const step of [1, 2, 3, 4, 5, 6]) {
      const rotated = keep(new seal.Ciphertext(context));
      evaluator.rotateVector(weighted, step, galoisKeys, rotated);
      evaluator.addInplace(encryptedNet, rotated);
    }

    const decodedPlain = keep(new seal.Plaintext());
    decryptor.decrypt(encryptedNet, decodedPlain);
    const decoded = encoder.decodeFloat64(decodedPlain) as Float64Array;
    const errors = rows.map((row, index) =>
      Math.abs(decoded[index * 8] - row.netPay),
    );
    const maxAbsoluteError = Math.max(...errors, 0);
    if (maxAbsoluteError > 0.01) {
      throw new Error(
        `CKKS verification error ${maxAbsoluteError.toFixed(6)} exceeds one sen.`,
      );
    }

    const inputBase64 = encryptedInput.saveToBase64(
      seal.ComprModeType.zlib,
    );
    const outputBase64 = encryptedNet.saveToBase64(
      seal.ComprModeType.zlib,
    );
    const [inputHash, outputHash] = await Promise.all([
      sha256(inputBase64),
      sha256(outputBase64),
    ]);

    return {
      engine: "Microsoft SEAL 4.1.2 via node-seal 7",
      scheme: "CKKS",
      polyModulusDegree: 8192,
      coeffModulusBits: [60, 40, 40, 60],
      scaleBits: 40,
      slotsUsed: rows.length * 8,
      inputCiphertextBytes: Math.round((inputBase64.length * 3) / 4),
      outputCiphertextBytes: Math.round((outputBase64.length * 3) / 4),
      inputHash,
      outputHash,
      durationMs: Math.round(performance.now() - startedAt),
      maxAbsoluteError,
      verified: true,
      completedAt: new Date().toISOString(),
    };
  } finally {
    for (const item of cleanup.reverse()) {
      if (!item.delete) continue;
      try {
        item.delete();
      } catch {
        // Some lower-level handles may have been released with their owner.
      }
    }
  }
}
