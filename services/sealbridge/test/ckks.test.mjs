import assert from "node:assert/strict";
import { after, before, describe, it } from "node:test";

import {
  BLOCK_SIZE,
  CKKS_PARAMS,
  CkksSession,
  NET_PAY_WEIGHTS,
  SLOT_ORDER,
} from "../src/ckks.mjs";

/** A representative Malaysian SME payslip, in ringgit. */
const SAMPLE = {
  basic: 7200,
  allowance: 710,
  bonus: 0,
  overtimePay: 415.38,
  claim: 120,
  unpaidLeaveDeduction: 276.92,
  employeeEpf: 792,
  employeeSocso: 24.75,
  employeeEis: 9.9,
  pcb: 412.35,
  zakat: 50,
  otherDeduction: 15.5,
  employerEpf: 864,
  employerSocso: 96.25,
  employerEis: 9.9,
  hrdfLevy: 72,
};

function plaintextNetPay(components) {
  return SLOT_ORDER.reduce(
    (total, name, index) => total + NET_PAY_WEIGHTS[index] * (components[name] ?? 0),
    0,
  );
}

describe("CKKS payroll circuit", () => {
  let bank;
  let material;

  before(async () => {
    bank = await CkksSession.generate();
    material = bank.exportMaterial({ includeSecretKey: true });
  });

  after(() => bank?.dispose());

  it("uses exactly the parameters mandated by Table 2.5", () => {
    const descriptor = bank.descriptor();
    assert.equal(descriptor.polyModulusDegree, 8192);
    assert.deepEqual(descriptor.coeffModulusBits, [60, 40, 40, 60]);
    assert.equal(descriptor.scaleBits, 40);
    assert.equal(descriptor.securityLevel, 128);
    assert.equal(descriptor.slotCount, CKKS_PARAMS.polyModulusDegree / 2);
    assert.equal(descriptor.blockSize, BLOCK_SIZE);
  });

  it("round-trips browser encryption -> server evaluation -> bank decryption", async () => {
    const browser = await CkksSession.fromMaterial({
      paramsB64: material.paramsB64,
      publicKeyB64: material.publicKeyB64,
    });
    const engine = await CkksSession.fromMaterial({
      paramsB64: material.paramsB64,
      relinKeysB64: material.relinKeysB64,
      galoisKeysB64: material.galoisKeysB64,
    });

    try {
      assert.equal(browser.canEncrypt, true);
      assert.equal(browser.canDecrypt, false);
      assert.equal(engine.canEvaluate, true);
      assert.equal(engine.canDecrypt, false);
      assert.equal(engine.canEncrypt, false);

      const encrypted = browser.encryptComponents(SAMPLE);
      assert.ok(encrypted.bytes > 1000, "ciphertext should be substantial");

      const evaluated = engine.evaluateNetPay(encrypted.ciphertextB64);
      const { values } = bank.decryptSlots(evaluated.ciphertextB64, 1);

      const expected = plaintextNetPay(SAMPLE);
      const error = Math.abs(values[0] - expected);
      assert.ok(
        error < 0.005,
        `absolute error ${error} must stay under the NFR5 limit of RM0.005`,
      );
      assert.equal(values[0].toFixed(2), expected.toFixed(2));
    } finally {
      browser.dispose();
      engine.dispose();
    }
  });

  it("recovers every packed component inside the bank boundary", async () => {
    const browser = await CkksSession.fromMaterial({
      paramsB64: material.paramsB64,
      publicKeyB64: material.publicKeyB64,
    });
    try {
      const encrypted = browser.encryptComponents(SAMPLE);
      const { components } = bank.decryptComponents(encrypted.ciphertextB64);
      for (const name of SLOT_ORDER) {
        assert.ok(
          Math.abs(components[name] - SAMPLE[name]) < 0.005,
          `${name}: ${components[name]} vs ${SAMPLE[name]}`,
        );
      }
    } finally {
      browser.dispose();
    }
  });

  it("aggregates net pay across a batch without decrypting", async () => {
    const browser = await CkksSession.fromMaterial({
      paramsB64: material.paramsB64,
      publicKeyB64: material.publicKeyB64,
    });
    const engine = await CkksSession.fromMaterial({
      paramsB64: material.paramsB64,
      relinKeysB64: material.relinKeysB64,
      galoisKeysB64: material.galoisKeysB64,
    });
    try {
      const rows = Array.from({ length: 10 }, (_, i) => ({
        ...SAMPLE,
        basic: 3000 + i * 431.75,
        pcb: 10 * i,
      }));
      const netCiphers = rows.map((row) =>
        engine.evaluateNetPay(browser.encryptComponents(row).ciphertextB64),
      );
      const aggregate = engine.addCiphertexts(
        netCiphers.map((c) => c.ciphertextB64),
      );
      const { values } = bank.decryptSlots(aggregate.ciphertextB64, 1);
      const expected = rows.reduce((t, r) => t + plaintextNetPay(r), 0);
      assert.ok(
        Math.abs(values[0] - expected) < 0.005,
        `aggregate error ${Math.abs(values[0] - expected)}`,
      );
    } finally {
      browser.dispose();
      engine.dispose();
    }
  });

  it("refuses to decrypt with the wrong secret key", async () => {
    const other = await CkksSession.generate();
    const browser = await CkksSession.fromMaterial({
      paramsB64: material.paramsB64,
      publicKeyB64: material.publicKeyB64,
    });
    try {
      const encrypted = browser.encryptComponents(SAMPLE);
      const otherMaterial = other.exportMaterial({ includeSecretKey: true });
      const wrongKeyBank = await CkksSession.fromMaterial({
        paramsB64: material.paramsB64,
        secretKeyB64: otherMaterial.secretKeyB64,
      });
      try {
        const { values } = wrongKeyBank.decryptSlots(encrypted.ciphertextB64, 1);
        assert.ok(
          Math.abs(values[0] - SAMPLE.basic) > 1,
          "a foreign secret key must not recover the plaintext",
        );
      } finally {
        wrongKeyBank.dispose();
      }
    } finally {
      other.dispose();
      browser.dispose();
    }
  });

  it("rejects a tampered ciphertext", async () => {
    const browser = await CkksSession.fromMaterial({
      paramsB64: material.paramsB64,
      publicKeyB64: material.publicKeyB64,
    });
    const engine = await CkksSession.fromMaterial({
      paramsB64: material.paramsB64,
      relinKeysB64: material.relinKeysB64,
      galoisKeysB64: material.galoisKeysB64,
    });
    try {
      const { ciphertextB64 } = browser.encryptComponents(SAMPLE);
      const raw = Buffer.from(ciphertextB64, "base64");
      raw[Math.floor(raw.length / 2)] ^= 0xff;
      const tampered = raw.toString("base64");
      assert.throws(
        () => engine.evaluateNetPay(tampered),
        /ciphertext_rejected|SEAL|load/i,
      );
    } finally {
      browser.dispose();
      engine.dispose();
    }
  });

  it("cannot evaluate without Galois keys and cannot encrypt without a public key", async () => {
    const bare = await CkksSession.fromMaterial({ paramsB64: material.paramsB64 });
    try {
      assert.throws(
        () => bare.encryptComponents(SAMPLE),
        (error) => error.code === "encrypt_unavailable",
      );
      assert.throws(
        () => bare.evaluateNetPay("x"),
        (error) => error.code === "evaluate_unavailable",
      );
      assert.throws(
        () => bare.decryptSlots("x"),
        (error) => error.code === "decrypt_unavailable",
      );
    } finally {
      bare.dispose();
    }
  });
});
