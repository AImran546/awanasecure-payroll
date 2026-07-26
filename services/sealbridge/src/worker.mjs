#!/usr/bin/env node
/**
 * Line-delimited JSON worker that exposes the CKKS session to a Python tier.
 *
 * The HE processing engine and the Finance Decryption Service both drive this
 * worker over stdin/stdout. Capability flags are process-level, so a worker
 * started for the HE engine physically cannot be talked into decrypting:
 * without --allow-secret-key the `load` handler refuses secret key material
 * before SEAL ever sees it.
 *
 * Protocol
 *   ->  {"id":"1","op":"load","args":{...}}\n
 *   <-  {"id":"1","ok":true,"result":{...}}\n
 *   <-  {"id":"1","ok":false,"error":{"code":"...","message":"..."}}\n
 */
import { createInterface } from "node:readline";

import { BLOCK_SIZE, CkksSession, NET_PAY_WEIGHTS, SealError } from "./ckks.mjs";

const argv = new Set(process.argv.slice(2));
const ALLOW_SECRET_KEY = argv.has("--allow-secret-key");
const ALLOW_KEYGEN = argv.has("--allow-keygen");

let session = null;

function requireSession() {
  if (session === null) {
    throw new SealError(
      "not_loaded",
      "No CKKS session is loaded in this worker.",
    );
  }
  return session;
}

const handlers = {
  ping() {
    return {
      pong: true,
      allowSecretKey: ALLOW_SECRET_KEY,
      allowKeygen: ALLOW_KEYGEN,
      node: process.version,
    };
  },

  async keygen() {
    if (!ALLOW_KEYGEN) {
      throw new SealError(
        "keygen_forbidden",
        "This worker was not started with --allow-keygen.",
      );
    }
    session?.dispose();
    session = await CkksSession.generate();
    return {
      descriptor: session.descriptor(),
      material: session.exportMaterial({ includeSecretKey: true }),
    };
  },

  async load(args = {}) {
    if (args.secretKeyB64 && !ALLOW_SECRET_KEY) {
      throw new SealError(
        "secret_key_forbidden",
        "This worker was not started with --allow-secret-key; secret key material is refused.",
      );
    }
    session?.dispose();
    session = await CkksSession.fromMaterial(args);
    return session.descriptor();
  },

  descriptor() {
    return requireSession().descriptor();
  },

  encryptComponents(args = {}) {
    return requireSession().encryptComponents(args.components ?? {});
  },

  evaluateNetPay(args = {}) {
    return requireSession().evaluateNetPay(
      args.ciphertextB64,
      args.weights ?? NET_PAY_WEIGHTS,
    );
  },

  evaluateBatch(args = {}) {
    const active = requireSession();
    const lines = Array.isArray(args.lines) ? args.lines : [];
    if (lines.length === 0) {
      throw new SealError("empty_batch", "No payroll lines were supplied.");
    }
    const startedAt = process.hrtime.bigint();
    const results = lines.map((line) => {
      const evaluated = active.evaluateNetPay(line.ciphertextB64);
      return {
        lineRef: line.lineRef,
        netPayCiphertextB64: evaluated.ciphertextB64,
        bytes: evaluated.bytes,
        durationMs: evaluated.durationMs,
      };
    });
    const aggregate = active.addCiphertexts(
      results.map((r) => r.netPayCiphertextB64),
    );
    return {
      lines: results,
      aggregate,
      totalDurationMs: Number(process.hrtime.bigint() - startedAt) / 1e6,
    };
  },

  addCiphertexts(args = {}) {
    return requireSession().addCiphertexts(args.ciphertextsB64 ?? []);
  },

  decryptSlots(args = {}) {
    return requireSession().decryptSlots(
      args.ciphertextB64,
      args.count ?? BLOCK_SIZE,
    );
  },

  decryptComponents(args = {}) {
    return requireSession().decryptComponents(args.ciphertextB64);
  },

  shutdown() {
    session?.dispose();
    session = null;
    setTimeout(() => process.exit(0), 10);
    return { stopped: true };
  },
};

function write(payload) {
  process.stdout.write(`${JSON.stringify(payload)}\n`);
}

async function dispatch(message) {
  const handler = handlers[message.op];
  if (!handler) {
    throw new SealError("unknown_op", `Unknown operation "${message.op}".`);
  }
  return handler(message.args ?? {});
}

const rl = createInterface({ input: process.stdin, crlfDelay: Infinity });

rl.on("line", (line) => {
  const trimmed = line.trim();
  if (trimmed === "") return;

  let message;
  try {
    message = JSON.parse(trimmed);
  } catch {
    write({
      id: null,
      ok: false,
      error: { code: "bad_json", message: "Request was not valid JSON." },
    });
    return;
  }

  Promise.resolve()
    .then(() => dispatch(message))
    .then((result) => write({ id: message.id ?? null, ok: true, result }))
    .catch((error) => {
      write({
        id: message.id ?? null,
        ok: false,
        error: {
          code: error instanceof SealError ? error.code : "seal_error",
          message: error?.message ?? String(error),
        },
      });
    });
});

rl.on("close", () => {
  session?.dispose();
  process.exit(0);
});
