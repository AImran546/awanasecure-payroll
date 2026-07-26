import { eq } from "drizzle-orm";

const STATE_ID = "awana-payroll-demo";
const MAX_PAYLOAD_BYTES = 250_000;
const FORBIDDEN_SALARY_KEYS = new Set([
  "basic",
  "allowance",
  "bonus",
  "claim",
  "overtimepay",
  "deductions",
  "netpay",
  "grosspay",
  "pcb",
  "zakat",
  "manualpcb",
]);

function containsPlaintextSalary(value: unknown): boolean {
  if (!value || typeof value !== "object") return false;
  if (Array.isArray(value)) return value.some(containsPlaintextSalary);

  return Object.entries(value as Record<string, unknown>).some(
    ([key, nested]) =>
      FORBIDDEN_SALARY_KEYS.has(key.toLowerCase()) ||
      containsPlaintextSalary(nested),
  );
}

function errorMessage(error: unknown) {
  const message = error instanceof Error ? error.message : "Unexpected error";
  if (message.includes("no such table")) {
    return "The payroll state table is unavailable. Deploy the generated D1 migration.";
  }
  return message;
}

async function database() {
  const [{ getDb }, { payrollStates }] = await Promise.all([
    import("../../../db"),
    import("../../../db/schema"),
  ]);
  return { db: getDb(), payrollStates };
}

export async function GET() {
  try {
    const { db, payrollStates } = await database();
    const [row] = await db
      .select()
      .from(payrollStates)
      .where(eq(payrollStates.id, STATE_ID))
      .limit(1);

    return Response.json({
      state: row ? JSON.parse(row.payload) : null,
      revision: row?.revision ?? 0,
      updatedAt: row?.updatedAt?.toISOString() ?? null,
    });
  } catch (error) {
    return Response.json({ error: errorMessage(error) }, { status: 500 });
  }
}

export async function PUT(request: Request) {
  try {
    const body = (await request.json()) as { state?: unknown };
    if (!body.state || typeof body.state !== "object") {
      return Response.json({ error: "state is required" }, { status: 400 });
    }
    if (containsPlaintextSalary(body.state)) {
      return Response.json(
        { error: "Plaintext salary fields are prohibited from server storage." },
        { status: 422 },
      );
    }

    const payload = JSON.stringify(body.state);
    if (new TextEncoder().encode(payload).length > MAX_PAYLOAD_BYTES) {
      return Response.json({ error: "state payload is too large" }, { status: 413 });
    }

    const { db, payrollStates } = await database();
    const [existing] = await db
      .select({ revision: payrollStates.revision })
      .from(payrollStates)
      .where(eq(payrollStates.id, STATE_ID))
      .limit(1);
    const revision = (existing?.revision ?? 0) + 1;
    const updatedAt = new Date();

    await db
      .insert(payrollStates)
      .values({ id: STATE_ID, payload, revision, updatedAt })
      .onConflictDoUpdate({
        target: payrollStates.id,
        set: { payload, revision, updatedAt },
      });

    return Response.json({ revision, updatedAt: updatedAt.toISOString() });
  } catch (error) {
    return Response.json({ error: errorMessage(error) }, { status: 500 });
  }
}
