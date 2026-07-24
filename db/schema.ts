import { integer, sqliteTable, text } from "drizzle-orm/sqlite-core";

/**
 * Only workflow metadata is persisted here. Payroll salary components remain
 * in the HR browser and the HE proof stores hashes/measurements, never a secret
 * key or plaintext salary row.
 */
export const payrollStates = sqliteTable("payroll_states", {
  id: text("id").primaryKey(),
  payload: text("payload").notNull(),
  revision: integer("revision").notNull().default(1),
  updatedAt: integer("updated_at", { mode: "timestamp_ms" }).notNull(),
});
