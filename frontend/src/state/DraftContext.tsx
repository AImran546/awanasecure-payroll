import {
  createContext,
  useCallback,
  useContext,
  useMemo,
  useState,
  type ReactNode,
} from "react";

import type { PayrollInput } from "../lib/payroll";

/**
 * The pre-encryption handoff.
 *
 * A salary draft lives here, in React state, and nowhere else. It is never
 * written to localStorage, sessionStorage, IndexedDB, the URL or a cookie, and
 * it is never sent to the application server: the HR Maker submits only the
 * employee identifiers, and the figures reach the wire for the first time as
 * CKKS ciphertext when the HR Checker signs.
 *
 * Honest limitation: `clear()` overwrites the values it can reach and drops
 * every reference, but a managed JavaScript runtime gives no way to guarantee
 * the bytes are gone from physical memory. Intermediate copies may survive in
 * the heap until garbage collection, and neither this code nor any browser API
 * can promise otherwise. What is verifiable -- no persistence, no plaintext on
 * the wire, no plaintext on the server -- is covered by the test suite.
 */

export interface DraftState {
  batchUid: string | null;
  periodYear: number | null;
  periodMonth: number | null;
  rows: PayrollInput[];
  /** Set once the Maker has handed the draft to the Checker in this session. */
  handedToChecker: boolean;
  makerUsername: string | null;
  updatedAt: number | null;
}

const EMPTY: DraftState = {
  batchUid: null,
  periodYear: null,
  periodMonth: null,
  rows: [],
  handedToChecker: false,
  makerUsername: null,
  updatedAt: null,
};

interface DraftValue {
  draft: DraftState;
  cleared: boolean;
  setRows: (rows: PayrollInput[]) => void;
  updateRow: (employeeId: number, changes: Partial<PayrollInput>) => void;
  startBatch: (batchUid: string, year: number, month: number, rows: PayrollInput[]) => void;
  handOver: (makerUsername: string) => void;
  clear: (reason?: string) => void;
  clearedReason: string | null;
}

const DraftContext = createContext<DraftValue | null>(null);

function scrub(rows: PayrollInput[]): void {
  // Overwrite the numeric fields before dropping the references. This does not
  // guarantee the bytes leave physical memory -- see the module docstring --
  // but it removes the values from every object still reachable from the page.
  for (const row of rows) {
    row.basic = 0;
    row.allowance = 0;
    row.bonus = 0;
    row.claim = 0;
    row.overtimeHours15 = 0;
    row.overtimeHours20 = 0;
    row.overtimeHours30 = 0;
    row.unpaidLeaveDays = 0;
    row.manualPcb = 0;
    row.zakat = 0;
    row.otherDeduction = 0;
  }
  rows.length = 0;
}

export function DraftProvider({ children }: { children: ReactNode }) {
  const [draft, setDraft] = useState<DraftState>(EMPTY);
  const [clearedReason, setClearedReason] = useState<string | null>(null);

  const setRows = useCallback((rows: PayrollInput[]) => {
    setClearedReason(null);
    setDraft((current) => ({ ...current, rows, updatedAt: Date.now() }));
  }, []);

  const updateRow = useCallback((employeeId: number, changes: Partial<PayrollInput>) => {
    setClearedReason(null);
    setDraft((current) => ({
      ...current,
      updatedAt: Date.now(),
      rows: current.rows.map((row) =>
        row.employeeId === employeeId ? { ...row, ...changes } : row,
      ),
    }));
  }, []);

  const startBatch = useCallback(
    (batchUid: string, year: number, month: number, rows: PayrollInput[]) => {
      setClearedReason(null);
      setDraft({
        batchUid,
        periodYear: year,
        periodMonth: month,
        rows,
        handedToChecker: false,
        makerUsername: null,
        updatedAt: Date.now(),
      });
    },
    [],
  );

  const handOver = useCallback((makerUsername: string) => {
    setDraft((current) => ({ ...current, handedToChecker: true, makerUsername }));
  }, []);

  const clear = useCallback((reason?: string) => {
    setDraft((current) => {
      scrub(current.rows);
      return { ...EMPTY };
    });
    setClearedReason(reason ?? "Draft cleared.");
  }, []);

  const value = useMemo<DraftValue>(
    () => ({
      draft,
      cleared: clearedReason !== null,
      clearedReason,
      setRows,
      updateRow,
      startBatch,
      handOver,
      clear,
    }),
    [draft, clearedReason, setRows, updateRow, startBatch, handOver, clear],
  );

  return <DraftContext.Provider value={value}>{children}</DraftContext.Provider>;
}

export function useDraft(): DraftValue {
  const value = useContext(DraftContext);
  if (value === null) {
    throw new Error("useDraft must be used inside <DraftProvider>");
  }
  return value;
}
