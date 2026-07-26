export type RoleCode =
  | "system_administrator"
  | "hr_maker"
  | "hr_checker"
  | "hr_manager"
  | "finance_maker"
  | "finance_checker"
  | "finance_approver";

export interface Role {
  code: RoleCode;
  name: string;
  description: string;
  sees_plaintext: string;
}

export interface User {
  id: number;
  username: string;
  email: string;
  full_name: string;
  active: boolean;
  role: Role;
  last_login_at: string | null;
}

export interface SigningKeyStatus {
  present: boolean;
  algorithm?: string | null;
  fingerprint?: string | null;
}

export interface Identity {
  user: User;
  permissions: Record<string, boolean>;
  signing_key: SigningKeyStatus;
}

export interface Employee {
  id: number;
  employee_no: string;
  name: string;
  ic_number: string;
  position: string;
  department: string;
  email: string | null;
  bank_name: string | null;
  bank_account_masked: string | null;
  hrdf_applicable: boolean;
  active: boolean;
  date_joined: string | null;
}

export type BatchStatus =
  | "draft"
  | "pending_hr_check"
  | "signed"
  | "computed"
  | "pending_finance_maker"
  | "pending_finance_checker"
  | "pending_finance_approver"
  | "approved_for_release"
  | "decrypted"
  | "paid"
  | "rejected"
  | "voided";

export interface Actor {
  user_id: number;
  username: string;
  full_name: string;
  role: RoleCode;
}

export interface Batch {
  batch_uid: string;
  period_year: number;
  period_month: number;
  status: BatchStatus;
  employee_count: number;
  budget_amount: string | null;
  signed_control_total: string | null;
  ciphertext_hash: string | null;
  key_version_uid: string;
  packing_version: string;
  has_encrypted_aggregate: boolean;
  is_voided: boolean;
  is_superseded: boolean;
  supersedes_batch_uid: string | null;
  superseded_by_batch_uid: string | null;
  void_reason: string | null;
  rejection_reason: string | null;
  allowed_transitions?: string[];
  actors: Partial<Record<"hr_maker" | "hr_checker" | "finance_maker" | "finance_checker" | "finance_approver" | "rejected_by", Actor | null>>;
  timestamps: Record<string, string | null>;
  signatures: BatchSignature[];
  documents: unknown[];
  lines?: unknown[];
  computation?: Record<string, unknown> | null;
  created_at: string;
  updated_at: string;
}

export interface BatchSignature {
  stage: string;
  algorithm: string;
  signer_user_id: number;
  signer_username?: string | null;
  signer_role?: string | null;
  created_at: string;
  canonical_payload?: Record<string, unknown>;
}

export interface OperationalRecord {
  id: number;
  kind: string;
  employee_id: number;
  employee_no: string | null;
  employee_name: string | null;
  department: string | null;
  period_year: number;
  period_month: number;
  status: "draft" | "submitted" | "approved" | "rejected";
  manager_comment: string | null;
  submitted_at: string | null;
  decided_at: string | null;
  [key: string]: unknown;
}

export interface Readiness {
  period_year: number;
  period_month: number;
  ready: boolean;
  blocking: Array<{ kind: string; status: string; count: number }>;
  counts: Record<string, Record<string, number>>;
  totals: Record<string, number>;
}

export interface AuditEntry {
  seq: number;
  action: string;
  outcome: string;
  actor_username: string | null;
  actor_role: string | null;
  entity_type: string | null;
  entity_id: string | null;
  batch_uid?: string | null;
  detail: Record<string, unknown>;
  created_at: string;
  entry_hash: string;
  prev_hash: string;
}
