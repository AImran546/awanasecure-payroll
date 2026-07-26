"""Payroll batch state machine (FR8).

Legal path:

    draft
      -> pending_hr_check          (HR Maker submits the in-memory draft)
      -> signed                    (HR Checker re-authenticates, signs, uploads ciphertext)
      -> computed                  (HE engine returns encrypted net pay + aggregate)
      -> pending_finance_maker
      -> pending_finance_checker
      -> pending_finance_approver
      -> approved_for_release
      -> decrypted                 (inside the Finance Decryption Service only)
      -> paid

Off-path: `rejected` from any review stage, `voided` from anything already
signed. A signed batch is never edited; correction is void-and-replace, which
creates a new batch linked to the preserved original.

Transitions are declared here, not scattered through the views, so that "which
role may move this batch, from where, to where" is one auditable table.
"""

from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime, timezone
from typing import Callable

from sqlalchemy.orm import Session

from app.models import BatchStatus, PayrollBatch, RoleCode
from awana_common.errors import WorkflowError


def utcnow() -> datetime:
    return datetime.now(tz=timezone.utc)


@dataclass(frozen=True)
class Transition:
    source: BatchStatus
    target: BatchStatus
    roles: frozenset[str]
    action: str
    #: Column stamped with the transition time, if any.
    timestamp_field: str | None = None
    #: Column that records which user performed it, if any.
    actor_field: str | None = None
    #: Extra guard evaluated with (session, batch, actor).
    guard: Callable[[Session, PayrollBatch, object], None] | None = None
    requires_step_up: bool = False


def _require_lines(session: Session, batch: PayrollBatch, actor: object) -> None:
    if batch.employee_count <= 0:
        raise WorkflowError(
            "A payroll batch must contain at least one employee line.",
            code="empty_batch",
        )


def _require_distinct_from_maker(
    session: Session, batch: PayrollBatch, actor: object
) -> None:
    actor_id = getattr(actor, "id", None)
    if batch.maker_user_id is not None and actor_id == batch.maker_user_id:
        raise WorkflowError(
            "The HR Checker must be a different user from the HR Maker.",
            code="segregation_of_duties",
        )


def _require_distinct_from_finance_maker(
    session: Session, batch: PayrollBatch, actor: object
) -> None:
    actor_id = getattr(actor, "id", None)
    if batch.finance_maker_user_id is not None and actor_id == batch.finance_maker_user_id:
        raise WorkflowError(
            "The Finance Checker must be a different user from the Finance Maker.",
            code="segregation_of_duties",
        )


def _require_distinct_finance_approver(
    session: Session, batch: PayrollBatch, actor: object
) -> None:
    actor_id = getattr(actor, "id", None)
    if actor_id in {batch.finance_maker_user_id, batch.finance_checker_user_id}:
        raise WorkflowError(
            "The Finance Approver must differ from the Finance Maker and Checker.",
            code="segregation_of_duties",
        )


def _require_ciphertext(session: Session, batch: PayrollBatch, actor: object) -> None:
    if not batch.ciphertext_hash or batch.signed_control_total is None:
        raise WorkflowError(
            "The batch has no signed ciphertext evidence.", code="missing_evidence"
        )


def _require_aggregate(session: Session, batch: PayrollBatch, actor: object) -> None:
    if batch.aggregate_total_ct is None:
        raise WorkflowError(
            "The homomorphic computation has not produced an encrypted aggregate.",
            code="missing_aggregate",
        )


TRANSITIONS: tuple[Transition, ...] = (
    Transition(
        source=BatchStatus.DRAFT,
        target=BatchStatus.PENDING_HR_CHECK,
        roles=frozenset({RoleCode.HR_MAKER.value}),
        action="batch.submit_for_check",
        timestamp_field="submitted_at",
        actor_field="maker_user_id",
        guard=_require_lines,
    ),
    Transition(
        source=BatchStatus.PENDING_HR_CHECK,
        target=BatchStatus.SIGNED,
        roles=frozenset({RoleCode.HR_CHECKER.value}),
        action="batch.verify_and_sign",
        timestamp_field="signed_at",
        actor_field="checker_user_id",
        guard=_require_distinct_from_maker,
        requires_step_up=True,
    ),
    Transition(
        source=BatchStatus.SIGNED,
        target=BatchStatus.COMPUTED,
        roles=frozenset({RoleCode.HR_CHECKER.value, RoleCode.SYSTEM_ADMINISTRATOR.value}),
        action="batch.homomorphic_compute",
        timestamp_field="computed_at",
        guard=_require_ciphertext,
    ),
    Transition(
        source=BatchStatus.COMPUTED,
        target=BatchStatus.PENDING_FINANCE_MAKER,
        roles=frozenset(
            {RoleCode.HR_CHECKER.value, RoleCode.SYSTEM_ADMINISTRATOR.value}
        ),
        action="batch.release_to_finance",
        guard=_require_aggregate,
    ),
    Transition(
        source=BatchStatus.PENDING_FINANCE_MAKER,
        target=BatchStatus.PENDING_FINANCE_CHECKER,
        roles=frozenset({RoleCode.FINANCE_MAKER.value}),
        action="batch.finance_maker_review",
        timestamp_field="finance_maker_at",
        actor_field="finance_maker_user_id",
        requires_step_up=False,
    ),
    Transition(
        source=BatchStatus.PENDING_FINANCE_CHECKER,
        target=BatchStatus.PENDING_FINANCE_APPROVER,
        roles=frozenset({RoleCode.FINANCE_CHECKER.value}),
        action="batch.finance_checker_approve",
        timestamp_field="finance_checker_at",
        actor_field="finance_checker_user_id",
        guard=_require_distinct_from_finance_maker,
    ),
    Transition(
        source=BatchStatus.PENDING_FINANCE_APPROVER,
        target=BatchStatus.APPROVED_FOR_RELEASE,
        roles=frozenset({RoleCode.FINANCE_APPROVER.value}),
        action="batch.finance_approver_authorise",
        timestamp_field="approved_at",
        actor_field="finance_approver_user_id",
        guard=_require_distinct_finance_approver,
        requires_step_up=True,
    ),
    Transition(
        source=BatchStatus.APPROVED_FOR_RELEASE,
        target=BatchStatus.DECRYPTED,
        roles=frozenset({RoleCode.FINANCE_APPROVER.value}),
        action="batch.decrypt_inside_boundary",
        timestamp_field="decrypted_at",
        requires_step_up=True,
    ),
    Transition(
        source=BatchStatus.DECRYPTED,
        target=BatchStatus.PAID,
        roles=frozenset({RoleCode.FINANCE_APPROVER.value}),
        action="batch.mark_paid",
        timestamp_field="paid_at",
    ),
    # Rejection paths.
    Transition(
        source=BatchStatus.PENDING_HR_CHECK,
        target=BatchStatus.DRAFT,
        roles=frozenset({RoleCode.HR_CHECKER.value}),
        action="batch.checker_return_to_maker",
    ),
    Transition(
        source=BatchStatus.PENDING_FINANCE_MAKER,
        target=BatchStatus.REJECTED,
        roles=frozenset({RoleCode.FINANCE_MAKER.value}),
        action="batch.finance_maker_reject",
        timestamp_field="rejected_at",
        actor_field="rejected_by_user_id",
    ),
    Transition(
        source=BatchStatus.PENDING_FINANCE_CHECKER,
        target=BatchStatus.REJECTED,
        roles=frozenset({RoleCode.FINANCE_CHECKER.value}),
        action="batch.finance_checker_reject",
        timestamp_field="rejected_at",
        actor_field="rejected_by_user_id",
    ),
    Transition(
        source=BatchStatus.PENDING_FINANCE_APPROVER,
        target=BatchStatus.REJECTED,
        roles=frozenset({RoleCode.FINANCE_APPROVER.value}),
        action="batch.finance_approver_reject",
        timestamp_field="rejected_at",
        actor_field="rejected_by_user_id",
    ),
    Transition(
        source=BatchStatus.APPROVED_FOR_RELEASE,
        target=BatchStatus.REJECTED,
        roles=frozenset({RoleCode.FINANCE_APPROVER.value}),
        action="batch.reconciliation_mismatch",
        timestamp_field="rejected_at",
        actor_field="rejected_by_user_id",
    ),
)

#: Void is available from any signed-or-later, non-terminal state.
VOIDABLE_FROM = frozenset(
    {
        BatchStatus.SIGNED,
        BatchStatus.COMPUTED,
        BatchStatus.PENDING_FINANCE_MAKER,
        BatchStatus.PENDING_FINANCE_CHECKER,
        BatchStatus.PENDING_FINANCE_APPROVER,
        BatchStatus.APPROVED_FOR_RELEASE,
        BatchStatus.REJECTED,
    }
)

VOID_ROLES = frozenset(
    {RoleCode.HR_CHECKER.value, RoleCode.HR_MAKER.value, RoleCode.SYSTEM_ADMINISTRATOR.value}
)

_INDEX: dict[tuple[str, str], Transition] = {
    (t.source.value, t.target.value): t for t in TRANSITIONS
}


def find_transition(source: str, target: str) -> Transition:
    transition = _INDEX.get((source, target))
    if transition is None:
        raise WorkflowError(
            f"A batch in state '{source}' cannot move to '{target}'.",
            code="illegal_transition",
            details={"from": source, "to": target},
        )
    return transition


def allowed_targets(source: str, role_code: str) -> list[str]:
    targets = [
        t.target.value
        for t in TRANSITIONS
        if t.source.value == source and role_code in t.roles
    ]
    if BatchStatus(source) in VOIDABLE_FROM and role_code in VOID_ROLES:
        targets.append(BatchStatus.VOIDED.value)
    return sorted(set(targets))


def apply_transition(
    session: Session,
    batch: PayrollBatch,
    *,
    target: BatchStatus | str,
    actor,
    step_up_nonce: str | None = None,
) -> Transition:
    """Validates and applies one transition. The caller commits."""
    target_value = target.value if isinstance(target, BatchStatus) else str(target)
    transition = find_transition(batch.status, target_value)

    role_code = actor.role.code
    if role_code not in transition.roles:
        raise WorkflowError(
            "Your role is not permitted to perform this workflow step.",
            code="role_not_permitted",
            details={"required_roles": sorted(transition.roles)},
        )

    if transition.requires_step_up:
        from app.security import consume_step_up

        consume_step_up(
            session,
            nonce=step_up_nonce or "",
            user=actor,
            action=transition.action,
            batch_id=batch.id,
        )

    if transition.guard is not None:
        transition.guard(session, batch, actor)

    batch.status = target_value
    now = utcnow()
    if transition.timestamp_field:
        setattr(batch, transition.timestamp_field, now)
    if transition.actor_field:
        setattr(batch, transition.actor_field, actor.id)
    batch.updated_at = now
    return transition


def assert_mutable(batch: PayrollBatch) -> None:
    """Signed batches are immutable (FR8)."""
    if batch.is_immutable:
        raise WorkflowError(
            "A signed payroll batch cannot be edited. Use void-and-replace to correct it.",
            code="batch_immutable",
            details={"status": batch.status},
        )
