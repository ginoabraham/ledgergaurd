"""Fail-closed errors for the control plane."""

from __future__ import annotations


class SecurityError(Exception):
    """Base error. Callers must treat this as a denial."""

    code = "SECURITY_ERROR"
    status = 403

    def __init__(self, message: str, *, code: str | None = None, status: int | None = None) -> None:
        super().__init__(message)
        if code is not None:
            self.code = code
        if status is not None:
            self.status = status


class UnauthenticatedError(SecurityError):
    code = "UNAUTHENTICATED"
    status = 401


class ScopeViolationError(SecurityError):
    code = "SCOPE_VIOLATION"
    status = 403


class AmountExceedsLimitError(SecurityError):
    code = "AMOUNT_EXCEEDS_LIMIT"
    status = 403


class PolicyDeniedError(SecurityError):
    code = "POLICY_DENIED"
    status = 403


class ApprovalRequiredError(SecurityError):
    code = "APPROVAL_REQUIRED"
    status = 409


class TenantIsolationError(SecurityError):
    code = "CROSS_TENANT_DENIED"
    status = 403


class ModelDeniedError(SecurityError):
    code = "MODEL_DENIED"
    status = 403


class GuardrailError(SecurityError):
    code = "GUARDRAIL_BLOCKED"
    status = 403


class DelegationError(SecurityError):
    code = "DELEGATION_DENIED"
    status = 403


class KillSwitchError(SecurityError):
    code = "KILL_SWITCH"
    status = 503


class SandboxError(SecurityError):
    code = "SANDBOX_DENIED"
    status = 403
