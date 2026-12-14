"""Typed domain, verifier, and policy errors."""

from __future__ import annotations


class LedgerGuardError(Exception):
    """Base class for all LedgerGuard errors."""

    error_code: str = "LEDGERGUARD_ERROR"
    retryable: bool = False

    def __init__(self, message: str, *, error_code: str | None = None, retryable: bool | None = None) -> None:
        super().__init__(message)
        self.message = message
        if error_code is not None:
            self.error_code = error_code
        if retryable is not None:
            self.retryable = retryable


class ConfigurationError(LedgerGuardError):
    error_code = "CONFIGURATION_ERROR"


class ResourceMissingError(LedgerGuardError):
    """Raised at startup when a required bucket, container, or queue does not exist."""

    error_code = "RESOURCE_MISSING"


class InvoiceNotFoundError(LedgerGuardError):
    error_code = "INVOICE_NOT_FOUND"


class MonetaryTypeError(LedgerGuardError, TypeError):
    """Raised when a float or non-integer is used where integer minor units are required."""

    error_code = "MONETARY_TYPE_ERROR"


class VerifierError(LedgerGuardError):
    error_code = "VERIFIER_FAILED"

    def __init__(self, message: str, *, check: str) -> None:
        super().__init__(message)
        self.check = check


class PolicyError(LedgerGuardError):
    """Base for policy gateway denials. Carries the HTTP-equivalent status."""

    error_code = "POLICY_DENIED"
    status: int = 403

    def __init__(self, message: str, *, error_code: str | None = None, status: int | None = None) -> None:
        super().__init__(message, error_code=error_code)
        if status is not None:
            self.status = status


class AuthenticationError(PolicyError):
    error_code = "UNAUTHENTICATED"
    status = 401


class ScopeViolationError(PolicyError):
    error_code = "SCOPE_VIOLATION"
    status = 403


class AmountExceedsLimitError(PolicyError):
    error_code = "AMOUNT_EXCEEDS_LIMIT"
    status = 403


class AutoPostDisabledError(PolicyError):
    error_code = "AUTO_POST_DISABLED"
    status = 403


class LedgerError(LedgerGuardError):
    error_code = "LEDGER_ERROR"
    retryable = True


class LedgerUnavailableError(LedgerError):
    error_code = "LEDGER_UNAVAILABLE"
    retryable = True


class IdempotentReplay(LedgerGuardError):
    """Signal that a transfer already exists (TigerBeetle `exists`)."""

    error_code = "IDEMPOTENT_REPLAY"


class LLMTransientError(LedgerGuardError):
    error_code = "LLM_TRANSIENT"
    retryable = True

    def __init__(self, message: str, *, status_code: int) -> None:
        super().__init__(message)
        self.status_code = status_code


class CircuitOpenError(LedgerGuardError):
    error_code = "LLM_CIRCUIT_OPEN"
    retryable = True


class BudgetExceededError(LedgerGuardError):
    error_code = "BUDGET_EXCEEDED"


class VendorBudgetExceededError(LedgerGuardError):
    error_code = "VENDOR_BUDGET_EXCEEDED"


class CheckpointError(LedgerGuardError):
    error_code = "CHECKPOINT_ERROR"
