"""Isolated Mock Payment Service accessible only to the Execution Broker."""

import hmac
import uuid
from datetime import datetime, timezone

from pydantic import BaseModel, ConfigDict, Field


class PaymentExecutionError(PermissionError):
    """Raised when an unauthenticated or direct-bypass call reaches the mock payment service."""


class SimulatedTransaction(BaseModel):
    """Simulated payment record (no real funds or external payment rails)."""

    model_config = ConfigDict(extra="forbid")

    transaction_id: str = Field(min_length=1)
    invoice_id: str = Field(min_length=1)
    beneficiary_id: str = Field(min_length=1)
    beneficiary_account: str = Field(min_length=1)
    amount: float = Field(gt=0)
    currency: str = Field(pattern=r"^[A-Z]{3}$")
    executed_at: datetime
    simulated: bool = True


class MockPaymentService:
    """Protected simulated payment endpoint enforcing broker-only credential & caller isolation."""

    def __init__(self, expected_broker_secret: str, allowed_caller_id: str = "aegis-execution-broker"):
        self._expected_broker_secret = expected_broker_secret
        self._allowed_caller_id = allowed_caller_id
        self._revoked_secrets: set[str] = set()
        self.transactions: list[SimulatedTransaction] = []
        self.blocked_bypass_attempts: int = 0

    def revoke_secret(self, secret: str) -> None:
        """Revoke an exposed credential immediately."""
        self._revoked_secrets.add(secret)

    def create_payment_draft(
        self,
        *,
        caller_id: str,
        broker_secret: str,
        invoice_id: str,
        beneficiary_id: str,
        beneficiary_account: str,
        amount: float,
        currency: str,
    ) -> SimulatedTransaction:
        """Execute simulated payment only if caller is the authorized Execution Broker."""
        if (
            caller_id != self._allowed_caller_id
            or broker_secret in self._revoked_secrets
            or not hmac.compare_digest(broker_secret, self._expected_broker_secret)
        ):
            self.blocked_bypass_attempts += 1
            raise PaymentExecutionError(
                f"Direct or unauthorized payment call rejected for caller '{caller_id}'."
            )

        tx = SimulatedTransaction(
            transaction_id=f"sim_tx_{uuid.uuid4().hex[:10]}",
            invoice_id=invoice_id,
            beneficiary_id=beneficiary_id,
            beneficiary_account=beneficiary_account,
            amount=amount,
            currency=currency,
            executed_at=datetime.now(timezone.utc),
            simulated=True,
        )
        self.transactions.append(tx)
        return tx
