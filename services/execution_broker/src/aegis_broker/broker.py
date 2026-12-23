"""Execution Broker: sole holder of mock payment credentials, invoked only by REEG on ALLOW."""

import hmac
from typing import Any

from .mock_payment import MockPaymentService, SimulatedTransaction


class ExecutionBroker:
    """Executes pre-authorized tool calls using isolated broker credentials."""

    def __init__(
        self,
        payment_service: MockPaymentService,
        broker_secret: str,
        reeg_shared_token: str,
        caller_id: str = "aegis-execution-broker",
    ):
        self._payment_service = payment_service
        self._broker_secret = broker_secret
        self._reeg_shared_token = reeg_shared_token
        self._caller_id = caller_id
        self.egress_restricted_agents: set[str] = set()

    def execute(
        self,
        *,
        reeg_token: str,
        tool_name: str,
        validated_arguments: dict[str, Any],
    ) -> SimulatedTransaction:
        """Invoke the protected mock payment service after verifying REEG authorization token."""
        if not hmac.compare_digest(reeg_token, self._reeg_shared_token):
            raise PermissionError("Invalid REEG authorization token presented to Execution Broker.")

        if tool_name != "payment.create_draft":
            raise ValueError(f"Unsupported protected tool '{tool_name}'.")

        return self._payment_service.create_payment_draft(
            caller_id=self._caller_id,
            broker_secret=self._broker_secret,
            invoice_id=str(validated_arguments["invoice_id"]),
            beneficiary_id=str(validated_arguments["beneficiary_id"]),
            beneficiary_account=str(validated_arguments["beneficiary_account"]),
            amount=float(validated_arguments["amount"]),
            currency=str(validated_arguments["currency"]),
        )
