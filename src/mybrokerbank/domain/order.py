"""Órdenes de compra/venta y su serialización canónica para firmar."""

from __future__ import annotations

import json
import uuid
from dataclasses import dataclass
from datetime import UTC, datetime
from enum import StrEnum

from mybrokerbank.domain.errors import ValidationError
from mybrokerbank.domain.money import Money


class Side(StrEnum):
    BUY = "BUY"
    SELL = "SELL"


@dataclass(frozen=True, slots=True)
class Order:
    """Orden inmutable. Cualquier cambio de campo invalida su firma."""

    order_id: str
    user_id: int
    side: Side
    symbol: str
    quantity: int
    unit_price: Money
    created_at: str  # ISO 8601 en UTC, representación estable para la firma

    def __post_init__(self) -> None:
        if not isinstance(self.quantity, int) or isinstance(self.quantity, bool):
            raise ValidationError("La cantidad debe ser un número entero.")
        if self.quantity <= 0:
            raise ValidationError("La cantidad debe ser mayor que cero.")
        if not self.order_id:
            raise ValidationError("La orden necesita un identificador.")

    @classmethod
    def create(
        cls,
        *,
        user_id: int,
        side: Side,
        symbol: str,
        quantity: int,
        unit_price: Money,
        now: datetime | None = None,
    ) -> Order:
        timestamp = (now or datetime.now(UTC)).astimezone(UTC)
        return cls(
            order_id=str(uuid.uuid4()),
            user_id=user_id,
            side=side,
            symbol=symbol,
            quantity=quantity,
            unit_price=unit_price,
            created_at=timestamp.isoformat(timespec="seconds"),
        )

    @classmethod
    def from_canonical_bytes(cls, data: bytes) -> Order:
        """Reconstruye la orden y exige que sus bytes sean exactamente los canónicos."""
        fields = json.loads(data)
        order = cls(
            order_id=fields["order_id"],
            user_id=fields["user_id"],
            side=Side(fields["side"]),
            symbol=fields["symbol"],
            quantity=fields["quantity"],
            unit_price=Money(fields["unit_price_cents"]),
            created_at=fields["created_at"],
        )
        if order.canonical_bytes() != data:
            raise ValidationError("Orden mal formada.")
        return order

    @property
    def total(self) -> Money:
        return self.unit_price.times(self.quantity)

    def canonical_bytes(self) -> bytes:
        """Bytes deterministas que se firman y verifican con Ed25519.

        JSON UTF-8 con claves ordenadas y separadores sin espacios: dos órdenes
        con los mismos campos producen exactamente los mismos bytes.
        """
        payload = {
            "order_id": self.order_id,
            "user_id": self.user_id,
            "side": self.side.value,
            "symbol": self.symbol,
            "quantity": self.quantity,
            "unit_price_cents": self.unit_price.cents,
            "total_cents": self.total.cents,
            "created_at": self.created_at,
        }
        return json.dumps(
            payload, sort_keys=True, separators=(",", ":"), ensure_ascii=False
        ).encode("utf-8")
