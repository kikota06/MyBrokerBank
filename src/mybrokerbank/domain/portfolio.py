"""Cartera privada de un usuario: saldo y posiciones."""

from __future__ import annotations

from collections.abc import Mapping
from dataclasses import dataclass, field
from types import MappingProxyType

from mybrokerbank.domain.errors import InsufficientFundsError, InsufficientPositionError
from mybrokerbank.domain.money import Money
from mybrokerbank.domain.order import Order, Side


@dataclass(frozen=True, slots=True)
class Portfolio:
    """Cartera inmutable: aplicar una orden devuelve una cartera nueva.

    Así, si algo falla después (firma, persistencia), la cartera original
    sigue intacta y no hay modificaciones parciales.
    """

    balance: Money
    positions: Mapping[str, int] = field(default_factory=dict)

    def __post_init__(self) -> None:
        object.__setattr__(self, "positions", MappingProxyType(dict(self.positions)))

    def quantity_of(self, symbol: str) -> int:
        return self.positions.get(symbol, 0)

    def apply(self, order: Order) -> Portfolio:
        if order.side is Side.BUY:
            return self._buy(order)
        return self._sell(order)

    def _buy(self, order: Order) -> Portfolio:
        if order.total > self.balance:
            raise InsufficientFundsError("Saldo insuficiente para la compra.")
        positions = dict(self.positions)
        positions[order.symbol] = self.quantity_of(order.symbol) + order.quantity
        return Portfolio(self.balance - order.total, positions)

    def _sell(self, order: Order) -> Portfolio:
        held = self.quantity_of(order.symbol)
        if order.quantity > held:
            raise InsufficientPositionError("No hay suficientes títulos para vender.")
        positions = dict(self.positions)
        remaining = held - order.quantity
        if remaining:
            positions[order.symbol] = remaining
        else:
            del positions[order.symbol]
        return Portfolio(self.balance + order.total, positions)
