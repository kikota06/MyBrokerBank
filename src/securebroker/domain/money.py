"""Importes monetarios en céntimos enteros (nunca ``float``)."""

from __future__ import annotations

from dataclasses import dataclass

from securebroker.domain.errors import ValidationError

CURRENCY = "EUR"


@dataclass(frozen=True, slots=True, order=True)
class Money:
    """Importe no negativo expresado en céntimos de euro."""

    cents: int

    def __post_init__(self) -> None:
        if not isinstance(self.cents, int) or isinstance(self.cents, bool):
            raise ValidationError("El importe debe ser un número entero de céntimos.")
        if self.cents < 0:
            raise ValidationError("El importe no puede ser negativo.")

    @classmethod
    def zero(cls) -> Money:
        return cls(0)

    def __add__(self, other: Money) -> Money:
        return Money(self.cents + other.cents)

    def __sub__(self, other: Money) -> Money:
        return Money(self.cents - other.cents)

    def times(self, quantity: int) -> Money:
        return Money(self.cents * quantity)

    def __str__(self) -> str:
        euros, cents = divmod(self.cents, 100)
        euros_with_dots = f"{euros:,}".replace(",", ".")
        return f"{euros_with_dots},{cents:02d} {CURRENCY}"
