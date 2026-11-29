"""Catálogo de símbolos ficticios y sus precios deterministas."""

from __future__ import annotations

from collections.abc import Mapping
from types import MappingProxyType

from securebroker.domain.errors import UnknownSymbolError
from securebroker.domain.money import Money


class PriceCatalog:
    """Fuente de precios simulados. No descarga datos de mercado."""

    def __init__(self, prices: Mapping[str, Money]) -> None:
        self._prices = MappingProxyType(dict(prices))

    @property
    def symbols(self) -> tuple[str, ...]:
        return tuple(sorted(self._prices))

    def normalize(self, symbol: str) -> str:
        """Devuelve el ticker canónico (mayúsculas) o lanza si no existe."""
        normalized = symbol.strip().upper()
        if normalized not in self._prices:
            raise UnknownSymbolError(f"Ticker desconocido: {symbol!r}.")
        return normalized

    def price_of(self, symbol: str) -> Money:
        return self._prices[self.normalize(symbol)]
