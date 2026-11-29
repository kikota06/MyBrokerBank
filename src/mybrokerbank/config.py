"""Configuración NO secreta: rutas, saldo inicial y precios ficticios.

Ningún secreto, clave o contraseña debe añadirse a este módulo.
"""

from __future__ import annotations

import os
from pathlib import Path
from types import MappingProxyType

from mybrokerbank.domain.money import Money

DATABASE_PATH = Path(os.environ.get("MYBROKERBANK_DB", Path("data") / "mybrokerbank.db"))

INITIAL_BALANCE = Money(1_000_000)  # 10.000,00 EUR

# Precios deterministas y ficticios: NO son cotizaciones reales.
PRICES = MappingProxyType(
    {
        "AAPL": Money(18_950),
        "MSFT": Money(41_520),
        "NVDA": Money(12_480),
        "GOOGL": Money(17_310),
    }
)
