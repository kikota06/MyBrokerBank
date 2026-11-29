import pytest

from securebroker.domain.errors import UnknownSymbolError
from securebroker.domain.market import PriceCatalog
from securebroker.domain.money import Money


def test_normalizes_ticker(catalog: PriceCatalog) -> None:
    assert catalog.normalize("  aapl ") == "AAPL"


def test_returns_fixed_price(catalog: PriceCatalog) -> None:
    assert catalog.price_of("MSFT") == Money(41_520)


def test_rejects_unknown_ticker(catalog: PriceCatalog) -> None:
    with pytest.raises(UnknownSymbolError):
        catalog.price_of("TSLA")
