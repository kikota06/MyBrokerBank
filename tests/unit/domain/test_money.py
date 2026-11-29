import pytest

from securebroker.domain.errors import ValidationError
from securebroker.domain.money import Money


def test_formats_amount_in_euros() -> None:
    assert str(Money(1_000_000)) == "10.000,00 EUR"
    assert str(Money(5)) == "0,05 EUR"


def test_arithmetic_keeps_integer_cents() -> None:
    assert Money(150) + Money(50) == Money(200)
    assert Money(150) - Money(50) == Money(100)
    assert Money(1_250).times(3) == Money(3_750)


@pytest.mark.parametrize("invalid", [-1, 1.5, True, "100"])
def test_rejects_invalid_amounts(invalid: object) -> None:
    with pytest.raises(ValidationError):
        Money(invalid)  # type: ignore[arg-type]


def test_subtraction_cannot_go_negative() -> None:
    with pytest.raises(ValidationError):
        Money(10) - Money(11)
