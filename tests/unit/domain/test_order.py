import json
from dataclasses import replace
from datetime import UTC, datetime

import pytest

from mybrokerbank.domain.errors import ValidationError
from mybrokerbank.domain.money import Money
from mybrokerbank.domain.order import Order, Side

FIXED_NOW = datetime(2026, 11, 20, 12, 0, 0, tzinfo=UTC)


def make_order(quantity: int = 10) -> Order:
    return Order.create(
        user_id=1,
        side=Side.BUY,
        symbol="AAPL",
        quantity=quantity,
        unit_price=Money(18_950),
        now=FIXED_NOW,
    )


def test_total_is_price_times_quantity() -> None:
    assert make_order(quantity=10).total == Money(189_500)


def test_canonical_bytes_are_deterministic() -> None:
    order = make_order()
    assert order.canonical_bytes() == replace(order).canonical_bytes()


def test_canonical_bytes_use_sorted_compact_json() -> None:
    raw = make_order().canonical_bytes()
    decoded = json.loads(raw)
    assert list(decoded) == sorted(decoded)
    assert b" " not in raw
    assert decoded["total_cents"] == 189_500
    assert decoded["created_at"] == "2026-11-20T12:00:00+00:00"


def test_tampered_quantity_changes_signed_bytes() -> None:
    original = make_order(quantity=10)
    tampered = replace(original, quantity=100)
    assert original.canonical_bytes() != tampered.canonical_bytes()


def test_each_order_gets_unique_id() -> None:
    assert make_order().order_id != make_order().order_id


@pytest.mark.parametrize("quantity", [0, -5])
def test_rejects_non_positive_quantity(quantity: int) -> None:
    with pytest.raises(ValidationError):
        make_order(quantity=quantity)


def test_order_round_trips_through_canonical_bytes() -> None:
    order = make_order()
    assert Order.from_canonical_bytes(order.canonical_bytes()) == order


def test_non_canonical_bytes_are_rejected() -> None:
    pretty = json.dumps(json.loads(make_order().canonical_bytes()), indent=2).encode()
    with pytest.raises(ValidationError):
        Order.from_canonical_bytes(pretty)
