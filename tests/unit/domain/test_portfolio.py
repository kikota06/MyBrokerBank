import pytest

from mybrokerbank.domain.errors import InsufficientFundsError, InsufficientPositionError
from mybrokerbank.domain.money import Money
from mybrokerbank.domain.order import Order, Side
from mybrokerbank.domain.portfolio import Portfolio


def order(side: Side, quantity: int, price_cents: int = 10_000) -> Order:
    return Order.create(
        user_id=1, side=side, symbol="AAPL", quantity=quantity, unit_price=Money(price_cents)
    )


def test_buy_reduces_balance_and_adds_position() -> None:
    result = Portfolio(Money(100_000)).apply(order(Side.BUY, 3))
    assert result.balance == Money(70_000)
    assert result.quantity_of("AAPL") == 3


def test_sell_increases_balance_and_removes_empty_position() -> None:
    start = Portfolio(Money(0), {"AAPL": 2})
    result = start.apply(order(Side.SELL, 2))
    assert result.balance == Money(20_000)
    assert "AAPL" not in result.positions


def test_apply_does_not_mutate_original() -> None:
    start = Portfolio(Money(100_000))
    start.apply(order(Side.BUY, 1))
    assert start.balance == Money(100_000)
    assert start.quantity_of("AAPL") == 0


def test_rejects_buy_without_funds() -> None:
    with pytest.raises(InsufficientFundsError):
        Portfolio(Money(9_999)).apply(order(Side.BUY, 1))


def test_rejects_sell_without_position() -> None:
    with pytest.raises(InsufficientPositionError):
        Portfolio(Money(0), {"AAPL": 1}).apply(order(Side.SELL, 2))
