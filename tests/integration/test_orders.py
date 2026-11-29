import sqlite3
from dataclasses import replace

import pytest

from mybrokerbank.auth import login, register
from mybrokerbank.domain.errors import SignatureVerificationError
from mybrokerbank.domain.money import Money
from mybrokerbank.domain.order import Order, Side
from mybrokerbank.service import Session, sign_order, verify_order


def new_session(db: sqlite3.Connection, username: str) -> Session:
    register(db, username, f"{username}-long-password")
    return login(db, username, f"{username}-long-password")


def buy_order(session: Session, quantity: int = 10) -> Order:
    return Order.create(
        user_id=session.user_id,
        side=Side.BUY,
        symbol="AAPL",
        quantity=quantity,
        unit_price=Money(18_950),
    )


@pytest.fixture
def alice(db: sqlite3.Connection) -> Session:
    return new_session(db, "alice")


@pytest.fixture
def bob(db: sqlite3.Connection) -> Session:
    return new_session(db, "bob")


def test_signed_order_verifies(db: sqlite3.Connection, alice: Session) -> None:
    order = buy_order(alice)
    verify_order(db, alice, order, sign_order(alice, order))  # no lanza


@pytest.mark.security
def test_quantity_changed_after_signing_is_rejected(db: sqlite3.Connection, alice: Session) -> None:
    order = buy_order(alice, quantity=10)
    signature = sign_order(alice, order)
    with pytest.raises(SignatureVerificationError):
        verify_order(db, alice, replace(order, quantity=100), signature)


@pytest.mark.security
def test_price_changed_after_signing_is_rejected(db: sqlite3.Connection, alice: Session) -> None:
    order = buy_order(alice)
    signature = sign_order(alice, order)
    with pytest.raises(SignatureVerificationError):
        verify_order(db, alice, replace(order, unit_price=Money(1)), signature)


@pytest.mark.security
def test_order_in_someone_elses_name_is_rejected(
    db: sqlite3.Connection, alice: Session, bob: Session
) -> None:
    # Alice firma (con su clave) una orden a nombre de Bob y la presenta en su sesión.
    order = replace(buy_order(alice), user_id=bob.user_id)
    with pytest.raises(SignatureVerificationError):
        verify_order(db, alice, order, sign_order(alice, order))


@pytest.mark.security
def test_bob_cannot_sign_for_alice(db: sqlite3.Connection, alice: Session, bob: Session) -> None:
    # Bob fabrica una orden de Alice y la firma con SU clave: no cuadra con la pública de Alice.
    order = buy_order(alice)
    with pytest.raises(SignatureVerificationError):
        verify_order(db, alice, order, sign_order(bob, order))


@pytest.mark.security
def test_alices_order_reassigned_to_bob_is_rejected(
    db: sqlite3.Connection, alice: Session, bob: Session
) -> None:
    # Se coge una orden firmada por Alice y se cambia el user_id a Bob: el user_id va firmado.
    order = buy_order(alice)
    signature = sign_order(alice, order)
    with pytest.raises(SignatureVerificationError):
        verify_order(db, bob, replace(order, user_id=bob.user_id), signature)
