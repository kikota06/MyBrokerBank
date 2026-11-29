import sqlite3
from dataclasses import replace

import pytest

from mybrokerbank import service
from mybrokerbank.auth import login, register
from mybrokerbank.domain.errors import (
    DecryptionError,
    InsufficientFundsError,
    InsufficientPositionError,
    NonceReuseError,
    ReplayError,
    SecurityError,
    SignatureVerificationError,
    UnknownSymbolError,
    ValidationError,
)
from mybrokerbank.domain.money import Money
from mybrokerbank.domain.order import Order, Side
from mybrokerbank.service import (
    Session,
    buy,
    execute_order,
    history,
    load_portfolio,
    sell,
    sign_order,
)

AAPL_PRICE = Money(18_950)


def new_session(db: sqlite3.Connection, username: str) -> Session:
    register(db, username, f"{username}-long-password")
    return login(db, username, f"{username}-long-password")


@pytest.fixture
def alice(db: sqlite3.Connection) -> Session:
    return new_session(db, "alice")


@pytest.fixture
def bob(db: sqlite3.Connection) -> Session:
    return new_session(db, "bob")


def signed_order(session: Session, quantity: int = 2, price: Money = AAPL_PRICE) -> Order:
    return Order.create(
        user_id=session.user_id, side=Side.BUY, symbol="AAPL", quantity=quantity, unit_price=price
    )


def snapshot(db: sqlite3.Connection) -> tuple:
    """Todo el estado persistente: si una operación falla, no debe cambiar nada."""
    return tuple(
        tuple(map(tuple, db.execute(f"SELECT * FROM {table} ORDER BY 1, 2").fetchall()))  # noqa: S608
        for table in ("portfolios", "orders", "used_nonces")
    )


def portfolio_row(db: sqlite3.Connection, session: Session) -> tuple[bytes, bytes]:
    query = "SELECT nonce, encrypted_payload FROM portfolios WHERE user_id = ?"
    return tuple(db.execute(query, (session.user_id,)).fetchone())


# --- Flujo normal ------------------------------------------------------------------------


def test_new_user_starts_with_10000_eur_and_no_positions(
    db: sqlite3.Connection, alice: Session
) -> None:
    portfolio = load_portfolio(db, alice)
    assert portfolio.balance == Money(1_000_000)
    assert dict(portfolio.positions) == {}


def test_buy_then_sell_updates_portfolio_and_history(
    db: sqlite3.Connection, alice: Session
) -> None:
    bought = buy(db, alice, " aapl ", 3)
    sold = sell(db, alice, "AAPL", 1)
    portfolio = load_portfolio(db, alice)
    assert portfolio.balance == Money(1_000_000 - 3 * 18_950 + 18_950)
    assert portfolio.quantity_of("AAPL") == 2
    assert history(db, alice) == [bought, sold]


def test_data_survives_logout_and_login(db: sqlite3.Connection, alice: Session) -> None:
    order = buy(db, alice, "MSFT", 1)
    again = login(db, "alice", "alice-long-password")  # sesión nueva: claves desenvueltas otra vez
    assert load_portfolio(db, again).quantity_of("MSFT") == 1
    assert history(db, again) == [order]


@pytest.mark.security
def test_portfolio_and_orders_are_not_stored_in_clear(
    db: sqlite3.Connection, alice: Session
) -> None:
    buy(db, alice, "NVDA", 7)
    blobs = b"".join(db.execute("SELECT encrypted_payload FROM portfolios").fetchone())
    blobs += b"".join(r[0] for r in db.execute("SELECT encrypted_payload FROM orders"))
    for clear_text in (b"balance", b"NVDA", b"quantity", b"1000000"):
        assert clear_text not in blobs


@pytest.mark.security
def test_every_dek_nonce_is_registered_and_unique(db: sqlite3.Connection, alice: Session) -> None:
    buy(db, alice, "AAPL", 1)
    buy(db, alice, "AAPL", 1)
    # 1 cartera inicial + 2 * (orden + cartera) = 5 cifrados con la DEK de alice.
    rows = db.execute("SELECT nonce FROM used_nonces WHERE key_id = ?", (f"dek:{alice.user_id}",))
    nonces = [r[0] for r in rows]
    assert len(nonces) == len(set(nonces)) == 5


# --- Validación de entradas --------------------------------------------------------------


@pytest.mark.parametrize(
    ("action", "symbol", "quantity", "error"),
    [
        (buy, "TSLA", 1, UnknownSymbolError),
        (buy, "AAPL", 0, ValidationError),
        (buy, "AAPL", -3, ValidationError),
        (buy, "MSFT", 1_000, InsufficientFundsError),
        (sell, "AAPL", 1, InsufficientPositionError),
    ],
)
def test_invalid_operations_are_rejected_without_changes(
    db: sqlite3.Connection,
    alice: Session,
    action,
    symbol,
    quantity,
    error,
) -> None:
    before = snapshot(db)
    with pytest.raises(error):
        action(db, alice, symbol, quantity)
    assert snapshot(db) == before


# --- Ataques -----------------------------------------------------------------------------


@pytest.mark.security
def test_replayed_order_executes_only_once(db: sqlite3.Connection, alice: Session) -> None:
    order = signed_order(alice)
    signature = sign_order(alice, order)
    execute_order(db, alice, order, signature)
    after_first = snapshot(db)
    with pytest.raises(ReplayError):
        execute_order(db, alice, order, signature)
    assert snapshot(db) == after_first
    assert load_portfolio(db, alice).quantity_of("AAPL") == 2


@pytest.mark.security
def test_tampered_order_changes_nothing(db: sqlite3.Connection, alice: Session) -> None:
    order = signed_order(alice, quantity=2)
    signature = sign_order(alice, order)
    before = snapshot(db)
    with pytest.raises(SignatureVerificationError):
        execute_order(db, alice, replace(order, quantity=50), signature)
    assert snapshot(db) == before


@pytest.mark.security
def test_self_signed_order_with_fake_price_is_rejected(
    db: sqlite3.Connection, alice: Session
) -> None:
    # Firma válida (es de alice), pero el precio lo ha inventado ella.
    order = signed_order(alice, quantity=40, price=Money(1))
    before = snapshot(db)
    with pytest.raises(ValidationError):
        execute_order(db, alice, order, sign_order(alice, order))
    assert snapshot(db) == before


@pytest.mark.security
def test_tampered_portfolio_ciphertext_is_rejected(db: sqlite3.Connection, alice: Session) -> None:
    _, ciphertext = portfolio_row(db, alice)
    tampered = ciphertext[:5] + bytes([ciphertext[5] ^ 1]) + ciphertext[6:]
    db.execute("UPDATE portfolios SET encrypted_payload = ?", (tampered,))
    with pytest.raises(DecryptionError):
        load_portfolio(db, alice)
    with pytest.raises(DecryptionError):
        buy(db, alice, "AAPL", 1)


@pytest.mark.security
def test_portfolio_copied_from_another_user_is_rejected(
    db: sqlite3.Connection, alice: Session, bob: Session
) -> None:
    nonce, ciphertext = portfolio_row(db, bob)
    db.execute(
        "UPDATE portfolios SET nonce = ?, encrypted_payload = ? WHERE user_id = ?",
        (nonce, ciphertext, alice.user_id),
    )
    with pytest.raises(DecryptionError):
        load_portfolio(db, alice)


@pytest.mark.security
def test_restoring_an_old_portfolio_is_detected(db: sqlite3.Connection, alice: Session) -> None:
    old_nonce, old_ciphertext = portfolio_row(db, alice)  # 10.000 EUR
    buy(db, alice, "MSFT", 20)  # se gasta 8.304 EUR
    db.execute(
        "UPDATE portfolios SET nonce = ?, encrypted_payload = ?", (old_nonce, old_ciphertext)
    )
    with pytest.raises(SecurityError, match="rollback"):
        load_portfolio(db, alice)


@pytest.mark.security
def test_deleted_portfolio_is_not_recreated(db: sqlite3.Connection, alice: Session) -> None:
    db.execute("DELETE FROM portfolios")
    with pytest.raises(SecurityError, match="no encontrada"):
        buy(db, alice, "AAPL", 1)
    assert db.execute("SELECT COUNT(*) FROM portfolios").fetchone()[0] == 0


@pytest.mark.security
def test_tampered_order_in_history_is_rejected(db: sqlite3.Connection, alice: Session) -> None:
    buy(db, alice, "AAPL", 1)
    ciphertext = db.execute("SELECT encrypted_payload FROM orders").fetchone()[0]
    db.execute(
        "UPDATE orders SET encrypted_payload = ?", (bytes([ciphertext[0] ^ 1]) + ciphertext[1:],)
    )
    with pytest.raises(DecryptionError):
        history(db, alice)


@pytest.mark.security
def test_swapped_signatures_in_history_are_rejected(db: sqlite3.Connection, alice: Session) -> None:
    buy(db, alice, "AAPL", 1)
    buy(db, alice, "MSFT", 1)
    db.execute(
        "UPDATE orders SET signature = (SELECT signature FROM orders ORDER BY rowid LIMIT 1)"
    )
    with pytest.raises(SignatureVerificationError):
        history(db, alice)


@pytest.mark.security
def test_nonce_collision_is_detected_and_nothing_changes(
    db: sqlite3.Connection, alice: Session, monkeypatch: pytest.MonkeyPatch
) -> None:
    # Simulamos un generador aleatorio roto que siempre devuelve el mismo nonce.
    monkeypatch.setattr("mybrokerbank.crypto.urandom", lambda n: b"\x00" * n)
    before = snapshot(db)
    with pytest.raises(NonceReuseError):
        buy(db, alice, "AAPL", 1)  # la orden y la cartera nueva usarían el mismo nonce
    assert snapshot(db) == before


@pytest.mark.security
def test_failure_after_saving_the_order_rolls_everything_back(
    db: sqlite3.Connection, alice: Session, monkeypatch: pytest.MonkeyPatch
) -> None:
    def broken_save(*_: object) -> None:
        raise OSError("disco lleno")

    monkeypatch.setattr(service, "save_portfolio", broken_save)
    before = snapshot(db)
    with pytest.raises(OSError):
        buy(db, alice, "AAPL", 1)
    assert snapshot(db) == before
