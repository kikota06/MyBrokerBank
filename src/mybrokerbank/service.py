"""Cartera cifrada y órdenes firmadas de un usuario autenticado."""

from __future__ import annotations

import json
import sqlite3
from dataclasses import dataclass, field

from mybrokerbank import config
from mybrokerbank.crypto import aad, decrypt, encrypt, sign, verify_signature
from mybrokerbank.db import remember_nonce, transaction
from mybrokerbank.domain.errors import (
    ReplayError,
    SecurityError,
    SignatureVerificationError,
    ValidationError,
)
from mybrokerbank.domain.market import PriceCatalog
from mybrokerbank.domain.money import Money
from mybrokerbank.domain.order import Order, Side
from mybrokerbank.domain.portfolio import Portfolio

CATALOG = PriceCatalog(config.PRICES)


@dataclass(frozen=True)
class Session:
    """Usuario autenticado. Sus claves solo existen en memoria, nunca en disco."""

    user_id: int
    username: str
    dek: bytes = field(repr=False)  # cifra cartera e historial; repr=False: nunca se imprime
    private_key: bytes = field(repr=False)  # firma órdenes (Ed25519)


# --- Cifrado con la DEK: cada nonce queda registrado --------------------------------------


def _encrypt_with_dek(
    connection: sqlite3.Connection, session: Session, plaintext: bytes, associated_data: bytes
) -> tuple[bytes, bytes]:
    nonce, ciphertext = encrypt(session.dek, plaintext, associated_data)
    remember_nonce(connection, f"dek:{session.user_id}", nonce)  # repetido → NonceReuseError
    return nonce, ciphertext


def _public_key(connection: sqlite3.Connection, session: Session) -> bytes:
    """La clave pública fijada en el registro: nunca la que venga con una orden."""
    query = "SELECT public_key FROM users WHERE id = ?"
    return connection.execute(query, (session.user_id,)).fetchone()["public_key"]


def _order_count(connection: sqlite3.Connection, session: Session) -> int:
    query = "SELECT COUNT(*) FROM orders WHERE user_id = ?"
    return connection.execute(query, (session.user_id,)).fetchone()[0]


# --- Cartera ----------------------------------------------------------------------------


def save_portfolio(connection: sqlite3.Connection, session: Session, portfolio: Portfolio) -> None:
    """Cifra y guarda la cartera junto con el nº de órdenes del usuario (anti-rollback)."""
    payload = {
        "balance_cents": portfolio.balance.cents,
        "positions": dict(portfolio.positions),
        "orders": _order_count(connection, session),
    }
    nonce, ciphertext = _encrypt_with_dek(
        connection, session, json.dumps(payload).encode(), aad("portfolio", session.username)
    )
    connection.execute(
        """INSERT INTO portfolios (user_id, nonce, encrypted_payload) VALUES (?, ?, ?)
           ON CONFLICT (user_id)
           DO UPDATE SET nonce = excluded.nonce, encrypted_payload = excluded.encrypted_payload""",
        (session.user_id, nonce, ciphertext),
    )


def load_portfolio(connection: sqlite3.Connection, session: Session) -> Portfolio:
    """Descifra la cartera. Si falta o no cuadra, error: nunca se rellena por defecto."""
    query = "SELECT nonce, encrypted_payload FROM portfolios WHERE user_id = ?"
    row = connection.execute(query, (session.user_id,)).fetchone()
    if row is None:
        raise SecurityError("Cartera no encontrada.")
    plaintext = decrypt(
        session.dek, row["nonce"], row["encrypted_payload"], aad("portfolio", session.username)
    )
    payload = json.loads(plaintext)
    # Una copia antigua de la cartera es un ciphertext auténtico; lo delata el nº de órdenes.
    if payload["orders"] != _order_count(connection, session):
        raise SecurityError("La cartera no coincide con el historial (posible rollback).")
    return Portfolio(Money(payload["balance_cents"]), payload["positions"])


# --- Órdenes ----------------------------------------------------------------------------


def sign_order(session: Session, order: Order) -> bytes:
    """Firma los bytes canónicos de la orden con la clave privada de la sesión."""
    return sign(session.private_key, order.canonical_bytes())


def verify_order(
    connection: sqlite3.Connection, session: Session, order: Order, signature: bytes
) -> None:
    """Lanza ``SignatureVerificationError`` si la orden no es del usuario o la firma no cuadra."""
    # Suplantación: una orden a nombre de otro usuario se rechaza antes de mirar la firma.
    if order.user_id != session.user_id:
        raise SignatureVerificationError("La orden no pertenece al usuario autenticado.")
    verify_signature(_public_key(connection, session), order.canonical_bytes(), signature)


def execute_order(
    connection: sqlite3.Connection, session: Session, order: Order, signature: bytes
) -> None:
    """Todo o nada: si cualquier comprobación falla, no cambia ni la cartera ni el historial."""
    with transaction(connection):
        # 1. Autenticidad: firma válida del usuario de la sesión.
        verify_order(connection, session, order, signature)
        # 2. Replay: cada order_id se ejecuta una sola vez (la PRIMARY KEY es la red de seguridad).
        if connection.execute(
            "SELECT 1 FROM orders WHERE order_id = ?", (order.order_id,)
        ).fetchone():
            raise ReplayError("Esta orden ya se ejecutó.")
        # 3. Una firma válida no basta: el precio lo fija el catálogo, no quien firma.
        if order.symbol not in CATALOG.symbols or order.unit_price != CATALOG.price_of(
            order.symbol
        ):
            raise ValidationError("Ticker o precio no válidos.")
        # 4. Saldo / posiciones (lanza si no alcanza).
        new_portfolio = load_portfolio(connection, session).apply(order)
        # 5. Guardar la orden cifrada + firma, y después la cartera nueva.
        nonce, ciphertext = _encrypt_with_dek(
            connection,
            session,
            order.canonical_bytes(),
            aad("order", session.username, order.order_id),
        )
        connection.execute(
            """INSERT INTO orders (order_id, user_id, nonce, encrypted_payload, signature)
               VALUES (?, ?, ?, ?, ?)""",
            (order.order_id, session.user_id, nonce, ciphertext, signature),
        )
        save_portfolio(connection, session, new_portfolio)


def buy(connection: sqlite3.Connection, session: Session, symbol: str, quantity: int) -> Order:
    return _place(connection, session, Side.BUY, symbol, quantity)


def sell(connection: sqlite3.Connection, session: Session, symbol: str, quantity: int) -> Order:
    return _place(connection, session, Side.SELL, symbol, quantity)


def _place(
    connection: sqlite3.Connection, session: Session, side: Side, symbol: str, quantity: int
) -> Order:
    symbol = CATALOG.normalize(symbol)
    order = Order.create(
        user_id=session.user_id,
        side=side,
        symbol=symbol,
        quantity=quantity,
        unit_price=CATALOG.price_of(symbol),
    )
    execute_order(connection, session, order, sign_order(session, order))
    return order


def history(connection: sqlite3.Connection, session: Session) -> list[Order]:
    """Descifra cada orden y vuelve a verificar su firma: si una falla, no se muestra nada."""
    public_key = _public_key(connection, session)
    query = """SELECT order_id, nonce, encrypted_payload, signature FROM orders
               WHERE user_id = ? ORDER BY rowid"""
    orders = []
    for row in connection.execute(query, (session.user_id,)).fetchall():
        data = decrypt(
            session.dek,
            row["nonce"],
            row["encrypted_payload"],
            aad("order", session.username, row["order_id"]),
        )
        verify_signature(public_key, data, row["signature"])
        orders.append(Order.from_canonical_bytes(data))
    return orders
