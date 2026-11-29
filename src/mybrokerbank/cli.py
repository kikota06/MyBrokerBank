"""Interfaz de línea de comandos de MyBrokerBank. Sin lógica de negocio ni criptografía."""

from __future__ import annotations

import argparse
import logging
import sqlite3
import sys
from collections.abc import Sequence
from getpass import getpass

from mybrokerbank import __version__, config
from mybrokerbank.auth import login, register
from mybrokerbank.db import connect
from mybrokerbank.domain.errors import MyBrokerBankError, SecurityError
from mybrokerbank.service import CATALOG, Session, buy, history, load_portfolio, sell

USER_MENU = "[1] Cartera  [2] Comprar  [3] Vender  [4] Historial  [5] Precios  [9] Cerrar sesión"
GUEST_MENU = "[1] Registrarse  [2] Iniciar sesión  [0] Salir"


def main(argv: Sequence[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        prog="mybrokerbank",
        description="Bróker de inversión SIMULADO (práctica académica, sin dinero real).",
    )
    parser.add_argument("--version", action="version", version=f"%(prog)s {__version__}")
    parser.add_argument(
        "command",
        nargs="?",
        default="menu",
        choices=["menu", "prices", "inspect"],
        help="menu: aplicación interactiva | prices: precios | inspect: ver la BD como un atacante",
    )
    parser.add_argument(
        "--debug",
        action="store_true",
        help="muestra cada operación criptográfica con su algoritmo y longitudes (nunca claves)",
    )
    args = parser.parse_args(argv)

    if args.command == "prices":
        _print_prices()
        return 0
    crypto_log = logging.getLogger("mybrokerbank.crypto")
    handler = logging.StreamHandler(sys.stdout)  # stdout: intercalado con el menú
    handler.setFormatter(logging.Formatter("    [debug] %(message)s"))
    if args.debug:
        crypto_log.addHandler(handler)
        crypto_log.setLevel(logging.DEBUG)
    connection = connect(config.DATABASE_PATH)
    try:
        if args.command == "inspect":
            _inspect(connection)
        else:
            _menu(connection)
    except (KeyboardInterrupt, EOFError):
        print()
    finally:
        connection.close()
        crypto_log.removeHandler(handler)
        crypto_log.setLevel(logging.NOTSET)
    return 0


def _menu(connection: sqlite3.Connection) -> None:
    print("MyBrokerBank — bróker SIMULADO, sin dinero real.")
    session: Session | None = None
    while True:
        print(f"\n{GUEST_MENU if session is None else f'({session.username}) {USER_MENU}'}")
        choice = input("> ").strip()
        try:
            if session is None:
                if choice == "0":
                    return
                if choice == "1":
                    register(connection, input("Usuario: "), getpass("Contraseña: "))
                    print("Usuario creado con su cartera de 10.000,00 EUR.")
                elif choice == "2":
                    session = login(connection, input("Usuario: "), getpass("Contraseña: "))
                    print(
                        f"Sesión iniciada. Claves desbloqueadas en memoria para {session.username}."
                    )
            elif choice == "1":
                _print_portfolio(connection, session)
            elif choice in ("2", "3"):
                operation = buy if choice == "2" else sell
                symbol = input(f"Ticker ({', '.join(CATALOG.symbols)}): ")
                order = operation(connection, session, symbol, _read_quantity())
                print(f"Orden firmada, verificada y ejecutada: {_describe(order)}")
            elif choice == "4":
                _print_history(connection, session)
            elif choice == "5":
                _print_prices()
            elif choice == "9":
                session = None  # las claves dejan de estar referenciadas
                print("Sesión cerrada.")
        except SecurityError as error:
            print(f"[SEGURIDAD] Operación rechazada: {error}")
        except MyBrokerBankError as error:
            print(f"Error: {error}")


def _read_quantity() -> int:
    try:
        return int(input("Cantidad: "))
    except ValueError:
        raise MyBrokerBankError("La cantidad debe ser un número entero.") from None


def _describe(order) -> str:
    verb = "COMPRA" if order.side == "BUY" else "VENTA"
    return f"{verb} {order.quantity} {order.symbol} a {order.unit_price} = {order.total}"


def _print_prices() -> None:
    print("Precios ficticios (no son cotizaciones reales):")
    for symbol in CATALOG.symbols:
        print(f"  {symbol:<6} {CATALOG.price_of(symbol)}")


def _print_portfolio(connection: sqlite3.Connection, session: Session) -> None:
    portfolio = load_portfolio(connection, session)
    print(f"Saldo: {portfolio.balance}")
    if not portfolio.positions:
        print("Sin posiciones.")
    for symbol, quantity in sorted(portfolio.positions.items()):
        value = CATALOG.price_of(symbol).times(quantity)
        print(f"  {symbol:<6} {quantity:>5} títulos  valor {value}")


def _print_history(connection: sqlite3.Connection, session: Session) -> None:
    orders = history(connection, session)  # descifra y re-verifica cada firma; si una falla, lanza
    if not orders:
        print("Sin órdenes.")
    for order in orders:
        print(f"  {order.created_at}  {_describe(order)}  [firma Ed25519 OK]  id={order.order_id}")


def _inspect(connection: sqlite3.Connection) -> None:
    """Muestra la BD tal cual la vería alguien que la robe: solo hashes, ciphertexts y públicas."""
    for table in ("users", "portfolios", "orders", "used_nonces"):
        rows = connection.execute(f"SELECT * FROM {table}").fetchall()  # noqa: S608
        print(f"\n== {table} ({len(rows)} filas)")
        for row in rows:
            for column in row.keys():  # noqa: SIM118
                print(f"  {column:<20} {_show(row[column])}")
            print("  " + "-" * 40)


def _show(value: object) -> str:
    if isinstance(value, bytes):
        shown = value.hex()
        return f"{shown[:48]}{'...' if len(shown) > 48 else ''} ({len(value)} B)"
    return str(value)
