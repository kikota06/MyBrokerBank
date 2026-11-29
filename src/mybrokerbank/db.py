"""SQLite: conexión, esquema y transacciones. Solo guarda hashes, ciphertexts y claves públicas."""

from __future__ import annotations

import sqlite3
from collections.abc import Iterator
from contextlib import contextmanager
from importlib import resources
from pathlib import Path

from mybrokerbank.domain.errors import NonceReuseError

IN_MEMORY = ":memory:"


def connect(database_path: Path | str) -> sqlite3.Connection:
    """Abre la base de datos con claves foráneas activas y crea el esquema si falta."""
    if str(database_path) != IN_MEMORY:
        Path(database_path).parent.mkdir(parents=True, exist_ok=True)

    # isolation_level=None: Python no abre transacciones por su cuenta; lo hace transaction().
    connection = sqlite3.connect(database_path, isolation_level=None)
    connection.row_factory = sqlite3.Row
    connection.execute("PRAGMA foreign_keys = ON")
    schema = resources.files(__package__).joinpath("schema.sql").read_text(encoding="utf-8")
    connection.executescript(schema)
    return connection


@contextmanager
def transaction(connection: sqlite3.Connection) -> Iterator[sqlite3.Connection]:
    """Todo o nada: si algo dentro del ``with`` lanza una excepción, se deshace entero."""
    connection.execute("BEGIN")
    try:
        yield connection
    except BaseException:
        connection.execute("ROLLBACK")
        raise
    connection.execute("COMMIT")


def remember_nonce(connection: sqlite3.Connection, key_id: str, nonce: bytes) -> None:
    """Registra el nonce usado con una clave; si ya se usó, lanza ``NonceReuseError``."""
    try:
        connection.execute("INSERT INTO used_nonces (key_id, nonce) VALUES (?, ?)", (key_id, nonce))
    except sqlite3.IntegrityError:
        raise NonceReuseError("Nonce repetido con la misma clave: operación cancelada.") from None
