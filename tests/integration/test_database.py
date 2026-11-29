import sqlite3

import pytest

from securebroker.db import remember_nonce, transaction
from securebroker.domain.errors import NonceReuseError

EXPECTED_TABLES = {"users", "portfolios", "orders", "used_nonces"}
INSERT_NONCE = "INSERT INTO used_nonces (key_id, nonce) VALUES ('k', x'01')"


def count_nonces(db: sqlite3.Connection) -> int:
    return db.execute("SELECT COUNT(*) FROM used_nonces").fetchone()[0]


def test_schema_creates_expected_tables(db: sqlite3.Connection) -> None:
    rows = db.execute("SELECT name FROM sqlite_master WHERE type = 'table'").fetchall()
    assert {row["name"] for row in rows} >= EXPECTED_TABLES


def test_foreign_keys_are_enforced(db: sqlite3.Connection) -> None:
    assert db.execute("PRAGMA foreign_keys").fetchone()[0] == 1


def test_duplicate_nonce_for_same_key_is_rejected(db: sqlite3.Connection) -> None:
    insert = "INSERT INTO used_nonces (key_id, nonce) VALUES (?, ?)"
    db.execute(insert, ("dek:1", b"\x00" * 12))
    with pytest.raises(sqlite3.IntegrityError):
        db.execute(insert, ("dek:1", b"\x00" * 12))


def test_transaction_rolls_back_on_error(db: sqlite3.Connection) -> None:
    with pytest.raises(RuntimeError), transaction(db):
        db.execute(INSERT_NONCE)
        raise RuntimeError("fallo a mitad de la operación")
    assert count_nonces(db) == 0


def test_transaction_commits_on_success(db: sqlite3.Connection) -> None:
    with transaction(db):
        db.execute(INSERT_NONCE)
    assert count_nonces(db) == 1


def test_remember_nonce_rejects_reuse_with_same_key_only(db: sqlite3.Connection) -> None:
    remember_nonce(db, "dek:1", b"\x01" * 12)
    remember_nonce(db, "dek:2", b"\x01" * 12)  # otra clave: permitido
    with pytest.raises(NonceReuseError):
        remember_nonce(db, "dek:1", b"\x01" * 12)
